"""End-to-end triage pipeline.

For each open SIR incident:
  1. enrich   — IOCs, ATT&CK mapping, threat intel, CVE risk
  2. score    — ML false-positive prob, anomaly score, prioritization
  3. risk     — composite asset-aware risk + recommended priority
  4. triage   — LLM summary + recommended action (guardrailed)
  5. audit    — hash-chained record of the decision
  6. write    — (optional) push results back to ServiceNow

Returns ``TriageResult`` objects sorted by priority_rank (work-me-first).
"""
from __future__ import annotations

from .config import Settings
from .models_schema import SecurityIncident, TriageResult, Priority
from .servicenow import get_client
from .enrich import extract_iocs, map_to_attack, ThreatIntel, cve_risk, DarkAgentEnricher, map_unix_bof
from .ml import featurize, FalsePositiveClassifier, AnomalyDetector, Prioritizer
from .llm import RunbookRAG, LLMTriager
from .risk import composite_risk
from .audit import AuditLog


def _recommended_priority(risk: float, fp_prob: float) -> Priority:
    if fp_prob >= 0.7 and risk < 40:
        return Priority.LOW
    if risk >= 70:
        return Priority.CRITICAL
    if risk >= 50:
        return Priority.HIGH
    if risk >= 30:
        return Priority.MODERATE
    return Priority.LOW


class TriagePipeline:
    def __init__(self, settings: Settings):
        self.s = settings
        self.ti = ThreatIntel()
        self.dark_agent = DarkAgentEnricher()
        self.fp = FalsePositiveClassifier.load(f"{settings.model_dir}/fp_classifier.joblib")
        self.anom = AnomalyDetector.load(f"{settings.model_dir}/anomaly.joblib")
        self.prio = Prioritizer.load(f"{settings.model_dir}/prioritizer.joblib")
        self.triager = LLMTriager(
            settings.llm,
            RunbookRAG(settings.runbook_dir),
            api_key=settings.resolve_secret(settings.llm.api_key_env),
        )
        self.audit = AuditLog(settings.audit_log)

    def process_one(self, inc: SecurityIncident) -> TriageResult:
        # 1. enrich
        full_text = f"{inc.short_description} {inc.description} {inc.raw_alert}"
        iocs = extract_iocs(full_text)
        techniques = map_to_attack(inc.raw_alert, inc.category, seed=inc.attack_techniques)
        # Dark-Agent (Mythic C2) enrichment, injected before ML scoring.
        da = self.dark_agent.enrich_incident(inc)
        techniques = map_unix_bof(full_text, seed=techniques)
        ti_hits = self.ti.enrich(iocs)
        cve_ids = inc.cve_ids or iocs.get("cve", [])
        cve_r, cve_detail = cve_risk(cve_ids)

        # 2. ML scoring (feature vector includes Dark-Agent signals)
        feats = featurize(inc, ti_hit_count=len(ti_hits), da=da)
        fp_prob = self.fp.predict_proba(feats)
        anomaly = self.anom.anomaly_score(feats)
        rank = self.prio.rank_score(feats)

        # 3. composite risk
        risk, risk_expl = composite_risk(
            fp_probability=fp_prob,
            anomaly_score_norm=anomaly,
            ti_hit_count=len(ti_hits),
            cve_risk_0_1=cve_r,
            techniques=techniques,
            asset_criticality=inc.asset_criticality,
        )
        rec_pri = _recommended_priority(risk, fp_prob)

        # 4. LLM triage (guardrailed)
        enrichment = {
            "techniques": techniques, "threat_intel": ti_hits,
            "composite_risk": risk, "fp_probability": round(fp_prob, 3),
            "dark_agent_suspected": da["dark_agent_suspected"],
        }
        tri = self.triager.triage(inc, enrichment)

        result = TriageResult(
            sys_id=inc.sys_id, number=inc.number,
            composite_risk=risk, fp_probability=round(fp_prob, 3),
            anomaly_score=round(anomaly, 3), priority_rank=round(rank, 4),
            recommended_priority=rec_pri,
            attack_techniques=techniques, threat_intel_hits=ti_hits,
            llm_summary=tri["summary"], llm_recommended_action=tri["recommended_action"],
            guardrail_flags=tri["guardrail_flags"],
            explanation={
                "risk": risk_expl,
                "cve": cve_detail,
                "fp_top_contributors": self.fp.top_contributors(feats),
                "runbooks_used": tri["runbooks_used"],
                "iocs": iocs,
                "dark_agent": da,
            },
        )

        # 5. audit (never log redacted PII — we log flags, not raw text)
        self.audit.record(
            "triage_decision",
            {
                "number": inc.number, "composite_risk": risk,
                "fp_probability": round(fp_prob, 3), "recommended_priority": int(rec_pri),
                "guardrail_flags": tri["guardrail_flags"],
                "dark_agent_suspected": da["dark_agent_suspected"],
            },
        )
        return result

    def run(self, limit: int = 100, write_back: bool = False) -> list[TriageResult]:
        client = get_client(self.s)
        incidents = client.fetch_open_incidents(limit=limit)
        results = [self.process_one(i) for i in incidents]
        results.sort(key=lambda r: r.priority_rank, reverse=True)

        if write_back:
            for r in results:
                client.update_incident(r.sys_id, {
                    "priority": int(r.recommended_priority),
                    "work_notes": (
                        f"[AI triage] risk={r.composite_risk} fp={r.fp_probability} "
                        f"action={r.llm_recommended_action} flags={r.guardrail_flags}"
                    ),
                    "u_ai_risk_score": r.composite_risk,
                })
        return results
