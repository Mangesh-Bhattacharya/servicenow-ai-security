# saisec — ServiceNow AI-Security Triage & Enrichment

A defensive security-operations prototype: it ingests **ServiceNow Security
Incident Response (SIR)** records, enriches them, scores them with machine
learning, and produces **LLM-assisted triage recommendations** with explicit
adversarial-input guardrails. It runs end-to-end on synthetic data with **no
ServiceNow tenant and no API keys**, and exposes a clean seam to swap in a real
Personal Developer Instance (PDI) and a hosted LLM.

Built as an AI-Security graduate portfolio project. The theme is *AI that assists
the analyst and the analyst decides* — the models rank and summarize, a human
dispositions, and every automated decision is logged in a tamper-evident chain.

```
┌─────────────┐   ┌───────────────┐   ┌──────────────┐   ┌───────────────┐   ┌──────────┐
│ ServiceNow  │──▶│   Enrichment  │──▶│   AI / ML    │──▶│  Composite    │──▶│   LLM     │
│  SIR (mock  │   │ IOC · ATT&CK  │   │ FP-reduce ·  │   │  asset-aware  │   │ triage +  │
│  or PDI)    │   │ TI · CVE/EPSS │   │ anomaly · LTR│   │  risk + prio  │   │ guardrails│
└─────────────┘   └───────────────┘   └──────────────┘   └───────────────┘   └────┬─────┘
        ▲                                                                          │
        └────────────────── write-back (priority, work notes) ◀── hash-chained audit log
```

## Quickstart

```bash
pip install -r requirements.txt
cp config/settings.example.yaml config/settings.yaml

export PYTHONPATH=src                # Windows PowerShell: $env:PYTHONPATH = "src"
python -m saisec.cli seed            # 600 synthetic SIR incidents
python -m saisec.cli train           # fit + persist 3 ML models (prints metrics)
python -m saisec.cli run --top 10    # ranked triage queue
python -m saisec.cli audit-verify    # check the decision audit chain
pytest -q                            # 8 tests, self-contained (trains into a temp dir)
```

See [CONTRIBUTING.md](CONTRIBUTING.md) to run it yourself on Windows,
Linux, or macOS, and [SECURITY.md](SECURITY.md) to report a guardrail bypass.

---

## Security depth

**Enrichment (`saisec/enrich/`)**
- **IOC extraction** with defang-awareness (`1.2.3[.]4`, `hxxp://`), private-range
  filtering, and SHA-256/URL/domain/email/CVE parsing.
- **MITRE ATT&CK mapping** — transparent keyword + category rules to technique IDs,
  each carrying its tactic for kill-chain-aware scoring. Auditable, not a black box.
- **Threat intel** — provider-shaped adapter (`lookup`/`enrich`) with a deterministic
  offline reputation function; swap the body for VirusTotal/OTX/MISP, keep the interface.
- **CVE risk** — blends CVSS base severity with an **EPSS-style exploitation
  probability** (weighted toward EPSS, because "exploited in the wild" beats "high
  CVSS, never used").

**Asset-aware composite risk (`saisec/risk.py`)** — five weighted signals (ML
TP-confidence, anomaly, TI corroboration, CVE risk, ATT&CK tactic severity)
multiplied by an asset-criticality factor, so the same alert on a crown-jewel host
outranks it on a sandbox. Weights are explicit and returned per incident for review.

**Tamper-evident audit (`saisec/audit.py`)** — every decision is an append-only,
SHA-256 **hash-chained** JSON line; `verify_chain()` detects any edit. Raw alert
text and PII are never logged — only guardrail flags and scores.

**Least-privilege integration (`saisec/servicenow/`)** — OAuth bearer token read
from env only (never in code/config), `sn_si.read`/`sn_si.write` scopes, tight
`sysparm_fields` projections. Mock and REST share one interface.

## AI / ML depth

All three models share one explainable feature vector (`saisec/ml/features.py`):
rule reputation, category/source one-hots, beaconing signal, asset criticality,
observable + enrichment counts.

| Model | Type | Purpose | Held-out metric* |
|---|---|---|---|
| **False-positive reducer** | GradientBoosting + isotonic calibration | cut alert fatigue: P(false positive) | ROC-AUC ≈ 0.73, PR-AUC ≈ 0.60 |
| **Anomaly / beaconing** | IsolationForest (trained on known-benign only) | catch novel C2 / low-and-slow the rules miss | normalized 0–1 outlier score |
| **Prioritizer** | Pointwise learning-to-rank (GBR on a relevance target) | order the queue: real × high-impact × high-value-asset | NDCG@10 ≈ 0.97 |

*\*On the synthetic dataset; `artifacts/metrics.json` is regenerated each `train`.*

- **Calibrated** FP probabilities (isotonic) so a 0.7 means 0.7 — important when a
  threshold auto-suppresses alerts.
- **Per-incident explainability** — the FP model returns top feature contributors,
  surfaced in each result's `explanation`.
- **LLM triage (`saisec/llm/`)** — RAG over SOC runbooks (TF-IDF, swappable for
  FAISS/pgvector) grounds a summary + recommended action. Ships an **offline
  deterministic reasoner** that mirrors the online decision logic, so the pipeline
  runs in CI; set `llm.provider: anthropic` + `ANTHROPIC_API_KEY` for the live model.

## Adversarial ML / LLM guardrails (`saisec/llm/guardrails.py`)

Alert bodies are **attacker-influenced data** — a filename, email subject, or log
line can carry an indirect prompt-injection against the summarizing LLM. The
defense never relies on the model resisting injection unaided:

1. **Detect** — patterns for instruction-override, role/system spoofing, tool/format
   manipulation, and "close this ticket / don't alert" directives. Matching runs on a
   normalized copy (NFKC, Cyrillic/Greek confusables folded, invisible and Unicode Tag
   characters decoded), so Unicode obfuscation cannot hide a directive.
2. **Neutralize** control tokens (`<|im_start|>`, `[INST]`, `<<SYS>>`, …), strip
   invisible characters, and neutralize copies of the fence sentinels themselves so
   alert text cannot forge the end of the data block.
3. **Redact secrets and PII** (GitHub/OpenAI/Anthropic/AWS key formats, bearer tokens,
   private-key headers, SSN, card-like, email, phone) before anything crosses the
   boundary.
4. **Fence** the content between sentinels; the system prompt declares runbooks +
   structured enrichment authoritative and the fenced block inert data.

On the synthetic set, ~8% of incidents carry injection/PII; the pipeline flags and
fences every one (`guardrail_flags` on the result, recorded to the audit log).

## Dark-Agent (Mythic C2) detection

A dedicated detection layer flags **Dark-Agent**-style implant activity (a Mythic
C2 agent with an in-memory BOF/COFF loader on the Crystal runtime). It is purely
defensive — signatures and ML features over incident text, no implant code.

- `enrich/dark_agent_indicators.py` — `DarkAgentEnricher` emits
  `has_bof_execution_pattern` (in-memory module loading without disk exec),
  `has_crystal_runtime`, and a 0–1 `jitter_score` for OPSEC sleep/jitter beaconing.
- `enrich/attck_unix_bof.py` — Unix BOF ATT&CK mappings: **T1129** Shared Modules,
  **T1620** Reflective Code Loading, **T1055.012** Process Hollowing, plus the more
  precise **T1055.008** Ptrace System Calls and **T1055.009** Proc Memory.
- Three signals feed the ML vector (`bof_artifact_count`,
  `crystal_runtime_confidence`, `jitter_score`); the IsolationForest flags the
  low-and-slow jitter beaconing it wasn't trained on.
- ~10% of the synthetic dataset is tagged `u_c2_agent: dark-agent`; these surface
  at the top of the ranked queue (marked `[DARK-AGENT]` in CLI output).

## Going live (ServiceNow PDI)

Full steps in **[docs/PDI_SETUP.md](docs/PDI_SETUP.md)**. In short:

1. Create a free **Personal Developer Instance** and OAuth app; grant a user the
   `sn_si` read/write roles only.
2. `export SN_OAUTH_TOKEN=...` and set `servicenow.mode: rest` + `instance_url`.
3. `python -m saisec.cli check-connection` — read-only reachability test.
4. Extend `_from_sn_record` in `servicenow/client.py` for any custom `u_` fields.
5. `python -m saisec.cli run --write-back` pushes `priority`, work notes, and a
   `u_ai_risk_score` back onto each incident.

## Layout

```
src/saisec/
  servicenow/  client (mock + REST/PDI seam), synthetic data generator
  enrich/      ioc · attack_map · threatintel · cve · dark_agent_indicators · attck_unix_bof
  ml/          features · fp_classifier · anomaly · prioritize · train
  llm/         guardrails · rag · triage
  risk.py  audit.py  pipeline.py  cli.py  config.py  models_schema.py
data/runbooks/   SOC runbooks for RAG grounding
tests/           guardrail, enrichment, audit, and end-to-end tests
```

## Scope & honesty

Threat-intel reputation and CVE CVSS/EPSS are **mocked deterministically** for a
self-contained demo; the interfaces are production-shaped so real feeds drop in
without touching the pipeline. Metrics are on **synthetic** data and show the
machinery works, not real-world accuracy. This is defensive tooling only.
