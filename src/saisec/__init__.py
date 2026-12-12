"""saisec — ServiceNow AI-Security triage & enrichment prototype.

Defensive security-operations tooling: ingests ServiceNow Security Incident
Response (SIR) records, enriches them (IOCs, MITRE ATT&CK, threat intel, CVE
risk), scores them with ML, and produces LLM-assisted triage recommendations
with adversarial-input guardrails.
"""

__version__ = "0.1.0"
