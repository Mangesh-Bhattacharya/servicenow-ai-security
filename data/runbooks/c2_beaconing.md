# Runbook: Command-and-Control (C2) Beaconing

**Applies to:** ATT&CK T1071, T1095, T1573. Signals: regular-interval outbound
callbacks, known-bad JA3/TLS fingerprints, long-lived connections to rare ASNs.

## Triage steps
1. Confirm the destination is external and not on the allow-list (CDN, update
   server, telemetry endpoint).
2. Check beacon regularity: near-constant interval + jitter is a strong C2 signal.
3. Correlate the source host with recent execution or phishing incidents.
4. Pull the process tree and parent process from EDR for the connecting binary.

## Response
- If corroborated by threat intel or on a high-criticality asset: isolate the
  host, preserve volatile memory, rotate credentials used on it.
- If low confidence (heuristic rule, no TI): monitor for 24h, add to watchlist.

## Escalation
Escalate to Tier-2 when the asset criticality is 1–2 or exfiltration indicators
(T1041, T1567.002) are present.
