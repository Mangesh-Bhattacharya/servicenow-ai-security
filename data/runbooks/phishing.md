# Runbook: Phishing / Malicious Attachment

**Applies to:** ATT&CK T1566.001, T1204.002. Signals: spoofed sender, lure
language, attachment with macro/script, newly registered look-alike domains.

## Triage steps
1. Extract sender, reply-to, URLs and attachment hashes; enrich via threat intel.
2. Check how many recipients received it and how many interacted (clicked/opened).
3. Detonate the attachment/URL in a sandbox if not already classified.

## Response
- Purge delivered copies from mailboxes; block sender domain and URLs at the gateway.
- For users who interacted: reset credentials, check for follow-on execution.

## False-positive notes
Approved marketing bulk mail and internal test-phishing campaigns are common
benign-true-positives; verify against the campaign calendar before escalating.
