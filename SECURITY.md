# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| main    | Yes       |

## Reporting a vulnerability

This project treats alert text as untrusted input, so guardrail bypasses
(prompt injection that escapes fencing, PII that is not redacted, audit-chain
tampering that is not detected) are security issues, not just bugs.

1. Do not open a public issue for a bypass technique or other vulnerability.
2. Use GitHub's private advisory flow: this repository's **Security** tab,
   then **Report a vulnerability**.
3. Include the input, the expected behaviour, the actual behaviour, and any
   suggested mitigation. Synthetic examples only; never paste real incident
   data, tokens, or tenant details.

## Scope notes

- Default mode is fully offline on synthetic data: no ServiceNow tenant and
  no API keys are required, so there is no network attack surface in the demo.
- Live mode reads credentials from environment variables only. Never commit
  a token, and report any place a secret could be logged or written back.
