# Runbook: False-Positive Review & Suppression

**Purpose:** safely down-rank or suppress low-value alerts to cut analyst fatigue
without hiding real threats.

## When a model flags likely false-positive
1. Require TWO independent signals before auto-suppression: high ML FP-probability
   AND low composite risk AND no threat-intel corroboration.
2. Never auto-suppress on criticality-1 assets — always human review.
3. Record the model version and feature attribution in the audit log.

## Tuning
- Recurring benign rules (scheduled scans, backup agents, approved admin tools)
  are candidates for rule-level tuning, not per-incident suppression.
- Re-review suppressed categories weekly for drift; a rule that starts firing on
  real incidents must be pulled from the suppression set immediately.
