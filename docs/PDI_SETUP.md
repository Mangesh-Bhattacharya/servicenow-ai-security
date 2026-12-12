# Connecting saisec to a free ServiceNow Personal Developer Instance (PDI)

The pipeline runs on synthetic data in `mock` mode. To point it at a real
instance later, nothing in the code needs to change — only config + an env var.

## 1. Get a PDI
1. Sign in at <https://developer.servicenow.com> and request an instance
   ("Manage > Instance"). You get a URL like `https://dev123456.service-now.com`
   and an admin login.
2. (SIR data) If the Security Incident Response plugin isn't active on the PDI,
   activate `com.snc.security_incident` from **All > Plugins**, or just use the
   base `incident` table and change `servicenow.table` accordingly.

## 2. Create a least-privilege integration identity
- Make a dedicated user (not admin) and grant only the roles needed to read and
  update security incidents: `sn_si.read` and `sn_si.write` (or `itil` if you
  fall back to the base `incident` table).
- Prefer **OAuth**: **System OAuth > Application Registry > New > Create an OAuth
  API endpoint for external clients**. Use the client credentials to mint a
  bearer token. Basic auth works for a quick test but don't commit it anywhere.

## 3. Configure saisec
Edit `config/settings.yaml` (never put secrets in it):

```yaml
servicenow:
  mode: rest
  instance_url: https://dev123456.service-now.com
  oauth_token_env: SN_OAUTH_TOKEN
  table: sn_si_incident
```

Export the token in your shell (not in any file under version control):

```bash
export SN_OAUTH_TOKEN="<bearer token>"
```

## 4. Verify and run
```bash
export PYTHONPATH=src
python -m saisec.cli check-connection     # read-only reachability test
python -m saisec.cli run --top 15         # triage live incidents
python -m saisec.cli run --write-back     # push priority + AI work notes back
```

`check-connection` fetches a single incident and reports success or the exact
error, so you can confirm connectivity before any write-back.

## Notes
- `requests` is only needed in `rest` mode: `pip install requests`.
- Write-back sets `priority`, appends an `[AI triage]` work note, and writes a
  `u_ai_risk_score` field — create that custom field on the SIR table, or remove
  it from `pipeline.py`'s `update_incident` payload if you don't want it.
- The REST record → schema mapping lives in `_from_sn_record` in
  `servicenow/client.py`; extend it for any custom `u_` fields on your PDI.
