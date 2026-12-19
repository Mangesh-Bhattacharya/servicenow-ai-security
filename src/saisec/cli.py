"""Command-line entry point.

    python -m saisec.cli seed                 # generate synthetic incidents
    python -m saisec.cli train                # train + persist ML models
    python -m saisec.cli run --limit 20       # run triage, print ranked queue
    python -m saisec.cli run --top 10 --json  # machine-readable output
    python -m saisec.cli audit-verify         # check the audit hash-chain
"""
from __future__ import annotations

import argparse
import json
import sys

from .config import Settings


def _cmd_seed(args):
    from .servicenow.mock_data import write_dataset
    n = write_dataset(n=args.n)
    print(f"wrote {n} synthetic incidents to data/synthetic/incidents.json")


def _cmd_train(args):
    from .ml.train import main
    print(json.dumps(main(model_dir=args.model_dir, n=args.n), indent=2))


def _cmd_run(args):
    s = Settings.load(args.config)
    from .pipeline import TriagePipeline
    pipe = TriagePipeline(s)
    results = pipe.run(limit=args.limit, write_back=args.write_back)
    top = results[: args.top]
    if args.json:
        print(json.dumps([json.loads(r.model_dump_json()) for r in top], indent=2))
        return
    print(f"\nTriage queue (top {len(top)} of {len(results)}), ranked work-me-first:\n")
    for i, r in enumerate(top, 1):
        flags = (" ⚠ " + ",".join(r.guardrail_flags)) if r.guardrail_flags else ""
        if r.explanation.get("dark_agent", {}).get("dark_agent_suspected"):
            flags += " [DARK-AGENT]"
        print(f"{i:2}. {r.number}  risk={r.composite_risk:5.1f}  "
              f"fp={r.fp_probability:.2f}  anom={r.anomaly_score:.2f}  "
              f"pri→P{int(r.recommended_priority)}  {r.attack_techniques}{flags}")
        print(f"     {r.llm_recommended_action}")


def _cmd_check_connection(args):
    """Verify a live ServiceNow PDI is reachable (rest mode). Safe, read-only."""
    s = Settings.load(args.config)
    if s.servicenow.mode != "rest":
        print("servicenow.mode is 'mock' — set it to 'rest' and configure instance_url "
              "+ $SN_OAUTH_TOKEN to test a live PDI. Nothing to check in mock mode.")
        return
    from .servicenow import get_client
    try:
        client = get_client(s)
        incs = client.fetch_open_incidents(limit=1)
        print(f"OK: reached {s.servicenow.instance_url} table {s.servicenow.table}; "
              f"fetched {len(incs)} incident(s).")
    except Exception as e:  # noqa: BLE001 - surface the real reason to the user
        print(f"FAILED to reach ServiceNow: {type(e).__name__}: {e}")


def _cmd_audit_verify(args):
    s = Settings.load(args.config)
    from .audit import AuditLog
    ok, bad = AuditLog(s.audit_log).verify_chain()
    print("audit chain OK" if ok else f"AUDIT CHAIN BROKEN at line {bad}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="saisec", description="ServiceNow AI-Security triage")
    p.add_argument("--config", default="config/settings.yaml")
    sub = p.add_subparsers(dest="cmd", required=True)

    ps = sub.add_parser("seed"); ps.add_argument("--n", type=int, default=600); ps.set_defaults(fn=_cmd_seed)
    pt = sub.add_parser("train"); pt.add_argument("--n", type=int, default=600)
    pt.add_argument("--model-dir", default="artifacts"); pt.set_defaults(fn=_cmd_train)
    pr = sub.add_parser("run")
    pr.add_argument("--limit", type=int, default=100); pr.add_argument("--top", type=int, default=15)
    pr.add_argument("--json", action="store_true"); pr.add_argument("--write-back", action="store_true")
    pr.set_defaults(fn=_cmd_run)
    pv = sub.add_parser("audit-verify"); pv.set_defaults(fn=_cmd_audit_verify)
    pc = sub.add_parser("check-connection"); pc.set_defaults(fn=_cmd_check_connection)
    return p


def main(argv=None):
    # Windows stdout defaults to cp1252, which cannot encode the symbols
    # printed by `run` (warning sign, arrow) and crashes the CLI there.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
