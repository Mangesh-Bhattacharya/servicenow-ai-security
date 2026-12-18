"""Configuration loading. Secrets come from environment variables only —
never hard-coded, never logged. A YAML file holds non-secret settings.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml


@dataclass
class ServiceNowConfig:
    mode: str = "mock"                 # "mock" | "rest"
    instance_url: str = ""             # e.g. https://devXXXXX.service-now.com
    # Credentials resolved from env at call time, not stored here.
    oauth_token_env: str = "SN_OAUTH_TOKEN"
    table: str = "sn_si_incident"      # SIR incident table


@dataclass
class LLMConfig:
    provider: str = "offline"          # "offline" | "anthropic"
    model: str = "claude-opus-4-8"
    api_key_env: str = "ANTHROPIC_API_KEY"
    max_tokens: int = 700
    # Hard cap on untrusted text fed to the model (defense-in-depth).
    max_alert_chars: int = 4000


@dataclass
class Settings:
    servicenow: ServiceNowConfig = field(default_factory=ServiceNowConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    model_dir: str = "artifacts"
    audit_log: str = "artifacts/audit.log.jsonl"
    runbook_dir: str = "data/runbooks"
    data_path: str = "data/synthetic/incidents.json"  # mock-mode incidents

    @classmethod
    def load(cls, path: Optional[str] = None) -> "Settings":
        s = cls()
        if path and Path(path).exists():
            raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
            if "servicenow" in raw:
                s.servicenow = ServiceNowConfig(**{**s.servicenow.__dict__, **raw["servicenow"]})
            if "llm" in raw:
                s.llm = LLMConfig(**{**s.llm.__dict__, **raw["llm"]})
            for k in ("model_dir", "audit_log", "runbook_dir", "data_path"):
                if k in raw:
                    setattr(s, k, raw[k])
        return s

    def resolve_secret(self, env_name: str) -> Optional[str]:
        return os.environ.get(env_name)
