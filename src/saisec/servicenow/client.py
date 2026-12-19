"""ServiceNow client abstraction.

Two implementations share one interface so the whole pipeline is instance-
agnostic:

* ``MockServiceNowClient`` — serves synthetic SIR incidents from disk. Lets the
  prototype run end-to-end with no tenant.
* ``RestServiceNowClient`` — the integration seam for a real Personal Developer
  Instance (PDI) via the Table API. Reads/writes ``sn_si_incident``.

To go live: set ``servicenow.mode: rest`` and ``instance_url`` in config, export
an OAuth bearer token in ``SN_OAUTH_TOKEN`` (least-privilege: ``sn_si.read`` /
``sn_si.write`` roles only). No credentials are stored in code or config.
"""
from __future__ import annotations

import abc
import json
from pathlib import Path
from typing import Iterable, Optional

from ..config import Settings
from ..models_schema import SecurityIncident, Priority


class ServiceNowClient(abc.ABC):
    @abc.abstractmethod
    def fetch_open_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        ...

    @abc.abstractmethod
    def update_incident(self, sys_id: str, fields: dict) -> bool:
        """Write enrichment/triage results back (work notes, priority, u_ fields)."""
        ...


class MockServiceNowClient(ServiceNowClient):
    def __init__(self, data_path: str = "data/synthetic/incidents.json"):
        self.data_path = Path(data_path)
        self._writes: list[dict] = []   # captured so tests can assert write-back

    def fetch_open_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        rows = json.loads(self.data_path.read_text(encoding="utf-8"))
        return [SecurityIncident.model_validate(r) for r in rows[:limit]]

    def update_incident(self, sys_id: str, fields: dict) -> bool:
        # In mock mode we don't mutate ground truth; we record the intended write.
        self._writes.append({"sys_id": sys_id, "fields": fields})
        return True


class RestServiceNowClient(ServiceNowClient):
    """Table API client. Network calls are intentionally thin and dependency-
    light (``requests``); kept behind the same interface as the mock."""

    def __init__(self, settings: Settings):
        self.s = settings
        self.base = settings.servicenow.instance_url.rstrip("/")
        self._token = settings.resolve_secret(settings.servicenow.oauth_token_env)
        if not self._token:
            raise RuntimeError(
                f"No OAuth token in ${settings.servicenow.oauth_token_env}. "
                "Export a least-privilege PDI token before using rest mode."
            )

    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def fetch_open_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        import requests  # local import: only needed in rest mode
        table = self.s.servicenow.table
        # active=true excludes closed; sysparm_fields keeps payloads tight.
        url = f"{self.base}/api/now/table/{table}"
        params = {
            "sysparm_query": "active=true^ORDERBYDESCopened_at",
            "sysparm_limit": str(limit),
            "sysparm_display_value": "false",
        }
        resp = requests.get(url, headers=self._headers(), params=params, timeout=30)
        resp.raise_for_status()
        return [_from_sn_record(r) for r in resp.json().get("result", [])]

    def update_incident(self, sys_id: str, fields: dict) -> bool:
        import requests
        table = self.s.servicenow.table
        url = f"{self.base}/api/now/table/{table}/{sys_id}"
        resp = requests.patch(url, headers=self._headers(), data=json.dumps(fields), timeout=30)
        return resp.status_code in (200, 201)


def _from_sn_record(rec: dict) -> SecurityIncident:
    """Map a raw ServiceNow Table API record onto our schema.

    Real SIR records carry dozens of reference fields; we project the subset the
    pipeline uses and default the rest. Extend here as your PDI schema grows.
    """
    return SecurityIncident(
        sys_id=rec.get("sys_id", ""),
        number=rec.get("number", ""),
        short_description=rec.get("short_description", ""),
        description=rec.get("description", ""),
        priority=Priority(int(rec.get("priority", 3) or 3)),
        category=rec.get("category", "unknown"),
        opened_at=rec.get("opened_at"),
        source=rec.get("u_source", "unknown"),
        raw_alert=rec.get("u_raw_alert", ""),
    )


def get_client(settings: Settings) -> ServiceNowClient:
    if settings.servicenow.mode == "rest":
        return RestServiceNowClient(settings)
    return MockServiceNowClient(settings.data_path)
