from __future__ import annotations

import json
from dataclasses import dataclass

import pytest
from urirun import v2

from urirun_connector_fixos import core


@pytest.fixture(autouse=True)
def isolated_audit_log(tmp_path, monkeypatch):
    monkeypatch.setenv(core.AUDIT_LOG_ENV, str(tmp_path / "fixos-audit.jsonl"))


@dataclass
class Entry:
    path: str
    size_gb: float = 0.25
    size_mb: float = 256
    risk_level: str = "safe"
    service_type: str = "pip"
    name: str = "Pip"
    description: str = "Pip package cache"
    can_cleanup: bool = True
    cleanup_command: str = "pip cache purge"
    preview_command: str = "du -sh ~/.cache/pip"
    safe_to_cleanup: bool = True
    impact: str = "medium"
    items_count: int | None = None
    details: dict | None = None

    def __post_init__(self):
        if self.details is None:
            self.details = {}


class FakeScanner:
    def __init__(self, entries=None, success=True):
        self.entries = entries or [Entry("/tmp/rebuildable-cache")]
        self.success = success
        self.cleanup_calls = []
        self.threshold_mb = 1

    def get_cleanup_plan(self, selected_services=None):
        return {
            "services_found": 1,
            "safe_cleanup_gb": 0.25,
            "requires_review_gb": 0,
            "dangerous_gb": 0,
            "selected": selected_services,
        }

    def scan_service(self, service_type):
        return list(self.entries)

    def cleanup_service(self, service, dry_run=False):
        self.cleanup_calls.append((service, dry_run))
        return {
            "success": self.success,
            "dry_run": dry_run,
            "space_freed_gb": 0 if dry_run else 0.2,
            "output": "preview" if dry_run else "cleaned",
            "error": "" if self.success else "failed",
        }


def test_bindings_are_isolated_to_fixos_and_typed():
    bindings = core.urirun_bindings()["bindings"]
    assert set(bindings) == {
        "fixos://host/doctor/query/report",
        "fixos://host/audit/query/recent",
        "fixos://host/storage/query/status",
        "fixos://host/storage/query/plan",
        "fixos://host/storage/query/preview",
        "fixos://host/storage/command/cleanup-cache",
    }
    assert all(uri.startswith("fixos://") for uri in bindings)
    command = bindings["fixos://host/storage/command/cleanup-cache"]
    assert command["meta"]["external"] is True
    assert command["meta"]["contract"]["destructive"] is True
    json.dumps(core.urirun_bindings())


def test_doctor_reports_local_fixos():
    result = core.doctor()
    assert result["ok"] is True
    assert result["status"] == "ready"
    assert result["llmRequired"] is False
    assert result["genericShellExposed"] is False


def test_storage_plan_is_read_only(monkeypatch):
    scanner = FakeScanner()
    monkeypatch.setattr(core, "_scanner", lambda threshold: scanner)
    monkeypatch.setattr(core, "_selected_services", lambda value: ["pip"])
    monkeypatch.setattr(core, "_service_entries", lambda obj, service: obj.entries)
    result = core.storage_plan(10, "pip")
    assert result["ok"] is True
    assert result["mutating"] is False
    assert result["plan"]["safe_cleanup_gb"] == 0.25
    assert scanner.cleanup_calls == []


def test_audit_route_returns_sanitized_decisions():
    core._audit("storage.plan", selectedServices=["pip"], safeGb=0.25)
    result = core.audit_recent(10)
    assert result["ok"] is True
    assert result["count"] == 1
    assert result["records"][0]["event"] == "storage.plan"
    assert "token" not in json.dumps(result).lower()


def test_preview_never_executes(monkeypatch):
    scanner = FakeScanner()
    monkeypatch.setattr(core, "_scanner", lambda threshold: scanner)
    monkeypatch.setattr(core, "_service_entries", lambda obj, service: obj.entries)
    result = core.cleanup_preview("pip", 1)
    assert result["ok"] is True
    assert scanner.cleanup_calls == [("pip", True)]


def test_cleanup_requires_exact_confirmation(monkeypatch):
    scanner = FakeScanner()
    monkeypatch.setattr(core, "_scanner", lambda threshold: scanner)
    result = core.cleanup_cache("pip", "yes", 1)
    assert result["ok"] is False
    assert scanner.cleanup_calls == []


def test_cleanup_rejects_non_allowlisted_service(monkeypatch):
    scanner = FakeScanner()
    monkeypatch.setattr(core, "_scanner", lambda threshold: scanner)
    result = core.cleanup_cache("docker", core.CONFIRMATION, 1)
    assert result["ok"] is False
    assert scanner.cleanup_calls == []


def test_cleanup_rejects_path_not_classified_safe(monkeypatch):
    scanner = FakeScanner(entries=[Entry("/var/lib/not-cache", risk_level="dangerous")])
    monkeypatch.setattr(core, "_scanner", lambda threshold: scanner)
    monkeypatch.setattr(core, "_service_entries", lambda obj, service: obj.entries)
    result = core.cleanup_cache("pip", core.CONFIRMATION, 1)
    assert result["ok"] is False
    assert scanner.cleanup_calls == []


def test_external_command_dry_runs_at_urirun_boundary(monkeypatch):
    scanner = FakeScanner()
    monkeypatch.setattr(core, "_scanner", lambda threshold: scanner)
    monkeypatch.setattr(core, "_service_entries", lambda obj, service: obj.entries)
    envelope = v2.run(
        "fixos://host/storage/command/cleanup-cache",
        core.conn.registry(),
        payload={"service": "pip", "confirm": core.CONFIRMATION},
        mode="dry-run",
    )
    assert envelope["ok"] is True
    assert envelope["result"]["simulated"] is True
    assert scanner.cleanup_calls == []


def test_external_command_executes_once_after_all_gates(monkeypatch):
    scanner = FakeScanner()
    monkeypatch.setattr(core, "_scanner", lambda threshold: scanner)
    monkeypatch.setattr(core, "_service_entries", lambda obj, service: obj.entries)
    result = core.cleanup_cache("pip", core.CONFIRMATION)
    assert result["ok"] is True
    assert result["freedGb"] == 0.2
    assert scanner.cleanup_calls == [("pip", False)]
