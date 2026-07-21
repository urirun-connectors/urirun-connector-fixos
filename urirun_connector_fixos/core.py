"""Safe FixOS bindings for storage diagnostics and guarded cache cleanup."""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

import urirun

from . import _urirun_compat

CONNECTOR_ID = "fixos"
conn = _urirun_compat.connector(CONNECTOR_ID, scheme="fixos", target="host")

CONFIRMATION = "CLEAN SAFE CACHE"
MIN_THRESHOLD_MB = 1
MAX_THRESHOLD_MB = 1024 * 1024
AUDIT_LOG_ENV = "URIRUN_FIXOS_AUDIT_LOG"
AUDIT_LOG_DEFAULT = "~/.urirun/logs/fixos-audit.jsonl"

# Intentionally narrower than FixOS' SAFE tier. These are rebuildable developer caches
# with no container, application, browser-profile, package-manager or user-data stores.
SAFE_CACHE_SERVICES = frozenset(
    {
        "bazel",
        "cargo",
        "ccache",
        "gh",
        "go",
        "gradle",
        "helm",
        "maven",
        "npm",
        "nvidia",
        "pip",
        "playwright",
        "pnpm",
        "poetry",
        "thumbnails",
        "uv",
        "yarn",
    }
)

QUERY_CONTRACT = {"effect": "query", "safe": True, "reversible": True}
CLEANUP_CONTRACT = {
    "effect": "command",
    "safe": False,
    "destructive": True,
    "reversible": False,
    "confirmation": CONFIRMATION,
}


def _fail(message: str, action: str, **extra: Any) -> dict[str, Any]:
    extra.pop("error", None)
    return urirun.fail(message, connector=CONNECTOR_ID, action=action, **extra)


def _installed_version(package: str) -> str:
    try:
        return version(package)
    except PackageNotFoundError:
        return ""


def _audit_path() -> Path:
    return Path(os.path.expanduser(os.environ.get(AUDIT_LOG_ENV, AUDIT_LOG_DEFAULT)))


def _audit(event: str, **fields: Any) -> str:
    """Append one secret-free decision record; telemetry must never break a route."""
    path = _audit_path()
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "connector": CONNECTOR_ID,
        "event": event,
        **fields,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        path.chmod(0o600)
    except Exception:  # noqa: BLE001
        return ""
    return str(path)


def _read_audit(limit: int) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 200))
    path = _audit_path()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()[-limit:]
    except FileNotFoundError:
        return []
    records = []
    for line in lines:
        try:
            value = json.loads(line)
        except (TypeError, ValueError):
            continue
        if isinstance(value, dict):
            records.append(value)
    return records


def _threshold(value: int) -> int:
    value = int(value)
    if not MIN_THRESHOLD_MB <= value <= MAX_THRESHOLD_MB:
        raise ValueError(
            f"threshold_mb must be between {MIN_THRESHOLD_MB} and {MAX_THRESHOLD_MB}"
        )
    return value


def _selected_services(value: str) -> list[str] | None:
    selected = sorted({item.strip().lower() for item in (value or "").split(",") if item.strip()})
    if not selected:
        return None

    from fixos.diagnostics.service_scanner import ServiceType

    known = {item.value for item in ServiceType}
    unknown = sorted(set(selected) - known)
    if unknown:
        raise ValueError(f"unknown FixOS services: {', '.join(unknown)}")
    return selected


def _scanner(threshold_mb: int):
    from fixos.diagnostics.service_scanner import ServiceDataScanner

    return ServiceDataScanner(threshold_mb=_threshold(threshold_mb))


def _service_entries(scanner: Any, service: str) -> list[Any]:
    from fixos.diagnostics.service_scanner import ServiceType

    try:
        service_type = ServiceType(service)
    except ValueError as exc:
        raise ValueError(f"unknown FixOS service: {service}") from exc
    return list(scanner.scan_service(service_type))


def _entry_dict(entry: Any) -> dict[str, Any]:
    """Serialize the stable FixOS ServiceDataInfo surface without shelling out."""
    service_type = getattr(entry, "service_type", "unknown")
    service_type = getattr(service_type, "value", service_type)
    return {
        "service_type": service_type,
        "name": entry.name,
        "path": entry.path,
        "size_mb": entry.size_mb,
        "size_gb": entry.size_gb,
        "description": entry.description,
        "can_cleanup": entry.can_cleanup,
        "cleanup_command": entry.cleanup_command,
        "preview_command": entry.preview_command,
        "safe_to_cleanup": entry.safe_to_cleanup,
        "risk_level": entry.risk_level,
        "impact": entry.impact,
        "items_count": entry.items_count,
        "details": entry.details,
    }


def _plan_for_selected(scanner: Any, selected: list[str]) -> dict[str, Any]:
    """Scan only requested services.

    FixOS 2.2.37 scans every known service before applying ``selected_services``.
    A URI call commonly has a 30 second isolation budget, so the adapter preserves
    FixOS' result schema while avoiding unrelated scans when a filter is supplied.
    """
    entries = [entry for service in selected for entry in _service_entries(scanner, service)]
    safe = [entry for entry in entries if entry.risk_level == "safe"]
    review = [entry for entry in entries if entry.risk_level == "review"]
    dangerous = [entry for entry in entries if entry.risk_level == "dangerous"]
    return {
        "threshold_mb": scanner.threshold_mb,
        "services_found": len(entries),
        "total_size_gb": round(sum(entry.size_gb for entry in entries), 2),
        "safe_cleanup_gb": round(sum(entry.size_gb for entry in safe), 2),
        "requires_review_gb": round(sum(entry.size_gb for entry in review), 2),
        "dangerous_gb": round(sum(entry.size_gb for entry in dangerous), 2),
        "services": [_entry_dict(entry) for entry in entries],
        "safe_to_cleanup": [_entry_dict(entry) for entry in safe],
        "requires_review": [_entry_dict(entry) for entry in review],
        "dangerous": [_entry_dict(entry) for entry in dangerous],
    }


def _validate_safe_target(scanner: Any, service: str) -> list[Any]:
    service = service.strip().lower()
    if service not in SAFE_CACHE_SERVICES:
        raise ValueError(
            f"service {service!r} is not in the conservative cache allow-list"
        )
    entries = _service_entries(scanner, service)
    if not entries:
        raise ValueError(f"no {service} cache found above the selected threshold")
    unsafe = [entry.path for entry in entries if entry.risk_level != "safe"]
    if unsafe:
        raise ValueError(
            f"FixOS did not classify every {service} path as safe: {', '.join(unsafe)}"
        )
    return entries


@conn.handler(
    "doctor/query/report",
    isolated=True,
    meta={"label": "Report FixOS connector readiness", "contract": QUERY_CONTRACT},
)
def doctor() -> dict[str, Any]:
    fixos_version = _installed_version("fixos")
    return urirun.ok(
        connector=CONNECTOR_ID,
        connectorVersion=_installed_version("urirun-connector-fixos") or "0.1.1",
        fixosVersion=fixos_version,
        status="ready" if fixos_version else "missing-fixos",
        llmRequired=False,
        genericShellExposed=False,
        cleanupConfirmation=CONFIRMATION,
        safeCacheServices=sorted(SAFE_CACHE_SERVICES),
        auditLog=str(_audit_path()),
    )


@conn.handler(
    "audit/query/recent",
    isolated=True,
    meta={"label": "Read recent sanitized FixOS audit records", "contract": QUERY_CONTRACT},
)
def audit_recent(limit: int = 50) -> dict[str, Any]:
    try:
        records = _read_audit(limit)
        return urirun.ok(
            connector=CONNECTOR_ID,
            auditLog=str(_audit_path()),
            count=len(records),
            records=records,
        )
    except Exception as exc:  # noqa: BLE001
        return _fail(str(exc), "audit-recent")


@conn.handler(
    "storage/query/status",
    isolated=True,
    meta={"label": "Read root filesystem capacity", "contract": QUERY_CONTRACT},
)
def storage_status() -> dict[str, Any]:
    try:
        total, used, free = shutil.disk_usage("/")
        gib = 1024**3
        percent = round((used / total) * 100, 2) if total else 0.0
        audit_log = _audit(
            "storage.status",
            filesystem="/",
            totalGb=round(total / gib, 2),
            usedGb=round(used / gib, 2),
            freeGb=round(free / gib, 2),
            usagePercent=percent,
        )
        return urirun.ok(
            connector=CONNECTOR_ID,
            filesystem="/",
            totalGb=round(total / gib, 2),
            usedGb=round(used / gib, 2),
            freeGb=round(free / gib, 2),
            usagePercent=percent,
            auditLog=audit_log,
        )
    except Exception as exc:  # noqa: BLE001
        return _fail(str(exc), "storage-status")


@conn.handler(
    "storage/query/plan",
    isolated=True,
    meta={"label": "Build a read-only FixOS cleanup plan", "contract": QUERY_CONTRACT},
)
def storage_plan(threshold_mb: int = 100, services: str = "") -> dict[str, Any]:
    try:
        scanner = _scanner(threshold_mb)
        selected = _selected_services(services)
        plan = (
            _plan_for_selected(scanner, selected)
            if selected
            else scanner.get_cleanup_plan()
        )
        audit_log = _audit(
            "storage.plan",
            thresholdMb=scanner.threshold_mb,
            selectedServices=selected or [],
            servicesFound=plan.get("services_found", 0),
            totalGb=plan.get("total_size_gb", 0),
            safeGb=plan.get("safe_cleanup_gb", 0),
            reviewGb=plan.get("requires_review_gb", 0),
            dangerousGb=plan.get("dangerous_gb", 0),
        )
        return urirun.ok(
            connector=CONNECTOR_ID,
            action="storage-plan",
            mutating=False,
            llmUsed=False,
            plan=plan,
            auditLog=audit_log,
        )
    except Exception as exc:  # noqa: BLE001
        return _fail(str(exc), "storage-plan")


@conn.handler(
    "storage/query/preview",
    isolated=True,
    meta={"label": "Preview one allow-listed cache cleanup", "contract": QUERY_CONTRACT},
)
def cleanup_preview(service: str, threshold_mb: int = 1) -> dict[str, Any]:
    service = (service or "").strip().lower()
    try:
        scanner = _scanner(threshold_mb)
        entries = _validate_safe_target(scanner, service)
        preview = scanner.cleanup_service(service, dry_run=True)
        paths = [entry.path for entry in entries]
        audit_log = _audit(
            "cleanup.preview",
            service=service,
            thresholdMb=scanner.threshold_mb,
            paths=paths,
            command=preview.get("output", ""),
            risk="safe",
        )
        return urirun.ok(
            connector=CONNECTOR_ID,
            action="cleanup-preview",
            mutating=False,
            service=service,
            paths=paths,
            preview=preview,
            requiredConfirmation=CONFIRMATION,
            auditLog=audit_log,
        )
    except Exception as exc:  # noqa: BLE001
        return _fail(str(exc), "cleanup-preview", service=service)


@conn.handler(
    "storage/command/cleanup-cache",
    isolated=True,
    external=True,
    meta={"label": "Clean one explicitly confirmed safe cache", "contract": CLEANUP_CONTRACT},
)
def cleanup_cache(
    service: str,
    confirm: str,
    threshold_mb: int = 1,
) -> dict[str, Any]:
    service = (service or "").strip().lower()
    if confirm != CONFIRMATION:
        _audit("cleanup.denied", service=service, reason="confirmation-mismatch")
        return _fail(
            f"confirmation must equal {CONFIRMATION!r}",
            "cleanup-cache",
            service=service,
        )
    try:
        scanner = _scanner(threshold_mb)
        entries = _validate_safe_target(scanner, service)
        before = round(sum(entry.size_gb for entry in entries), 3)
        result = scanner.cleanup_service(service, dry_run=False)
        if not result.get("success"):
            _audit(
                "cleanup.failed",
                service=service,
                paths=[entry.path for entry in entries],
                error=result.get("error") or "FixOS cleanup failed",
            )
            return _fail(
                result.get("error") or "FixOS cleanup failed",
                "cleanup-cache",
                service=service,
                fixosResult=result,
            )
        paths = [entry.path for entry in entries]
        audit_log = _audit(
            "cleanup.completed",
            service=service,
            paths=paths,
            beforeGb=before,
            freedGb=result.get("space_freed_gb", 0),
            returncode=result.get("returncode"),
        )
        return urirun.ok(
            connector=CONNECTOR_ID,
            action="cleanup-cache",
            service=service,
            paths=paths,
            beforeGb=before,
            freedGb=result.get("space_freed_gb", 0),
            fixosResult=result,
            auditLog=audit_log,
        )
    except Exception as exc:  # noqa: BLE001
        _audit("cleanup.denied", service=service, reason=str(exc))
        return _fail(str(exc), "cleanup-cache", service=service)


def urirun_bindings() -> dict[str, Any]:
    return conn.bindings()


def connector_manifest() -> dict[str, Any]:
    return conn.manifest(_urirun_compat.load_manifest(__package__))


def main(argv: list[str] | None = None) -> int:
    return conn.cli(argv, manifest_prose=_urirun_compat.load_manifest(__package__))


if __name__ == "__main__":
    raise SystemExit(main())
