"""Bounded, path-safe case package generation.

A case package is a handoff/report bundle, not a second evidence store.  It
contains the generated reports, a hash manifest, and safe examination
metadata.  Original acquired bytes and derived media are deliberately not
copied into the package; their immutable hashes and physical ranges remain in
the manifest and can be exported separately.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict

from .reporting import write_report
from .security import PRIVATE_FILE_MODE, ensure_private_dir, harden_file, open_exclusive
from .storage import EvidenceStore, utc_now


_PACKAGE_VERSION = "1"


def _safe_package_value(value: Any) -> Any:
    """Remove host storage locations recursively before packaging metadata."""

    if isinstance(value, dict):
        return {
            key: _safe_package_value(item)
            for key, item in value.items()
            if not (isinstance(key, str) and (key == "path" or key.endswith("_path")))
        }
    if isinstance(value, list):
        return [_safe_package_value(item) for item in value]
    return value


def _read_report(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"report package source is unavailable: {type(error).__name__}") from error
    if not isinstance(value, dict):
        raise ValueError("report package source is not a JSON object")
    return _safe_package_value(value)


def _manifest(report: Dict[str, Any], package_generated_at: str) -> Dict[str, Any]:
    case = report.get("case", {})
    evidence = []
    for item in report.get("evidence", []):
        evidence.append({
            key: item.get(key)
            for key in (
                "id",
                "case_id",
                "original_name",
                "size",
                "md5",
                "sha256",
                "acquired_at",
                "source",
                "source_kind",
                "acquisition_method",
                "sector_size",
                "read_only",
            )
            if key in item
        })
    segments = []
    for item in report.get("evidence", []):
        for segment in item.get("segments", []):
            segments.append({
                key: segment.get(key)
                for key in (
                    "id",
                    "evidence_id",
                    "vendor",
                    "source",
                    "recovery_mode",
                    "state",
                    "channel",
                    "start_offset",
                    "end_offset",
                    "codec",
                    "confidence",
                    "source_sha256",
                    "payload_start_offset",
                    "payload_end_offset",
                    "created_at",
                )
                if key in segment
            })
    return {
        "package_type": "sentinel-case-handoff",
        "package_version": _PACKAGE_VERSION,
        "generated_at": package_generated_at,
        "tool": report.get("tool", {}),
        "case": {
            key: case.get(key)
            for key in ("id", "title", "investigator", "notes", "created_at", "status")
            if key in case
        },
        "evidence": evidence,
        "segments": segments,
        "chain_of_custody": report.get("chain_of_custody", {}),
        "artifact_policy": {
            "source_bytes_included": False,
            "derived_media_included": False,
            "description": "This package contains report metadata and hashes only. Original and derived bytes remain in protected case storage.",
        },
    }


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _zip_entries(manifest: Dict[str, Any], report_paths: Dict[str, Path]) -> Dict[str, bytes]:
    entries: Dict[str, bytes] = {
        "MANIFEST.json": json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"),
    }
    names = {
        "json": "reports/forensic-report.json",
        "html": "reports/forensic-report.html",
        "pdf": "reports/forensic-report.pdf",
    }
    for key, archive_name in names.items():
        path = report_paths[key]
        try:
            entries[archive_name] = path.read_bytes()
        except OSError as error:
            raise ValueError(f"report package source is unavailable: {type(error).__name__}") from error
    checksums = "".join(f"{_sha256(payload)}  {name}\n" for name, payload in sorted(entries.items()))
    entries["SHA256SUMS"] = checksums.encode("ascii")
    return entries


def create_case_package(store: EvidenceStore, case_id: str) -> Dict[str, Any]:
    """Generate an atomic report/manifest ZIP without copying evidence bytes."""

    store.require_case(case_id)
    report_result = write_report(store, case_id)
    report_paths = {
        "json": Path(str(report_result["json"])),
        "html": Path(str(report_result["html"])),
        "pdf": Path(str(report_result["pdf"])),
    }
    report = _read_report(report_paths["json"])
    generated_at = utc_now()
    manifest = _manifest(report, generated_at)
    entries = _zip_entries(manifest, report_paths)

    destination = package_path(store, case_id)
    package_dir = ensure_private_dir(destination.parent)
    filename = destination.name
    temporary = package_dir / f".{uuid.uuid4().hex}.zip.tmp"
    try:
        with open_exclusive(temporary, PRIVATE_FILE_MODE):
            pass
        with zipfile.ZipFile(temporary, mode="w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
            for name, payload in entries.items():
                archive.writestr(name, payload)
        harden_file(temporary, PRIVATE_FILE_MODE)
        os.replace(temporary, destination)
        harden_file(destination, PRIVATE_FILE_MODE)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass

    package_sha256 = _sha256_file(destination)
    store.record_audit(
        case_id,
        "case_package_created",
        {
            "filename": filename,
            "sha256": package_sha256,
            "size": destination.stat().st_size,
            "source_bytes_included": False,
        },
    )
    return {
        "case_id": case_id,
        "filename": filename,
        "size": destination.stat().st_size,
        "sha256": package_sha256,
        "path": str(destination),
        "entries": sorted(entries),
        "source_bytes_included": False,
    }


def package_path(store: EvidenceStore, case_id: str) -> Path:
    """Return the safe package path for a case without creating it."""

    if not isinstance(case_id, str) or not re.fullmatch(r"CASE-[A-Z0-9_-]{1,64}", case_id):
        raise ValueError("invalid case identifier")
    return store.exports_dir / "packages" / f"sentinel-{case_id.lower()}-case-package.zip"
