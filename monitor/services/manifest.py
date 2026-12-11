from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone as dt_timezone

from django.utils import timezone

from monitor.models import Baseline, BaselineEntry, Profile
from monitor.services.scanner import ScanValidationError, validate_root_path, get_allowed_roots


MANIFEST_VERSION = "1"


def export_baseline_manifest(baseline: Baseline) -> dict:
    profile = baseline.profile
    entries = []
    for e in baseline.entries.all().order_by("root_path", "relative_path"):
        entries.append({
            "root_path": e.root_path,
            "relative_path": e.relative_path,
            "size": e.size,
            "sha256": e.sha256,
            "sha512": e.sha512,
            "mtime_ns": e.mtime_ns,
            "mtime_iso": e.mtime_iso.astimezone(dt_timezone.utc).isoformat().replace("+00:00", "Z"),
            "is_symlink": e.is_symlink,
        })
    return {
        "format": "filesentinel-baseline",
        "manifest_version": MANIFEST_VERSION,
        "exported_at": timezone.now().astimezone(dt_timezone.utc).isoformat().replace("+00:00", "Z"),
        "profile": {
            "name": profile.name,
            "description": profile.description,
            "roots": profile.roots,
            "exclusion_patterns": profile.exclusions,
            "hash_algorithm": baseline.hash_algorithm,
            "max_file_size_mb": profile.max_file_size_mb,
        },
        "baseline": {
            "name": baseline.name,
            "notes": baseline.notes,
            "created_at": baseline.created_at.astimezone(dt_timezone.utc).isoformat().replace("+00:00", "Z"),
            "file_count": baseline.file_count,
            "total_bytes": baseline.total_bytes,
        },
        "entries": entries,
    }


def _require_str(data: dict, key: str, *, allow_empty: bool = False) -> str:
    val = data.get(key)
    if not isinstance(val, str):
        raise ScanValidationError(f"Manifest field '{key}' must be a string.")
    if not allow_empty and not val.strip():
        raise ScanValidationError(f"Manifest field '{key}' cannot be empty.")
    return val


def import_baseline_manifest(profile: Profile, manifest: dict, *, name_override: str = "", notes_override: str = "", make_current: bool = False) -> Baseline:
    if not isinstance(manifest, dict):
        raise ScanValidationError("Manifest must be a JSON object.")
    if manifest.get("format") != "filesentinel-baseline":
        raise ScanValidationError("Unsupported manifest format.")
    version = str(manifest.get("manifest_version", ""))
    if version != MANIFEST_VERSION:
        raise ScanValidationError(f"Unsupported manifest version: {version!r}.")

    b = manifest.get("baseline")
    p = manifest.get("profile")
    entries = manifest.get("entries")
    if not isinstance(b, dict) or not isinstance(p, dict) or not isinstance(entries, list):
        raise ScanValidationError("Manifest is missing required sections.")

    algo = _require_str(p, "hash_algorithm")
    if algo not in {"sha256", "sha512"}:
        raise ScanValidationError("Manifest hash algorithm is invalid.")

    name = name_override.strip() or _require_str(b, "name")
    notes = notes_override if notes_override else str(b.get("notes") or "")

    allowed_roots = get_allowed_roots()
    profile_roots = [str(r.resolve()) for r in [validate_root_path(rp, allowed_roots) for rp in profile.roots]]
    # Also allow roots declared in manifest only if they are within allowed roots AND within profile roots.
    # Import is scoped to the selected profile.
    allowed_root_set = {(r.lower() if os_name() == "nt" else r) for r in profile_roots}

    cleaned = []
    seen = set()
    total_bytes = 0
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ScanValidationError(f"Entry {i} is invalid.")
        root_path = _require_str(entry, "root_path")
        relative_path = _require_str(entry, "relative_path")
        # validate paths
        try:
            root_resolved = validate_root_path(root_path, allowed_roots)
        except ScanValidationError as exc:
            raise ScanValidationError(f"Entry {i} root_path is not allowed: {exc}") from exc
        root_resolved_str = str(root_resolved)
        root_key = root_resolved_str.lower() if os_name() == "nt" else root_resolved_str
        if root_key not in allowed_root_set:
            raise ScanValidationError(f"Entry {i} root_path is not within this profile's configured roots.")

        rel = validate_relative_path(relative_path)
        key = (root_key, rel.lower() if os_name() == "nt" else rel)
        if key in seen:
            raise ScanValidationError(f"Duplicate manifest entry: {relative_path}")
        seen.add(key)

        size = entry.get("size")
        mtime_ns = entry.get("mtime_ns")
        if not isinstance(size, int) or size < 0:
            raise ScanValidationError(f"Entry {i} has invalid size.")
        if not isinstance(mtime_ns, int) or mtime_ns < 0:
            raise ScanValidationError(f"Entry {i} has invalid mtime_ns.")
        mtime_iso_raw = _require_str(entry, "mtime_iso")
        try:
            mtime_iso = datetime.fromisoformat(mtime_iso_raw.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ScanValidationError(f"Entry {i} has invalid mtime_iso.") from exc
        if timezone.is_naive(mtime_iso):
            mtime_iso = timezone.make_aware(mtime_iso, dt_timezone.utc)

        sha256 = str(entry.get("sha256") or "")
        sha512 = str(entry.get("sha512") or "")
        if sha256 and (len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256.lower())):
            raise ScanValidationError(f"Entry {i} has invalid sha256.")
        if sha512 and (len(sha512) != 128 or any(c not in "0123456789abcdef" for c in sha512.lower())):
            raise ScanValidationError(f"Entry {i} has invalid sha512.")
        if algo == "sha256" and not sha256:
            raise ScanValidationError(f"Entry {i} is missing sha256 required by manifest algorithm.")
        if algo == "sha512" and not sha512:
            raise ScanValidationError(f"Entry {i} is missing sha512 required by manifest algorithm.")

        cleaned.append({
            "root_path": root_resolved_str,
            "relative_path": rel,
            "size": size,
            "sha256": sha256.lower(),
            "sha512": sha512.lower(),
            "mtime_ns": mtime_ns,
            "mtime_iso": mtime_iso,
            "is_symlink": bool(entry.get("is_symlink", False)),
        })
        total_bytes += size

    from django.db import transaction
    with transaction.atomic():
        if make_current:
            Baseline.objects.filter(profile=profile, is_current=True).update(is_current=False)
        baseline = Baseline.objects.create(
            profile=profile,
            name=name,
            notes=notes,
            hash_algorithm=algo,
            is_current=make_current,
            file_count=len(cleaned),
            total_bytes=total_bytes,
            manifest_version=MANIFEST_VERSION,
        )
        BaselineEntry.objects.bulk_create([
            BaselineEntry(baseline=baseline, **c) for c in cleaned
        ], batch_size=500)
    return baseline


def os_name():
    import os
    return os.name


def validate_relative_path(rel: str) -> str:
    if not isinstance(rel, str) or not rel.strip():
        raise ScanValidationError("Relative path cannot be empty.")
    if "\x00" in rel:
        raise ScanValidationError("Relative path contains invalid characters.")
    # Normalize separators and reject traversal.
    rel_clean = rel.replace("\\", "/").strip()
    # Disallow absolute paths / drive letters / UNC
    from pathlib import PurePosixPath, PureWindowsPath
    p = PureWindowsPath(rel_clean)
    if p.is_absolute() or p.drive or rel_clean.startswith("/"):
        raise ScanValidationError(f"Manifest entry path must be relative: {rel}")
    parts = [part for part in rel_clean.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ScanValidationError(f"Manifest entry path escapes root: {rel}")
    if not parts:
        raise ScanValidationError("Relative path cannot be empty.")
    # Reconstruct normalized POSIX path
    safe = "/".join(parts)
    return safe
