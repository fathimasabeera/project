from __future__ import annotations

import csv
import fnmatch
import hashlib
import json
import logging
import os
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Iterable

from django.conf import settings
from django.db import close_old_connections, transaction
from django.utils import timezone

from monitor.models import Baseline, BaselineEntry, Profile, ScanFileResult, ScanRun

logger = logging.getLogger(__name__)

CHUNK_SIZE = 1024 * 1024  # 1 MiB


class ScanValidationError(ValueError):
    pass


@dataclass
class ScanSummary:
    total_files: int = 0
    processed_files: int = 0
    total_bytes: int = 0
    added: int = 0
    modified: int = 0
    missing: int = 0
    unchanged: int = 0
    unreadable: int = 0
    errors: list[str] = field(default_factory=list)


def get_allowed_roots() -> list[Path]:
    roots = getattr(settings, "FILESENTINEL_ALLOWED_ROOTS", [])
    resolved: list[Path] = []
    for r in roots:
        try:
            resolved.append(Path(r).expanduser().resolve())
        except Exception:
            continue
    return resolved


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except Exception:
        return False


def validate_root_path(raw_path: str, allowed_roots: list[Path] | None = None) -> Path:
    if not raw_path or not raw_path.strip():
        raise ScanValidationError("Path cannot be empty.")
    raw = raw_path.strip()
    if "\x00" in raw:
        raise ScanValidationError("Path contains invalid characters.")
    path = Path(raw).expanduser()
    if not path.is_absolute():
        raise ScanValidationError(f"Path must be absolute: {raw}")
    try:
        resolved = path.resolve(strict=False)
    except Exception as exc:
        raise ScanValidationError(f"Path could not be resolved: {raw}") from exc

    allowed = allowed_roots if allowed_roots is not None else get_allowed_roots()
    if not allowed:
        raise ScanValidationError("No allowed scan roots are configured. Set FILESENTINEL_ALLOWED_ROOTS.")
    if not any(_is_relative_to(resolved, root) for root in allowed):
        allowed_display = ", ".join(str(r) for r in allowed)
        raise ScanValidationError(
            f"Path is outside allowed scan roots: {resolved}. Allowed roots: {allowed_display}"
        )
    if not resolved.exists():
        raise ScanValidationError(f"Path does not exist: {resolved}")
    return resolved


def validate_profile_roots(profile: Profile) -> list[Path]:
    roots: list[Path] = []
    seen: set[str] = set()
    for raw in profile.roots:
        resolved = validate_root_path(raw)
        key = str(resolved).lower() if os.name == "nt" else str(resolved)
        if key in seen:
            continue
        seen.add(key)
        roots.append(resolved)
    if not roots:
        raise ScanValidationError("At least one scan root is required.")
    return roots


def normalize_relative_path(path: Path) -> str:
    return path.as_posix()


def _match_exclusion(rel_posix: str, name: str, patterns: Iterable[str]) -> str | None:
    from pathlib import PurePosixPath

    rel_path = PurePosixPath(rel_posix)
    for pattern in patterns:
        p = pattern.strip().replace("\\", "/")
        if not p:
            continue
        # Direct match against full relative path and basename.
        if fnmatch.fnmatch(rel_posix, p) or fnmatch.fnmatch(name, p):
            return pattern
        # pathlib match handles ** patterns on modern Python.
        try:
            if rel_path.match(p):
                return pattern
            if p.startswith("**/") and rel_path.match(p[3:]):
                return pattern
        except Exception:
            pass
        # Directory prefix patterns like ".git/**", "sub/**", "**/sub/**".
        if p.endswith("/**"):
            prefix = p[:-3].rstrip("/")
            if rel_posix == prefix or rel_posix.startswith(prefix + "/"):
                return pattern
            if prefix.startswith("**/"):
                inner = prefix[3:]
                if rel_posix == inner or rel_posix.startswith(inner + "/") or f"/{inner}/" in f"/{rel_posix}/":
                    return pattern
    return None


def hash_file(path: Path, algorithm: str) -> dict[str, str]:
    algo = algorithm.lower()
    if algo not in {"sha256", "sha512"}:
        raise ScanValidationError(f"Unsupported hash algorithm: {algorithm}")
    hasher = hashlib.new(algo)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            hasher.update(chunk)
    return {algo: hasher.hexdigest()}


def _safe_stat(path: Path):
    return os.lstat(path)


def _file_mtime(st) -> tuple[int, datetime]:
    mtime_ns = getattr(st, "st_mtime_ns", int(st.st_mtime * 1_000_000_000))
    mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=dt_timezone.utc)
    return mtime_ns, mtime_iso


def _skip_entry(root_path: str, relative_path: str, message: str, *, excluded: bool = False, is_symlink: bool = False, size=None, mtime_ns=None, mtime_iso=None) -> dict:
    return {
        "root_path": root_path,
        "relative_path": relative_path,
        "status": ScanFileResult.Status.UNREADABLE,
        "error_message": message,
        "was_excluded": excluded,
        "is_symlink": is_symlink,
        "size": size,
        "mtime_ns": mtime_ns,
        "mtime_iso": mtime_iso,
    }


def _symlink_target_within_roots(link_path: Path, roots: list[Path]) -> bool:
    try:
        target = link_path.resolve(strict=False)
    except Exception:
        return False
    return any(_is_relative_to(target, root) for root in roots)


def _digest_for_algorithm(entry_or_result, algorithm: str) -> str:
    algo = algorithm.lower()
    if algo == "sha512":
        return getattr(entry_or_result, "sha512", "") or ""
    return getattr(entry_or_result, "sha256", "") or ""


def collect_file_inventory(profile: Profile, roots: list[Path]) -> tuple[list[dict], list[dict]]:
    files: list[dict] = []
    skipped: list[dict] = []
    exclusions = profile.exclusions
    max_bytes = int(profile.max_file_size_mb) * 1024 * 1024
    seen_keys: set[tuple[str, str]] = set()

    for root in roots:
        root_resolved = root.resolve()
        root_str = str(root_resolved)
        if root_resolved.is_file():
            candidates = [(root_resolved, Path(root_resolved.name))]
        else:
            candidates = []
            try:
                for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
                    dir_path = Path(dirpath)
                    kept_dirs = []
                    for d in sorted(dirnames):
                        full = dir_path / d
                        try:
                            rel = full.relative_to(root_resolved)
                        except Exception:
                            continue
                        rel_posix = normalize_relative_path(rel)
                        if not profile.include_hidden and d.startswith("."):
                            skipped.append(_skip_entry(root_str, rel_posix, "Hidden directory excluded by profile setting.", excluded=True))
                            continue
                        pattern = _match_exclusion(rel_posix, d, exclusions)
                        if pattern:
                            skipped.append(_skip_entry(root_str, rel_posix, f"Excluded by pattern: {pattern}", excluded=True))
                            continue
                        try:
                            os.lstat(full)
                        except OSError as exc:
                            skipped.append(_skip_entry(root_str, rel_posix, f"Cannot stat directory: {exc}"))
                            continue
                        if os.path.islink(full):
                            target_ok = _symlink_target_within_roots(full, [root_resolved])
                            msg = "Symlinked directory not followed." if target_ok else "Symlinked directory points outside the scan root and was not followed."
                            skipped.append(_skip_entry(root_str, rel_posix, msg, excluded=True, is_symlink=True))
                            continue
                        kept_dirs.append(d)
                    dirnames[:] = kept_dirs

                    for name in sorted(filenames):
                        full = dir_path / name
                        try:
                            rel = full.relative_to(root_resolved)
                        except Exception:
                            continue
                        candidates.append((full, rel))
            except OSError as exc:
                skipped.append(_skip_entry(root_str, ".", f"Cannot enumerate root: {exc}"))
                continue

        for full, rel in candidates:
            rel_posix = normalize_relative_path(rel)
            key = (root_str.lower() if os.name == "nt" else root_str, rel_posix.lower() if os.name == "nt" else rel_posix)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            name = full.name
            if not profile.include_hidden and name.startswith("."):
                skipped.append(_skip_entry(root_str, rel_posix, "Hidden file excluded by profile setting.", excluded=True))
                continue
            pattern = _match_exclusion(rel_posix, name, exclusions)
            if pattern:
                skipped.append(_skip_entry(root_str, rel_posix, f"Excluded by pattern: {pattern}", excluded=True))
                continue
            try:
                st = _safe_stat(full)
            except OSError as exc:
                skipped.append(_skip_entry(root_str, rel_posix, f"Cannot stat file: {exc}"))
                continue

            if os.path.islink(full):
                target_ok = _symlink_target_within_roots(full, [root_resolved])
                if not target_ok:
                    skipped.append(_skip_entry(root_str, rel_posix, "Symlink points outside the scan root and was not followed.", excluded=True, is_symlink=True))
                    continue
                if not profile.follow_symlinks:
                    skipped.append(_skip_entry(root_str, rel_posix, "Symlink not followed (profile setting).", excluded=True, is_symlink=True))
                    continue
                try:
                    real = full.resolve(strict=True)
                    real_st = real.stat()
                except OSError as exc:
                    skipped.append(_skip_entry(root_str, rel_posix, f"Cannot resolve symlink target: {exc}", is_symlink=True))
                    continue
                if not real.is_file():
                    skipped.append(_skip_entry(root_str, rel_posix, "Symlink target is not a regular file; skipped.", excluded=True, is_symlink=True))
                    continue
                size = real_st.st_size
                mtime_ns, mtime_iso = _file_mtime(real_st)
                if size > max_bytes:
                    skipped.append(_skip_entry(root_str, rel_posix, f"File exceeds max size ({profile.max_file_size_mb} MB).", excluded=True, is_symlink=True, size=size))
                    continue
                files.append({
                    "root_path": root_str,
                    "relative_path": rel_posix,
                    "absolute_path": real,
                    "size": size,
                    "mtime_ns": mtime_ns,
                    "mtime_iso": mtime_iso,
                    "is_symlink": True,
                })
                continue

            if not os.path.isfile(full):
                if os.path.isdir(full):
                    continue
                skipped.append(_skip_entry(root_str, rel_posix, "Not a regular file; skipped.", excluded=True))
                continue

            size = st.st_size
            mtime_ns, mtime_iso = _file_mtime(st)
            if size > max_bytes:
                skipped.append(_skip_entry(root_str, rel_posix, f"File exceeds max size ({profile.max_file_size_mb} MB).", excluded=True, size=size, mtime_ns=mtime_ns, mtime_iso=mtime_iso))
                continue

            files.append({
                "root_path": root_str,
                "relative_path": rel_posix,
                "absolute_path": full,
                "size": size,
                "mtime_ns": mtime_ns,
                "mtime_iso": mtime_iso,
                "is_symlink": False,
            })

    files.sort(key=lambda x: (x["root_path"].lower() if os.name == "nt" else x["root_path"], x["relative_path"].lower() if os.name == "nt" else x["relative_path"]))
    return files, skipped


def _load_baseline_map(baseline: Baseline) -> dict[tuple[str, str], BaselineEntry]:
    entries = {}
    for e in baseline.entries.all().iterator(chunk_size=1000):
        key = (e.root_path.lower() if os.name == "nt" else e.root_path, e.relative_path.lower() if os.name == "nt" else e.relative_path)
        entries[key] = e
    return entries


def create_baseline_from_scan(profile: Profile, scan: ScanRun, *, name: str, notes: str = "", make_current: bool = True) -> Baseline:
    if scan.profile_id != profile.id:
        raise ScanValidationError("Scan does not belong to this profile.")
    if scan.status not in {ScanRun.Status.COMPLETED, ScanRun.Status.COMPLETED_WITH_ERRORS}:
        raise ScanValidationError("Baseline can only be created from a completed scan.")
    with transaction.atomic():
        if make_current:
            Baseline.objects.filter(profile=profile, is_current=True).update(is_current=False)
        baseline = Baseline.objects.create(
            profile=profile,
            name=name,
            notes=notes,
            hash_algorithm=scan.hash_algorithm,
            is_current=make_current,
            created_from_scan=scan,
            file_count=0,
            total_bytes=0,
        )
        entry_objs = []
        total_bytes = 0
        qs = scan.file_results.filter(
            status__in=[ScanFileResult.Status.ADDED, ScanFileResult.Status.MODIFIED, ScanFileResult.Status.UNCHANGED]
        ).exclude(sha256="", sha512="").order_by("root_path", "relative_path")
        for r in qs.iterator(chunk_size=500):
            entry_objs.append(BaselineEntry(
                baseline=baseline,
                root_path=r.root_path,
                relative_path=r.relative_path,
                size=r.size or 0,
                sha256=r.sha256,
                sha512=r.sha512,
                mtime_ns=r.mtime_ns or 0,
                mtime_iso=r.mtime_iso or timezone.now(),
                is_symlink=r.is_symlink,
            ))
            total_bytes += int(r.size or 0)
        BaselineEntry.objects.bulk_create(entry_objs, batch_size=500)
        baseline.file_count = len(entry_objs)
        baseline.total_bytes = total_bytes
        baseline.save(update_fields=["file_count", "total_bytes"])
        return baseline


def _update_progress(scan_id: int, *, processed: int, total: int, message: str) -> None:
    ScanRun.objects.filter(pk=scan_id).update(processed_files=processed, total_files=total, progress_message=message[:255])


def _is_cancelled(scan_id: int) -> bool:
    return ScanRun.objects.filter(pk=scan_id, cancel_requested=True).exists()


def run_scan(
    profile: Profile,
    *,
    baseline: Baseline | None = None,
    is_baseline: bool = False,
    trigger: str = ScanRun.Trigger.MANUAL,
    notes: str = "",
    baseline_name: str | None = None,
    make_current_baseline: bool = True,
) -> ScanRun:
    if baseline and baseline.profile_id != profile.id:
        raise ScanValidationError("Selected baseline does not belong to this profile.")
    roots = validate_profile_roots(profile)
    max_mb_limit = int(getattr(settings, "FILESENTINEL_MAX_FILE_SIZE_MB_LIMIT", 4096))
    if profile.max_file_size_mb <= 0 or profile.max_file_size_mb > max_mb_limit:
        raise ScanValidationError(f"Max file size must be between 1 and {max_mb_limit} MB.")

    scan = ScanRun.objects.create(
        profile=profile,
        baseline=baseline,
        status=ScanRun.Status.PENDING,
        trigger=trigger,
        is_baseline=is_baseline,
        hash_algorithm=profile.hash_algorithm,
        notes=notes,
        progress_message="Queued...",
    )
    return run_scan_existing(scan.pk, baseline_name=baseline_name, make_current_baseline=make_current_baseline, roots=roots)


def run_scan_existing(scan_id: int, *, baseline_name: str | None = None, make_current_baseline: bool = True, roots: list[Path] | None = None) -> ScanRun:
    """Execute a scan for an existing ScanRun row. Used by background worker and command."""
    close_old_connections()
    scan = ScanRun.objects.select_related("profile", "baseline").get(pk=scan_id)
    profile = scan.profile
    baseline = scan.baseline
    is_baseline = scan.is_baseline
    notes = scan.notes
    started = timezone.now()
    summary = ScanSummary()
    fatal_error = ""
    was_cancelled = False
    created_baseline = None

    try:
        if roots is None:
            roots = validate_profile_roots(profile)
        max_mb_limit = int(getattr(settings, "FILESENTINEL_MAX_FILE_SIZE_MB_LIMIT", 4096))
        if profile.max_file_size_mb <= 0 or profile.max_file_size_mb > max_mb_limit:
            raise ScanValidationError(f"Max file size must be between 1 and {max_mb_limit} MB.")

        ScanRun.objects.filter(pk=scan.pk).update(
            status=ScanRun.Status.RUNNING,
            started_at=started,
            progress_message="Collecting file inventory...",
            error_message="",
        )

        files, skipped = collect_file_inventory(profile, roots)
        scannable_total = len(files)
        ScanRun.objects.filter(pk=scan.pk).update(total_files=scannable_total, progress_message=f"Found {scannable_total} files to scan.")

        skipped_results = []
        for s in skipped:
            skipped_results.append(ScanFileResult(
                scan=scan,
                status=s["status"],
                root_path=s["root_path"],
                relative_path=s["relative_path"],
                size=s.get("size"),
                mtime_ns=s.get("mtime_ns"),
                mtime_iso=s.get("mtime_iso"),
                error_message=s.get("error_message", ""),
                is_symlink=s.get("is_symlink", False),
                was_excluded=s.get("was_excluded", False),
            ))
            summary.unreadable += 1
            if s.get("error_message"):
                summary.errors.append(f"{s['relative_path']}: {s['error_message']}")
        if skipped_results:
            ScanFileResult.objects.bulk_create(skipped_results, batch_size=500)

        baseline_map = _load_baseline_map(baseline) if baseline else {}
        seen_keys: set[tuple[str, str]] = set()

        for index, info in enumerate(files, start=1):
            if _is_cancelled(scan.pk):
                was_cancelled = True
                break

            root_path = info["root_path"]
            rel = info["relative_path"]
            key = (root_path.lower() if os.name == "nt" else root_path, rel.lower() if os.name == "nt" else rel)
            seen_keys.add(key)
            abs_path = info["absolute_path"]
            base_entry = baseline_map.get(key)

            # Fast scan optimization (opt-in): skip hashing when baseline size+mtime match.
            # Tradeoff: detects metadata-preserving content changes only when hashing runs (default).
            if (
                profile.fast_scan
                and base_entry is not None
                and not is_baseline
                and int(base_entry.size) == int(info["size"])
                and int(base_entry.mtime_ns) == int(info["mtime_ns"])
            ):
                result = ScanFileResult.objects.create(
                    scan=scan,
                    status=ScanFileResult.Status.UNCHANGED,
                    root_path=root_path,
                    relative_path=rel,
                    size=info["size"],
                    mtime_ns=info["mtime_ns"],
                    mtime_iso=info["mtime_iso"],
                    is_symlink=info["is_symlink"],
                    sha256=base_entry.sha256,
                    sha512=base_entry.sha512,
                    baseline_size=base_entry.size,
                    baseline_mtime_iso=base_entry.mtime_iso,
                    baseline_sha256=base_entry.sha256,
                    baseline_sha512=base_entry.sha512,
                )
                summary.unchanged += 1
                summary.processed_files += 1
                summary.total_bytes += int(info["size"])
            else:
                try:
                    digest = hash_file(abs_path, profile.hash_algorithm)
                    try:
                        post_st = _safe_stat(abs_path)
                        post_size = post_st.st_size
                        post_mtime_ns, post_mtime_iso = _file_mtime(post_st)
                    except OSError:
                        post_size = info["size"]
                        post_mtime_ns = info["mtime_ns"]
                        post_mtime_iso = info["mtime_iso"]

                    changed_during_read = (post_size != info["size"] or post_mtime_ns != info["mtime_ns"])
                    error_message = ""
                    if changed_during_read:
                        error_message = "File changed during scan (size or mtime changed after hashing). Recorded hash may not match latest content; rescan recommended."
                        summary.errors.append(f"{rel}: changed during scan")

                    if base_entry is not None:
                        base_digest = _digest_for_algorithm(base_entry, profile.hash_algorithm)
                        new_digest = digest.get(profile.hash_algorithm, "")
                        if base_digest and new_digest and base_digest != new_digest:
                            status = ScanFileResult.Status.MODIFIED
                        elif base_digest == new_digest:
                            status = ScanFileResult.Status.UNCHANGED
                        else:
                            status = ScanFileResult.Status.MODIFIED
                            if not error_message:
                                error_message = "Baseline digest missing for selected algorithm; marked as modified for review."
                    else:
                        status = ScanFileResult.Status.ADDED

                    ScanFileResult.objects.create(
                        scan=scan,
                        status=status,
                        root_path=root_path,
                        relative_path=rel,
                        size=post_size,
                        mtime_ns=post_mtime_ns,
                        mtime_iso=post_mtime_iso,
                        sha256=digest.get("sha256", ""),
                        sha512=digest.get("sha512", ""),
                        baseline_size=base_entry.size if base_entry else None,
                        baseline_mtime_iso=base_entry.mtime_iso if base_entry else None,
                        baseline_sha256=base_entry.sha256 if base_entry else "",
                        baseline_sha512=base_entry.sha512 if base_entry else "",
                        error_message=error_message,
                        is_symlink=info["is_symlink"],
                    )

                    if status == ScanFileResult.Status.ADDED:
                        summary.added += 1
                    elif status == ScanFileResult.Status.MODIFIED:
                        summary.modified += 1
                    else:
                        summary.unchanged += 1
                    summary.processed_files += 1
                    summary.total_bytes += int(post_size)
                except FileNotFoundError:
                    if base_entry is not None:
                        ScanFileResult.objects.create(
                            scan=scan, status=ScanFileResult.Status.MISSING, root_path=root_path, relative_path=rel,
                            baseline_size=base_entry.size, baseline_mtime_iso=base_entry.mtime_iso,
                            baseline_sha256=base_entry.sha256, baseline_sha512=base_entry.sha512,
                            error_message="File was listed but could not be read (deleted during scan).",
                        )
                        summary.missing += 1
                    else:
                        ScanFileResult.objects.create(
                            scan=scan, status=ScanFileResult.Status.UNREADABLE, root_path=root_path, relative_path=rel,
                            error_message="File disappeared before it could be hashed.",
                        )
                        summary.unreadable += 1
                        summary.errors.append(f"{rel}: disappeared before hashing")
                    summary.processed_files += 1
                except PermissionError as exc:
                    ScanFileResult.objects.create(
                        scan=scan, status=ScanFileResult.Status.UNREADABLE, root_path=root_path, relative_path=rel,
                        size=info.get("size"), mtime_ns=info.get("mtime_ns"), mtime_iso=info.get("mtime_iso"),
                        baseline_size=base_entry.size if base_entry else None,
                        baseline_mtime_iso=base_entry.mtime_iso if base_entry else None,
                        baseline_sha256=base_entry.sha256 if base_entry else "",
                        baseline_sha512=base_entry.sha512 if base_entry else "",
                        error_message=f"Permission denied: {exc}", is_symlink=info["is_symlink"],
                    )
                    summary.unreadable += 1
                    summary.errors.append(f"{rel}: permission denied")
                    summary.processed_files += 1
                except OSError as exc:
                    ScanFileResult.objects.create(
                        scan=scan, status=ScanFileResult.Status.UNREADABLE, root_path=root_path, relative_path=rel,
                        size=info.get("size"), mtime_ns=info.get("mtime_ns"), mtime_iso=info.get("mtime_iso"),
                        baseline_size=base_entry.size if base_entry else None,
                        baseline_mtime_iso=base_entry.mtime_iso if base_entry else None,
                        baseline_sha256=base_entry.sha256 if base_entry else "",
                        baseline_sha512=base_entry.sha512 if base_entry else "",
                        error_message=f"Read error: {exc}", is_symlink=info["is_symlink"],
                    )
                    summary.unreadable += 1
                    summary.errors.append(f"{rel}: read error")
                    summary.processed_files += 1

            if index % 10 == 0 or index == scannable_total:
                _update_progress(scan.pk, processed=index, total=scannable_total, message=f"Scanned {index} of {scannable_total} files...")

        if not was_cancelled and baseline_map:
            for key, base_entry in baseline_map.items():
                if key in seen_keys:
                    continue
                ScanFileResult.objects.create(
                    scan=scan,
                    status=ScanFileResult.Status.MISSING,
                    root_path=base_entry.root_path,
                    relative_path=base_entry.relative_path,
                    baseline_size=base_entry.size,
                    baseline_mtime_iso=base_entry.mtime_iso,
                    baseline_sha256=base_entry.sha256,
                    baseline_sha512=base_entry.sha512,
                )
                summary.missing += 1

    except ScanValidationError as exc:
        fatal_error = str(exc)
    except Exception as exc:
        logger.exception("Scan failed for scan_id=%s", scan_id)
        fatal_error = str(exc)
    finally:
        finished = timezone.now()
        duration = (finished - started).total_seconds()
        close_old_connections()
        scan = ScanRun.objects.get(pk=scan_id)
        if scan.cancel_requested:
            was_cancelled = True
        if fatal_error:
            scan.status = ScanRun.Status.FAILED
            scan.error_message = fatal_error
            scan.progress_message = "Scan failed."
        elif was_cancelled:
            scan.status = ScanRun.Status.CANCELLED
            scan.progress_message = "Scan cancelled by user."
        else:
            scan.status = ScanRun.Status.COMPLETED_WITH_ERRORS if (summary.unreadable > 0 or summary.errors) else ScanRun.Status.COMPLETED
            scan.progress_message = "Scan completed."
            if summary.errors and not scan.error_message:
                scan.error_message = "; ".join(summary.errors[:5])
                if len(summary.errors) > 5:
                    scan.error_message += f" (+{len(summary.errors)-5} more)"
        scan.started_at = scan.started_at or started
        scan.finished_at = finished
        scan.duration_seconds = duration
        scan.total_files = scan.total_files or scannable_total if 'scannable_total' in locals() else scan.total_files
        scan.processed_files = summary.processed_files
        scan.total_bytes = summary.total_bytes
        scan.added_count = summary.added
        scan.modified_count = summary.modified
        scan.missing_count = summary.missing
        scan.unchanged_count = summary.unchanged
        scan.unreadable_count = summary.unreadable
        scan.save()

    if is_baseline and scan.status in {ScanRun.Status.COMPLETED, ScanRun.Status.COMPLETED_WITH_ERRORS}:
        name = baseline_name or timezone.localtime().strftime("Baseline %Y-%m-%d %H:%M:%S")
        try:
            created_baseline = create_baseline_from_scan(profile, scan, name=name, notes=notes, make_current=make_current_baseline)
        except Exception as exc:
            logger.exception("Failed to create baseline from scan %s", scan.pk)
            ScanRun.objects.filter(pk=scan.pk).update(
                error_message=((scan.error_message + " ") if scan.error_message else "") + f"Baseline creation failed: {exc}"
            )
            scan.refresh_from_db()

    scan._created_baseline = created_baseline
    close_old_connections()
    return scan


def start_scan_background(profile, *, baseline=None, is_baseline=False, trigger="manual", notes="", baseline_name=None, make_current_baseline=True):
    """Validate and start a scan in a background thread. Returns the ScanRun."""
    validate_profile_roots(profile)
    max_mb_limit = int(getattr(settings, "FILESENTINEL_MAX_FILE_SIZE_MB_LIMIT", 4096))
    if profile.max_file_size_mb <= 0 or profile.max_file_size_mb > max_mb_limit:
        raise ScanValidationError(f"Max file size must be between 1 and {max_mb_limit} MB.")
    if baseline and baseline.profile_id != profile.id:
        raise ScanValidationError("Selected baseline does not belong to this profile.")

    scan = ScanRun.objects.create(
        profile=profile,
        baseline=baseline,
        status=ScanRun.Status.PENDING,
        trigger=trigger,
        is_baseline=is_baseline,
        hash_algorithm=profile.hash_algorithm,
        notes=notes,
        progress_message="Queued...",
    )

    # Synchronous mode is useful for tests, management-command style callers, or constrained environments.
    if getattr(settings, "FILESENTINEL_SCAN_SYNC", False):
        return run_scan_existing(scan_id=scan.pk, baseline_name=baseline_name, make_current_baseline=make_current_baseline)

    def _worker():
        close_old_connections()
        try:
            run_scan_existing(scan_id=scan.pk, baseline_name=baseline_name, make_current_baseline=make_current_baseline)
        finally:
            close_old_connections()

    t = threading.Thread(target=_worker, name=f"filesentinel-scan-{scan.pk}", daemon=True)
    t.start()
    return scan
