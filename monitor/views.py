from __future__ import annotations

import csv
import json

from django.contrib import messages
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.utils.text import slugify
from django.views.decorators.http import require_GET, require_POST

from monitor.forms import BaselineImportForm, ProfileForm, ScanStartForm
from monitor.models import Baseline, Profile, ScanFileResult, ScanRun
from monitor.services.manifest import export_baseline_manifest, import_baseline_manifest
from monitor.services.scanner import ScanValidationError, start_scan_background


def _safe_next(request, fallback: str) -> str:
    nxt = request.POST.get("next") or request.GET.get("next") or ""
    if nxt.startswith("/") and not nxt.startswith("//"):
        return nxt
    return fallback


@require_GET
def dashboard(request):
    profiles = Profile.objects.all().order_by("name")
    profile_cards = []
    for profile in profiles:
        last_scan = profile.scans.order_by("-created_at").first()
        current = profile.current_baseline()
        profile_cards.append({
            "profile": profile,
            "last_scan": last_scan,
            "current_baseline": current,
        })
    recent_scans = ScanRun.objects.select_related("profile", "baseline").order_by("-created_at")[:10]
    recent_changes = ScanFileResult.objects.select_related("scan", "scan__profile").filter(
        status__in=[ScanFileResult.Status.ADDED, ScanFileResult.Status.MODIFIED, ScanFileResult.Status.MISSING, ScanFileResult.Status.UNREADABLE]
    ).order_by("-scan__created_at", "relative_path")[:12]
    counts = {
        "profiles": profiles.count(),
        "baselines": Baseline.objects.count(),
        "scans": ScanRun.objects.count(),
        "running": ScanRun.objects.filter(status__in=[ScanRun.Status.PENDING, ScanRun.Status.RUNNING]).count(),
    }
    return render(request, "monitor/dashboard.html", {
        "profile_cards": profile_cards,
        "recent_scans": recent_scans,
        "recent_changes": recent_changes,
        "counts": counts,
    })


def profile_create(request):
    if request.method == "POST":
        form = ProfileForm(request.POST)
        if form.is_valid():
            profile = form.save()
            messages.success(request, f"Profile '{profile.name}' created. Run an initial baseline scan to start monitoring.")
            return redirect("monitor:profile_detail", pk=profile.pk)
    else:
        form = ProfileForm()
    return render(request, "monitor/profile_form.html", {"form": form, "mode": "create"})


@require_GET
def profile_detail(request, pk: int):
    profile = get_object_or_404(Profile, pk=pk)
    scans = profile.scans.select_related("baseline").order_by("-created_at")[:10]
    baselines = profile.baselines.order_by("-created_at")
    scan_form = ScanStartForm(profile)
    import_form = BaselineImportForm()
    return render(request, "monitor/profile_detail.html", {
        "profile": profile,
        "scans": scans,
        "baselines": baselines,
        "scan_form": scan_form,
        "import_form": import_form,
        "current_baseline": profile.current_baseline(),
    })


def profile_edit(request, pk: int):
    profile = get_object_or_404(Profile, pk=pk)
    if request.method == "POST":
        form = ProfileForm(request.POST, instance=profile)
        if form.is_valid():
            form.save()
            messages.success(request, "Profile updated.")
            return redirect("monitor:profile_detail", pk=profile.pk)
    else:
        form = ProfileForm(instance=profile)
    return render(request, "monitor/profile_form.html", {"form": form, "mode": "edit", "profile": profile})


@require_POST
def profile_delete(request, pk: int):
    profile = get_object_or_404(Profile, pk=pk)
    name = profile.name
    profile.delete()
    messages.success(request, f"Profile '{name}' deleted.")
    return redirect("monitor:dashboard")


@require_POST
def scan_start(request, pk: int):
    profile = get_object_or_404(Profile, pk=pk)
    form = ScanStartForm(profile, request.POST)
    if not form.is_valid():
        scans = profile.scans.select_related("baseline").order_by("-created_at")[:10]
        baselines = profile.baselines.order_by("-created_at")
        import_form = BaselineImportForm()
        messages.error(request, "Could not start scan. Please fix the form errors.")
        return render(request, "monitor/profile_detail.html", {
            "profile": profile,
            "scans": scans,
            "baselines": baselines,
            "scan_form": form,
            "import_form": import_form,
            "current_baseline": profile.current_baseline(),
        }, status=400)

    mode = form.cleaned_data["mode"]
    baseline = form.cleaned_data.get("baseline")
    notes = form.cleaned_data.get("notes", "")
    baseline_name = form.cleaned_data.get("baseline_name") or ""
    make_current = bool(form.cleaned_data.get("make_current"))

    try:
        scan = start_scan_background(
            profile,
            baseline=baseline if mode == "compare" else None,
            is_baseline=(mode == "baseline"),
            trigger=ScanRun.Trigger.MANUAL,
            notes=notes,
            baseline_name=baseline_name or None,
            make_current_baseline=make_current,
        )
    except ScanValidationError as exc:
        messages.error(request, str(exc))
        return redirect("monitor:profile_detail", pk=profile.pk)
    except Exception:
        messages.error(request, "The scan could not be started. Check server logs for details.")
        return redirect("monitor:profile_detail", pk=profile.pk)

    messages.success(request, "Scan started. This page will update progress automatically.")
    return redirect("monitor:scan_detail", pk=scan.pk)


@require_GET
def scan_detail(request, pk: int):
    scan = get_object_or_404(ScanRun.objects.select_related("profile", "baseline"), pk=pk)
    results = scan.file_results.all()

    q = (request.GET.get("q") or "").strip()
    status = (request.GET.get("status") or "").strip()
    sort = (request.GET.get("sort") or "path").strip()

    if q:
        results = results.filter(Q(relative_path__icontains=q) | Q(error_message__icontains=q))
    allowed_statuses = {c for c, _ in ScanFileResult.Status.choices}
    if status in allowed_statuses:
        results = results.filter(status=status)

    sort_map = {
        "path": "relative_path",
        "-path": "-relative_path",
        "status": "status",
        "-status": "-status",
        "size": "size",
        "-size": "-size",
        "mtime": "mtime_iso",
        "-mtime": "-mtime_iso",
    }
    results = results.order_by(sort_map.get(sort, "relative_path"))

    paginator = Paginator(results, 100)
    page_obj = paginator.get_page(request.GET.get("page"))

    status_counts = {
        "added": scan.added_count,
        "modified": scan.modified_count,
        "missing": scan.missing_count,
        "unchanged": scan.unchanged_count,
        "unreadable": scan.unreadable_count,
    }

    return render(request, "monitor/scan_detail.html", {
        "scan": scan,
        "page_obj": page_obj,
        "q": q,
        "status_filter": status,
        "sort": sort,
        "status_counts": status_counts,
        "status_choices": ScanFileResult.Status.choices,
    })


@require_GET
def scan_status(request, pk: int):
    scan = get_object_or_404(ScanRun, pk=pk)
    return JsonResponse({
        "id": scan.pk,
        "status": scan.status,
        "is_running": scan.is_running,
        "processed_files": scan.processed_files,
        "total_files": scan.total_files,
        "progress_percent": scan.progress_percent,
        "progress_message": scan.progress_message,
        "added_count": scan.added_count,
        "modified_count": scan.modified_count,
        "missing_count": scan.missing_count,
        "unchanged_count": scan.unchanged_count,
        "unreadable_count": scan.unreadable_count,
        "error_message": scan.error_message,
        "finished": (not scan.is_running),
    })


@require_POST
def scan_cancel(request, pk: int):
    scan = get_object_or_404(ScanRun, pk=pk)
    if scan.is_running:
        scan.cancel_requested = True
        scan.progress_message = "Cancel requested..."
        scan.save(update_fields=["cancel_requested", "progress_message"])
        messages.info(request, "Cancel requested. The scan will stop safely after the current file.")
    else:
        messages.info(request, "Scan is not running.")
    return redirect(_safe_next(request, reverse("monitor:scan_detail", args=[scan.pk])))


@require_GET
def scan_file_detail(request, pk: int, file_pk: int):
    scan = get_object_or_404(ScanRun.objects.select_related("profile", "baseline"), pk=pk)
    result = get_object_or_404(ScanFileResult, pk=file_pk, scan=scan)
    return render(request, "monitor/scan_file_detail.html", {"scan": scan, "result": result})


@require_POST
def baseline_set_current(request, pk: int):
    baseline = get_object_or_404(Baseline.objects.select_related("profile"), pk=pk)
    Baseline.objects.filter(profile=baseline.profile, is_current=True).exclude(pk=baseline.pk).update(is_current=False)
    baseline.is_current = True
    baseline.save(update_fields=["is_current"])
    messages.success(request, f"'{baseline.name}' is now the current baseline.")
    return redirect("monitor:profile_detail", pk=baseline.profile_id)


@require_POST
def baseline_delete(request, pk: int):
    baseline = get_object_or_404(Baseline.objects.select_related("profile"), pk=pk)
    profile_id = baseline.profile_id
    name = baseline.name
    baseline.delete()
    messages.success(request, f"Baseline '{name}' deleted.")
    return redirect("monitor:profile_detail", pk=profile_id)


@require_GET
def baseline_export(request, pk: int):
    profile = get_object_or_404(Profile, pk=pk)
    baseline_id = request.GET.get("baseline")
    if baseline_id:
        baseline = get_object_or_404(Baseline, pk=baseline_id, profile=profile)
    else:
        baseline = profile.current_baseline()
    if not baseline:
        messages.error(request, "No baseline available to export.")
        return redirect("monitor:profile_detail", pk=profile.pk)
    manifest = export_baseline_manifest(baseline)
    payload = json.dumps(manifest, indent=2)
    filename = f"filesentinel-{slugify(profile.name)}-{slugify(baseline.name)}.json"
    response = HttpResponse(payload, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@require_POST
def baseline_import(request, pk: int):
    profile = get_object_or_404(Profile, pk=pk)
    form = BaselineImportForm(request.POST, request.FILES)
    if not form.is_valid():
        messages.error(request, "Import failed. " + "; ".join([str(e) for errs in form.errors.values() for e in errs]))
        return redirect("monitor:profile_detail", pk=profile.pk)
    f = form.cleaned_data["manifest_file"]
    try:
        raw = f.read().decode("utf-8-sig")
        manifest = json.loads(raw)
    except Exception:
        messages.error(request, "The uploaded file is not valid JSON.")
        return redirect("monitor:profile_detail", pk=profile.pk)

    try:
        baseline = import_baseline_manifest(
            profile,
            manifest,
            name_override=form.cleaned_data.get("name_override", ""),
            notes_override=form.cleaned_data.get("notes", ""),
            make_current=bool(form.cleaned_data.get("make_current")),
        )
    except ScanValidationError as exc:
        messages.error(request, f"Manifest rejected: {exc}")
        return redirect("monitor:profile_detail", pk=profile.pk)
    except Exception:
        messages.error(request, "Import failed due to an unexpected error.")
        return redirect("monitor:profile_detail", pk=profile.pk)

    messages.success(request, f"Baseline '{baseline.name}' imported ({baseline.file_count} files).")
    return redirect("monitor:profile_detail", pk=profile.pk)


@require_GET
def scan_export_json(request, pk: int):
    scan = get_object_or_404(ScanRun.objects.select_related("profile", "baseline"), pk=pk)
    data = {
        "format": "filesentinel-scan-report",
        "exported_at": timezone.now().isoformat(),
        "profile": {"id": scan.profile_id, "name": scan.profile.name},
        "scan": {
            "id": scan.pk,
            "status": scan.status,
            "trigger": scan.trigger,
            "is_baseline": scan.is_baseline,
            "hash_algorithm": scan.hash_algorithm,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "duration_seconds": scan.duration_seconds,
            "total_files": scan.total_files,
            "processed_files": scan.processed_files,
            "total_bytes": scan.total_bytes,
            "added_count": scan.added_count,
            "modified_count": scan.modified_count,
            "missing_count": scan.missing_count,
            "unchanged_count": scan.unchanged_count,
            "unreadable_count": scan.unreadable_count,
            "error_message": scan.error_message,
            "notes": scan.notes,
        },
        "results": [],
    }
    for r in scan.file_results.order_by("relative_path").iterator(chunk_size=1000):
        data["results"].append({
            "status": r.status,
            "root_path": r.root_path,
            "relative_path": r.relative_path,
            "size": r.size,
            "mtime_iso": r.mtime_iso.isoformat() if r.mtime_iso else None,
            "sha256": r.sha256,
            "sha512": r.sha512,
            "baseline_size": r.baseline_size,
            "baseline_mtime_iso": r.baseline_mtime_iso.isoformat() if r.baseline_mtime_iso else None,
            "baseline_sha256": r.baseline_sha256,
            "baseline_sha512": r.baseline_sha512,
            "error_message": r.error_message,
            "is_symlink": r.is_symlink,
            "was_excluded": r.was_excluded,
        })
    payload = json.dumps(data, indent=2)
    filename = f"filesentinel-scan-{scan.pk}-{slugify(scan.profile.name)}.json"
    response = HttpResponse(payload, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@require_GET
def scan_export_csv(request, pk: int):
    scan = get_object_or_404(ScanRun.objects.select_related("profile"), pk=pk)
    filename = f"filesentinel-scan-{scan.pk}-{slugify(scan.profile.name)}.csv"
    response = HttpResponse(content_type="text/csv")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    writer = csv.writer(response)
    writer.writerow(["status", "relative_path", "root_path", "size", "mtime_iso", "sha256", "sha512", "baseline_size", "baseline_mtime_iso", "baseline_sha256", "baseline_sha512", "error_message", "is_symlink", "was_excluded"])
    for r in scan.file_results.order_by("relative_path").iterator(chunk_size=1000):
        writer.writerow([
            r.status,
            r.relative_path,
            r.root_path,
            r.size,
            r.mtime_iso.isoformat() if r.mtime_iso else "",
            r.sha256,
            r.sha512,
            r.baseline_size,
            r.baseline_mtime_iso.isoformat() if r.baseline_mtime_iso else "",
            r.baseline_sha256,
            r.baseline_sha512,
            r.error_message,
            r.is_symlink,
            r.was_excluded,
        ])
    return response


def custom_404(request, exception):
    return render(request, "404.html", status=404)


def custom_500(request):
    return render(request, "500.html", status=500)
