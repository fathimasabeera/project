from __future__ import annotations

from django import template

register = template.Library()


@register.filter
def filesize_mb(value):
    try:
        num = float(value)
    except (TypeError, ValueError):
        return ""
    units = ["B", "KB", "MB", "GB", "TB"]
    for unit in units:
        if abs(num) < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(num)} {unit}"
            return f"{num:.1f} {unit}"
        num /= 1024
    return f"{num:.1f} TB"


@register.filter
def status_badge(status):
    return {
        "added": "badge-added",
        "modified": "badge-modified",
        "missing": "badge-missing",
        "unchanged": "badge-unchanged",
        "unreadable": "badge-unreadable",
        "pending": "badge-pending",
        "running": "badge-running",
        "completed": "badge-completed",
        "completed_with_errors": "badge-warning",
        "failed": "badge-failed",
        "cancelled": "badge-cancelled",
    }.get(str(status), "badge-neutral")


@register.filter
def status_label(status):
    labels = {
        "added": "Added",
        "modified": "Modified",
        "missing": "Missing",
        "unchanged": "Unchanged",
        "unreadable": "Unreadable / skipped",
        "completed_with_errors": "Completed with errors",
    }
    s = str(status)
    return labels.get(s, s.replace("_", " ").capitalize())


@register.simple_tag
def querystring(request, **kwargs):
    params = request.GET.copy()
    for k, v in kwargs.items():
        if v is None or v == "":
            params.pop(k, None)
        else:
            params[k] = v
    encoded = params.urlencode()
    return f"?{encoded}" if encoded else ""
