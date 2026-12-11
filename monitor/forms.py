from __future__ import annotations

from django import forms
from django.conf import settings

from monitor.models import Baseline, Profile
from monitor.services.scanner import ScanValidationError, validate_root_path, get_allowed_roots


class ProfileForm(forms.ModelForm):
    class Meta:
        model = Profile
        fields = [
            "name",
            "description",
            "roots_text",
            "exclusion_patterns",
            "max_file_size_mb",
            "hash_algorithm",
            "include_hidden",
            "follow_symlinks",
            "fast_scan",
        ]
        widgets = {
            "name": forms.TextInput(attrs={"placeholder": "e.g. Documents integrity"}),
            "description": forms.Textarea(attrs={"rows": 3, "placeholder": "Optional notes about what this profile monitors."}),
            "roots_text": forms.Textarea(attrs={"rows": 4, "placeholder": "C:\\Users\\you\\Documents\nD:\\Projects"}),
            "exclusion_patterns": forms.Textarea(attrs={"rows": 4, "placeholder": "*.tmp\n*.log\n**/.git/**\n**/node_modules/**"}),
            "max_file_size_mb": forms.NumberInput(attrs={"min": 1}),
        }
        labels = {
            "roots_text": "Scan roots (one absolute path per line)",
            "exclusion_patterns": "Exclusion patterns (globs, one per line)",
            "max_file_size_mb": "Max file size (MB)",
            "fast_scan": "Fast scan (skip hashing when size + mtime unchanged)",
        }
        help_texts = {
            "follow_symlinks": "Off by default. If enabled, only symlink targets inside the configured root are read; symlinks outside roots are never followed.",
            "fast_scan": "Faster rescans, but can miss a change that preserves both size and modification time. Hash comparison is the authoritative check when hashing runs.",
        }

    def clean_roots_text(self):
        raw = self.cleaned_data.get("roots_text", "")
        lines = [line.strip() for line in raw.splitlines() if line.strip()]
        if not lines:
            raise forms.ValidationError("Add at least one scan root.")
        allowed = get_allowed_roots()
        cleaned = []
        seen = set()
        for line in lines:
            try:
                resolved = validate_root_path(line, allowed)
            except ScanValidationError as exc:
                raise forms.ValidationError(str(exc))
            key = str(resolved).lower()
            if key in seen:
                continue
            seen.add(key)
            cleaned.append(str(resolved))
        return "\n".join(cleaned)

    def clean_max_file_size_mb(self):
        value = self.cleaned_data["max_file_size_mb"]
        limit = int(getattr(settings, "FILESENTINEL_MAX_FILE_SIZE_MB_LIMIT", 4096))
        if value < 1 or value > limit:
            raise forms.ValidationError(f"Choose a value between 1 and {limit} MB.")
        return value

    def clean_exclusion_patterns(self):
        raw = self.cleaned_data.get("exclusion_patterns", "")
        lines = []
        for line in raw.replace(",", "\n").splitlines():
            line = line.strip()
            if not line:
                continue
            if len(line) > 255:
                raise forms.ValidationError("Exclusion patterns must be 255 characters or fewer.")
            lines.append(line)
        return "\n".join(lines)


class ScanStartForm(forms.Form):
    MODE_CHOICES = [
        ("baseline", "Create or update baseline (save trusted snapshot)"),
        ("compare", "Compare against selected baseline"),
    ]

    mode = forms.ChoiceField(choices=MODE_CHOICES, initial="compare", widget=forms.RadioSelect)
    baseline = forms.ModelChoiceField(queryset=Baseline.objects.none(), required=False, help_text="Used for comparison scans. The current baseline is preselected.")
    baseline_name = forms.CharField(max_length=120, required=False, help_text="Required when creating a new baseline.")
    notes = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 3}), help_text="Optional note stored with the scan/baseline.")
    make_current = forms.BooleanField(required=False, initial=True, label="Set new baseline as current")

    def __init__(self, profile: Profile, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.profile = profile
        qs = profile.baselines.order_by("-created_at")
        self.fields["baseline"].queryset = qs
        current = profile.current_baseline()
        if current:
            self.fields["baseline"].initial = current
        if not qs.exists():
            self.fields["mode"].initial = "baseline"
            self.fields["baseline"].widget.attrs["disabled"] = True
            self.fields["baseline"].help_text = "No baselines yet. Run an initial baseline scan first."

    def clean(self):
        cleaned = super().clean()
        mode = cleaned.get("mode")
        baseline = cleaned.get("baseline")
        name = (cleaned.get("baseline_name") or "").strip()
        cleaned["baseline_name"] = name
        if mode == "compare":
            if not baseline:
                raise forms.ValidationError("Select a baseline to compare against, or create a baseline first.")
        if mode == "baseline" and not name:
            # auto-name on server too
            pass
        return cleaned


class BaselineImportForm(forms.Form):
    manifest_file = forms.FileField(help_text="JSON manifest previously exported by FileSentinel.")
    name_override = forms.CharField(max_length=120, required=False, label="Baseline name (optional override)")
    notes = forms.CharField(required=False, widget=forms.Textarea(attrs={"rows": 3}))
    make_current = forms.BooleanField(required=False, initial=False, label="Set imported baseline as current")

    def clean_manifest_file(self):
        f = self.cleaned_data["manifest_file"]
        if f.size > 10 * 1024 * 1024:
            raise forms.ValidationError("Manifest file is too large (max 10 MB).")
        return f
