from __future__ import annotations

from django.db import models
from django.utils import timezone


class Profile(models.Model):
    class HashAlgorithm(models.TextChoices):
        SHA256 = "sha256", "SHA-256"
        SHA512 = "sha512", "SHA-512"

    name = models.CharField(max_length=120, unique=True)
    description = models.TextField(blank=True)
    # One root path per line. Validated in forms/services.
    roots_text = models.TextField(help_text="One absolute folder or file path per line.")
    # Newline or comma separated glob patterns (e.g. *.tmp, **/.git/**)
    exclusion_patterns = models.TextField(blank=True, help_text="Glob patterns to exclude, one per line.")
    max_file_size_mb = models.PositiveIntegerField(default=512)
    hash_algorithm = models.CharField(max_length=16, choices=HashAlgorithm.choices, default=HashAlgorithm.SHA256)
    follow_symlinks = models.BooleanField(default=False, help_text="Not recommended. Symlinks are never followed outside configured roots.")
    include_hidden = models.BooleanField(default=True)
    # Optional optimization: skip hashing when size+mtime unchanged; verify hash when requested.
    fast_scan = models.BooleanField(default=False, help_text="Skip re-hashing unchanged size+mtime files when a trusted baseline exists. Hash comparison remains the source of truth when hashing runs.")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name

    @property
    def roots(self) -> list[str]:
        return [line.strip() for line in self.roots_text.splitlines() if line.strip()]

    @property
    def exclusions(self) -> list[str]:
        raw = self.exclusion_patterns.replace(",", "\n")
        return [line.strip() for line in raw.splitlines() if line.strip()]

    def current_baseline(self):
        return self.baselines.filter(is_current=True).order_by("-created_at").first()


class Baseline(models.Model):
    profile = models.ForeignKey(Profile, on_delete=models.CASCADE, related_name="baselines")
    name = models.CharField(max_length=120)
    notes = models.TextField(blank=True)
    hash_algorithm = models.CharField(max_length=16, choices=Profile.HashAlgorithm.choices)
    is_current = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    created_from_scan = models.ForeignKey("ScanRun", null=True, blank=True, on_delete=models.SET_NULL, related_name="baselines_created")
    file_count = models.PositiveIntegerField(default=0)
    total_bytes = models.BigIntegerField(default=0)
    manifest_version = models.CharField(max_length=20, default="1")

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.UniqueConstraint(fields=["profile", "name"], name="uniq_baseline_name_per_profile"),
        ]

    def __str__(self) -> str:
        return f"{self.profile.name} / {self.name}"


class BaselineEntry(models.Model):
    baseline = models.ForeignKey(Baseline, on_delete=models.CASCADE, related_name="entries")
    root_path = models.TextField()
    relative_path = models.TextField()
    size = models.BigIntegerField()
    sha256 = models.CharField(max_length=64, blank=True)
    sha512 = models.CharField(max_length=128, blank=True)
    mtime_ns = models.BigIntegerField()
    mtime_iso = models.DateTimeField()
    is_symlink = models.BooleanField(default=False)

    class Meta:
        ordering = ["relative_path"]
        constraints = [
            models.UniqueConstraint(fields=["baseline", "root_path", "relative_path"], name="uniq_baseline_entry_path"),
        ]
        indexes = [
            models.Index(fields=["baseline", "relative_path"]),
        ]

    @property
    def digest(self) -> str:
        return self.sha512 or self.sha256


class ScanRun(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        COMPLETED_WITH_ERRORS = "completed_with_errors", "Completed with errors"
        FAILED = "failed", "Failed"
        CANCELLED = "cancelled", "Cancelled"

    class Trigger(models.TextChoices):
        MANUAL = "manual", "Manual"
        COMMAND = "command", "Management command"
        SCHEDULED = "scheduled", "Scheduled"

    profile = models.ForeignKey(Profile, on_delete=models.CASCADE, related_name="scans")
    baseline = models.ForeignKey(Baseline, null=True, blank=True, on_delete=models.SET_NULL, related_name="scans")
    status = models.CharField(max_length=32, choices=Status.choices, default=Status.PENDING)
    trigger = models.CharField(max_length=16, choices=Trigger.choices, default=Trigger.MANUAL)
    is_baseline = models.BooleanField(default=False)
    hash_algorithm = models.CharField(max_length=16, choices=Profile.HashAlgorithm.choices)

    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_seconds = models.FloatField(null=True, blank=True)

    total_files = models.PositiveIntegerField(default=0)
    processed_files = models.PositiveIntegerField(default=0)
    total_bytes = models.BigIntegerField(default=0)
    added_count = models.PositiveIntegerField(default=0)
    modified_count = models.PositiveIntegerField(default=0)
    missing_count = models.PositiveIntegerField(default=0)
    unchanged_count = models.PositiveIntegerField(default=0)
    unreadable_count = models.PositiveIntegerField(default=0)
    error_message = models.TextField(blank=True)
    notes = models.TextField(blank=True)
    cancel_requested = models.BooleanField(default=False)
    progress_message = models.CharField(max_length=255, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["profile", "-created_at"]), models.Index(fields=["status"])]

    def __str__(self) -> str:
        return f"Scan #{self.pk} for {self.profile.name} ({self.status})"

    @property
    def is_running(self) -> bool:
        return self.status in {self.Status.PENDING, self.Status.RUNNING}

    @property
    def has_changes(self) -> bool:
        return any([self.added_count, self.modified_count, self.missing_count, self.unreadable_count])

    @property
    def progress_percent(self) -> int:
        if self.total_files <= 0:
            return 100 if not self.is_running else 0
        return min(100, int((self.processed_files / self.total_files) * 100))


class ScanFileResult(models.Model):
    class Status(models.TextChoices):
        ADDED = "added", "Added"
        MODIFIED = "modified", "Modified"
        MISSING = "missing", "Missing"
        UNCHANGED = "unchanged", "Unchanged"
        UNREADABLE = "unreadable", "Unreadable / skipped"

    scan = models.ForeignKey(ScanRun, on_delete=models.CASCADE, related_name="file_results")
    status = models.CharField(max_length=16, choices=Status.choices)
    root_path = models.TextField()
    relative_path = models.TextField()
    size = models.BigIntegerField(null=True, blank=True)
    mtime_ns = models.BigIntegerField(null=True, blank=True)
    mtime_iso = models.DateTimeField(null=True, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    sha512 = models.CharField(max_length=128, blank=True)

    baseline_size = models.BigIntegerField(null=True, blank=True)
    baseline_mtime_iso = models.DateTimeField(null=True, blank=True)
    baseline_sha256 = models.CharField(max_length=64, blank=True)
    baseline_sha512 = models.CharField(max_length=128, blank=True)

    error_message = models.TextField(blank=True)
    is_symlink = models.BooleanField(default=False)
    was_excluded = models.BooleanField(default=False)

    class Meta:
        ordering = ["relative_path"]
        indexes = [
            models.Index(fields=["scan", "status"]),
            models.Index(fields=["scan", "relative_path"]),
        ]

    @property
    def digest(self) -> str:
        return self.sha512 or self.sha256

    @property
    def baseline_digest(self) -> str:
        return self.baseline_sha512 or self.baseline_sha256
