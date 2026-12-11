from __future__ import annotations

import io
import json
import os
import tempfile
import time
from pathlib import Path

from django.conf import settings
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse

from monitor.models import Baseline, Profile, ScanFileResult, ScanRun
from monitor.services.manifest import export_baseline_manifest, import_baseline_manifest
from monitor.services.scanner import ScanValidationError, collect_file_inventory, hash_file, run_scan, validate_root_path


class ScannerServiceTests(TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        (self.root / "a.txt").write_text("hello", encoding="utf-8")
        (self.root / "sub").mkdir()
        (self.root / "sub" / "b.txt").write_text("world", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _make_profile(self, **kwargs):
        defaults = {
            "name": "Test profile",
            "roots_text": str(self.root),
            "exclusion_patterns": "",
            "max_file_size_mb": 10,
            "hash_algorithm": Profile.HashAlgorithm.SHA256,
            "include_hidden": True,
            "follow_symlinks": False,
            "fast_scan": False,
        }
        defaults.update(kwargs)
        return Profile.objects.create(**defaults)

    def test_hash_file_sha256_chunked_matches_hashlib(self):
        p = self.root / "big.bin"
        p.write_bytes(b"abc123" * 50000)
        expected = __import__("hashlib").sha256(p.read_bytes()).hexdigest()
        self.assertEqual(hash_file(p, "sha256")["sha256"], expected)

    def test_hash_file_sha512(self):
        p = self.root / "a.txt"
        expected = __import__("hashlib").sha512(p.read_bytes()).hexdigest()
        self.assertEqual(hash_file(p, "sha512")["sha512"], expected)

    def test_run_scan_creates_baseline_and_detects_modified_added_missing(self):
        profile = self._make_profile()
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            scan1 = run_scan(profile, is_baseline=True, baseline_name="Base 1", make_current_baseline=True)
        self.assertIn(scan1.status, {ScanRun.Status.COMPLETED, ScanRun.Status.COMPLETED_WITH_ERRORS})
        self.assertEqual(scan1.added_count, 2)
        baseline = Baseline.objects.get(profile=profile)
        self.assertTrue(baseline.is_current)
        self.assertEqual(baseline.file_count, 2)

        # Modify, add, delete
        (self.root / "a.txt").write_text("hello changed", encoding="utf-8")
        (self.root / "sub" / "b.txt").unlink()
        (self.root / "new.txt").write_text("new", encoding="utf-8")

        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            scan2 = run_scan(profile, baseline=baseline, is_baseline=False)
        self.assertEqual(scan2.status, ScanRun.Status.COMPLETED)
        self.assertEqual(scan2.modified_count, 1)
        self.assertEqual(scan2.added_count, 1)
        self.assertEqual(scan2.missing_count, 1)
        self.assertEqual(scan2.unchanged_count, 0)
        self.assertTrue(ScanFileResult.objects.filter(scan=scan2, relative_path="a.txt", status=ScanFileResult.Status.MODIFIED).exists())
        self.assertTrue(ScanFileResult.objects.filter(scan=scan2, relative_path="sub/b.txt", status=ScanFileResult.Status.MISSING).exists())
        self.assertTrue(ScanFileResult.objects.filter(scan=scan2, relative_path="new.txt", status=ScanFileResult.Status.ADDED).exists())

    def test_unreadable_file_does_not_abort_scan(self):
        profile = self._make_profile()
        from monitor.services import scanner as scanner_mod
        original = scanner_mod.hash_file

        def flaky(path, algorithm):
            if path.name == "b.txt":
                raise PermissionError("denied")
            return original(path, algorithm)

        scanner_mod.hash_file = flaky
        try:
            with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
                scan = run_scan(profile, is_baseline=True, baseline_name="Base")
        finally:
            scanner_mod.hash_file = original
        self.assertEqual(scan.status, ScanRun.Status.COMPLETED_WITH_ERRORS)
        self.assertEqual(scan.unreadable_count, 1)
        self.assertEqual(scan.added_count, 1)  # a.txt still hashed
        self.assertTrue(ScanFileResult.objects.filter(scan=scan, relative_path="sub/b.txt", status=ScanFileResult.Status.UNREADABLE).exists())

    def test_exclusion_pattern_skips_file(self):
        profile = self._make_profile(exclusion_patterns="*.log\n**/sub/**")
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            files, skipped = collect_file_inventory(profile, [self.root])
        rels = [f["relative_path"] for f in files]
        self.assertIn("a.txt", rels)
        self.assertNotIn("sub/b.txt", rels)
        # The excluded directory is recorded as skipped; files inside it are not descended.
        self.assertTrue(any(s["relative_path"] in ("sub", "sub/b.txt") and s.get("was_excluded") for s in skipped))

    def test_validate_root_path_rejects_outside_allowed(self):
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            with self.assertRaises(ScanValidationError):
                validate_root_path(str(self.root.parent))

    def test_validate_root_path_rejects_relative(self):
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            with self.assertRaises(ScanValidationError):
                validate_root_path("relative/path")

    def test_manifest_export_import_round_trip(self):
        profile = self._make_profile()
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            scan = run_scan(profile, is_baseline=True, baseline_name="Base", make_current_baseline=True)
        baseline = Baseline.objects.get(profile=profile)
        manifest = export_baseline_manifest(baseline)
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            imported = import_baseline_manifest(profile, manifest, name_override="Imported", make_current=False)
        self.assertEqual(imported.file_count, baseline.file_count)
        self.assertEqual(imported.total_bytes, baseline.total_bytes)
        self.assertEqual(imported.entries.count(), baseline.entries.count())

    def test_manifest_rejects_path_escape(self):
        profile = self._make_profile()
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            run_scan(profile, is_baseline=True, baseline_name="Base", make_current_baseline=True)
        baseline = Baseline.objects.get(profile=profile)
        manifest = export_baseline_manifest(baseline)
        manifest["entries"][0]["relative_path"] = "../evil.txt"
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            with self.assertRaises(ScanValidationError):
                import_baseline_manifest(profile, manifest, name_override="Bad")

    def test_manifest_rejects_outside_root(self):
        profile = self._make_profile()
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            run_scan(profile, is_baseline=True, baseline_name="Base", make_current_baseline=True)
        baseline = Baseline.objects.get(profile=profile)
        manifest = export_baseline_manifest(baseline)
        manifest["entries"][0]["root_path"] = str(self.root.parent)
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            with self.assertRaises(ScanValidationError):
                import_baseline_manifest(profile, manifest, name_override="Bad")

    def test_manifest_rejects_malformed(self):
        profile = self._make_profile()
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            with self.assertRaises(ScanValidationError):
                import_baseline_manifest(profile, {"format": "nope"}, name_override="Bad")


class ViewTests(TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        (self.root / "a.txt").write_text("hello", encoding="utf-8")
        self.client = Client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_dashboard_loads(self):
        resp = self.client.get(reverse("monitor:dashboard"))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "FileSentinel")

    def test_scan_detail_and_export(self):
        profile = Profile.objects.create(name="P", roots_text=str(self.root), hash_algorithm="sha256")
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            scan = run_scan(profile, is_baseline=True, baseline_name="B", make_current_baseline=True)
        resp = self.client.get(reverse("monitor:scan_detail", args=[scan.pk]))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Scan #")
        resp = self.client.get(reverse("monitor:scan_export_json", args=[scan.pk]))
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data["format"], "filesentinel-scan-report")
        resp = self.client.get(reverse("monitor:scan_export_csv", args=[scan.pk]))
        self.assertEqual(resp.status_code, 200)
        self.assertIn("relative_path", resp.content.decode("utf-8"))

    def test_rejects_profile_root_outside_allowed(self):
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)]):
            resp = self.client.post(reverse("monitor:profile_create"), {
                "name": "Bad",
                "description": "",
                "roots_text": str(self.root.parent),
                "exclusion_patterns": "",
                "max_file_size_mb": 100,
                "hash_algorithm": "sha256",
                "include_hidden": "on",
            })
        self.assertEqual(resp.status_code, 200)  # form re-render
        self.assertContains(resp, "outside allowed scan roots")
        self.assertFalse(Profile.objects.filter(name="Bad").exists())


class ScanFlowTransactionTests(TransactionTestCase):
    """Uses TransactionTestCase so behavior matches real DB commits."""
    """Uses TransactionTestCase so the background scan thread can see committed rows."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        (self.root / "a.txt").write_text("hello", encoding="utf-8")
        self.client = Client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_create_profile_and_scan_flow(self):
        with override_settings(FILESENTINEL_ALLOWED_ROOTS=[str(self.root)], FILESENTINEL_SCAN_SYNC=True):
            resp = self.client.post(reverse("monitor:profile_create"), {
                "name": "My Profile",
                "description": "desc",
                "roots_text": str(self.root),
                "exclusion_patterns": "",
                "max_file_size_mb": 100,
                "hash_algorithm": "sha256",
                "include_hidden": "on",
            })
            self.assertEqual(resp.status_code, 302)
            profile = Profile.objects.get(name="My Profile")

            resp = self.client.post(reverse("monitor:scan_start", args=[profile.pk]), {
                "mode": "baseline",
                "baseline_name": "Initial",
                "notes": "",
                "make_current": "on",
            })
            self.assertEqual(resp.status_code, 302)
            scan = ScanRun.objects.get(profile=profile)
            for _ in range(100):
                scan.refresh_from_db()
                if not scan.is_running:
                    break
                time.sleep(0.05)
            scan.refresh_from_db()
            self.assertEqual(scan.status, ScanRun.Status.COMPLETED)
            self.assertEqual(scan.added_count, 1)

            # modify and rescan
            (self.root / "a.txt").write_text("changed", encoding="utf-8")
            baseline = profile.current_baseline()
            resp = self.client.post(reverse("monitor:scan_start", args=[profile.pk]), {
                "mode": "compare",
                "baseline": baseline.pk,
            })
            self.assertEqual(resp.status_code, 302)
            scan2 = ScanRun.objects.filter(profile=profile).order_by("-created_at").first()
            for _ in range(100):
                scan2.refresh_from_db()
                if not scan2.is_running:
                    break
                time.sleep(0.05)
            self.assertEqual(scan2.status, ScanRun.Status.COMPLETED)
            self.assertEqual(scan2.modified_count, 1)
