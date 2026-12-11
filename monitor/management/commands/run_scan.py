from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from monitor.models import Profile, ScanRun
from monitor.services.scanner import ScanValidationError, run_scan


class Command(BaseCommand):
    help = "Run a FileSentinel scan for a profile. Useful for OS schedulers (Task Scheduler/cron)."

    def add_arguments(self, parser):
        parser.add_argument("--profile", type=int, help="Profile ID to scan")
        parser.add_argument("--profile-name", type=str, help="Profile name to scan")
        parser.add_argument("--baseline", action="store_true", help="Save scan as a new baseline")
        parser.add_argument("--baseline-name", type=str, default="", help="Name for the created baseline")
        parser.add_argument("--make-current", action="store_true", default=False, help="Set created baseline as current")
        parser.add_argument("--notes", type=str, default="", help="Optional note")

    def handle(self, *args, **options):
        profile = None
        if options.get("profile"):
            profile = Profile.objects.filter(pk=options["profile"]).first()
        elif options.get("profile_name"):
            profile = Profile.objects.filter(name=options["profile_name"]).first()
        else:
            raise CommandError("Provide --profile <id> or --profile-name <name>.")

        if not profile:
            raise CommandError("Profile not found.")

        baseline = None
        is_baseline = bool(options.get("baseline"))
        if not is_baseline:
            baseline = profile.current_baseline()
            if not baseline:
                self.stdout.write(self.style.WARNING("No current baseline found. Running as baseline-creating scan."))
                is_baseline = True

        self.stdout.write(f"Starting scan for profile '{profile.name}'...")
        try:
            scan = run_scan(
                profile,
                baseline=baseline,
                is_baseline=is_baseline,
                trigger=ScanRun.Trigger.COMMAND,
                notes=options.get("notes", ""),
                baseline_name=options.get("baseline_name") or None,
                make_current_baseline=bool(options.get("make_current")),
            )
        except ScanValidationError as exc:
            raise CommandError(str(exc)) from exc

        self.stdout.write(f"Scan #{scan.pk} status: {scan.status}")
        self.stdout.write(
            f"Added={scan.added_count} Modified={scan.modified_count} Missing={scan.missing_count} "
            f"Unchanged={scan.unchanged_count} Unreadable={scan.unreadable_count} Bytes={scan.total_bytes}"
        )
        if scan.error_message:
            self.stdout.write(self.style.WARNING(f"Errors: {scan.error_message}"))
        if scan.status == ScanRun.Status.FAILED:
            raise CommandError("Scan failed.")
        if scan.status == ScanRun.Status.CANCELLED:
            raise CommandError("Scan was cancelled.")
        self.stdout.write(self.style.SUCCESS("Done."))
