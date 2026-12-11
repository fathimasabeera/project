from django.apps import AppConfig
from django.conf import settings


class MonitorConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "monitor"
    verbose_name = "FileSentinel Monitor"

    def ready(self):
        # Improve SQLite concurrency for background scan threads.
        if getattr(settings, "FILESENTINEL_SQLITE_WAL", True):
            from django.db.backends.signals import connection_created

            def _enable_wal(sender, connection, **kwargs):
                if connection.vendor == "sqlite":
                    try:
                        cursor = connection.cursor()
                        cursor.execute("PRAGMA journal_mode=WAL;")
                        cursor.execute("PRAGMA synchronous=NORMAL;")
                        cursor.execute("PRAGMA busy_timeout=30000;")
                    except Exception:
                        pass

            connection_created.connect(_enable_wal, dispatch_uid="filesentinel_enable_wal")
