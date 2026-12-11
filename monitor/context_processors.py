from django.conf import settings


def app_settings(request):
    return {
        "app_name": "FileSentinel",
        "allowed_roots": getattr(settings, "FILESENTINEL_ALLOWED_ROOTS", []),
    }
