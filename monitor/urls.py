from django.urls import path
from . import views

app_name = "monitor"

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("profiles/new/", views.profile_create, name="profile_create"),
    path("profiles/<int:pk>/", views.profile_detail, name="profile_detail"),
    path("profiles/<int:pk>/edit/", views.profile_edit, name="profile_edit"),
    path("profiles/<int:pk>/delete/", views.profile_delete, name="profile_delete"),
    path("profiles/<int:pk>/scan/", views.scan_start, name="scan_start"),
    path("profiles/<int:pk>/export/", views.baseline_export, name="baseline_export"),
    path("profiles/<int:pk>/import/", views.baseline_import, name="baseline_import"),
    path("scans/<int:pk>/", views.scan_detail, name="scan_detail"),
    path("scans/<int:pk>/cancel/", views.scan_cancel, name="scan_cancel"),
    path("scans/<int:pk>/status/", views.scan_status, name="scan_status"),
    path("scans/<int:pk>/export/json/", views.scan_export_json, name="scan_export_json"),
    path("scans/<int:pk>/export/csv/", views.scan_export_csv, name="scan_export_csv"),
    path("scans/<int:pk>/files/<int:file_pk>/", views.scan_file_detail, name="scan_file_detail"),
    path("baselines/<int:pk>/set-current/", views.baseline_set_current, name="baseline_set_current"),
    path("baselines/<int:pk>/delete/", views.baseline_delete, name="baseline_delete"),
]
