from django.contrib import admin

from .models import Baseline, BaselineEntry, Profile, ScanFileResult, ScanRun


@admin.register(Profile)
class ProfileAdmin(admin.ModelAdmin):
    list_display = ("name", "hash_algorithm", "max_file_size_mb", "updated_at")
    search_fields = ("name", "description")


@admin.register(Baseline)
class BaselineAdmin(admin.ModelAdmin):
    list_display = ("name", "profile", "hash_algorithm", "is_current", "file_count", "created_at")
    list_filter = ("is_current", "hash_algorithm")
    search_fields = ("name", "profile__name")


@admin.register(BaselineEntry)
class BaselineEntryAdmin(admin.ModelAdmin):
    list_display = ("baseline", "relative_path", "size", "mtime_iso")
    search_fields = ("relative_path",)


@admin.register(ScanRun)
class ScanRunAdmin(admin.ModelAdmin):
    list_display = ("id", "profile", "status", "is_baseline", "created_at", "finished_at")
    list_filter = ("status", "is_baseline", "trigger")
    search_fields = ("profile__name", "error_message")


@admin.register(ScanFileResult)
class ScanFileResultAdmin(admin.ModelAdmin):
    list_display = ("scan", "status", "relative_path", "size")
    list_filter = ("status",)
    search_fields = ("relative_path", "error_message")
