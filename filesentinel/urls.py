from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("monitor.urls")),
]

handler404 = "monitor.views.custom_404"
handler500 = "monitor.views.custom_500"
