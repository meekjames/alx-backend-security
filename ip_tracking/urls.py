from django.urls import path
from .views import anonymous_sensitive_view, authenticated_sensitive_view

urlpatterns = [
    path("anon-test/", anonymous_sensitive_view, name="anon_test"),
    path("auth-test/", authenticated_sensitive_view, name="auth_test"),
]