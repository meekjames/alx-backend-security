import requests
from django.http import HttpResponseForbidden
from django.utils.timezone import now
from django.core.cache import cache
from .models import RequestLog, BlockedIP


class IPLoggingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        ip_address = self.get_client_ip(request)

        # Block if blacklisted
        if BlockedIP.objects.filter(ip_address=ip_address).exists():
            return HttpResponseForbidden("Your IP has been blocked.")

        # Try cached geolocation
        cache_key = f"geo:{ip_address}"
        geo_data = cache.get(cache_key)

        if not geo_data:
            try:
                # call ip-api.com (no API key required)
                response = requests.get(f"http://ip-api.com/json/{ip_address}").json()
                geo_data = {
                    "country": response.get("country", ""),
                    "city": response.get("city", ""),
                }
                cache.set(cache_key, geo_data, timeout=60 * 60 * 24)  # 24h
            except Exception:
                geo_data = {"country": "", "city": ""}

        # Log request
        RequestLog.objects.create(
            ip_address=ip_address,
            timestamp=now(),
            path=request.path,
            country=geo_data["country"],
            city=geo_data["city"],
        )

        return self.get_response(request)

    def get_client_ip(self, request):
        """Extract client IP address (handles proxies)."""
        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
        if x_forwarded_for:
            ip = x_forwarded_for.split(",")[0].strip()
        else:
            ip = request.META.get("REMOTE_ADDR")
        return ip
