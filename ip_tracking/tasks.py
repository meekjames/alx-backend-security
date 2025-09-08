from celery import shared_task
from django.utils.timezone import now, timedelta
from django.db.models import Count
from .models import RequestLog, SuspiciousIP

SENSITIVE_PATHS = ["/admin", "/login"]

@shared_task
def detect_anomalies():
    """Run hourly to flag suspicious IPs."""
    one_hour_ago = now() - timedelta(hours=1)

    # 1. Flag IPs with more than 100 requests in the past hour
    high_volume_ips = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values("ip_address")
        .annotate(req_count=Count("id"))
        .filter(req_count__gt=100)
    )

    for entry in high_volume_ips:
        ip = entry["ip_address"]
        SuspiciousIP.objects.get_or_create(
            ip_address=ip,
            reason=f"High traffic: {entry['req_count']} requests in the last hour",
        )

    # 2. Flag IPs accessing sensitive paths
    sensitive_hits = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago,
        path__in=SENSITIVE_PATHS
    ).values_list("ip_address", "path")

    for ip, path in sensitive_hits:
        SuspiciousIP.objects.get_or_create(
            ip_address=ip,
            reason=f"Accessed sensitive path: {path}",
        )
