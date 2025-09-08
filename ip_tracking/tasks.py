from celery import shared_task
from .models import SuspiciosIP, RequestLog
from django.utils import timezone


@shared_task
def detect_anomalous_ips():
    one_hour_ago = timezone.now() - timezone.timedelta(hours=1)

    request_counts = (
        RequestLog.objects.filter(timestamp__gte=one_hour_ago)
        .values("ip_address")
        .annotate(request_count=models.Count("id"))
        .filter(request_count__gt=100)  # Threshold of 100 requests per hour
    )

    for entry in request_counts:
        ip = entry["ip_address"]
        count = entry["request_count"]
        if count > 100:
            SuspiciosIP.objects.get_or_create(
                ip_address=ip,
                defaults={
                    "reason": f"High request volume: {count} requests in the last hour",
                },
            )

    sensitive_paths = ["/admin", "/login", "/register"]

    logs = RequestLog.objects.filter(
        timestamp__gte=one_hour_ago, path__in=sensitive_paths
    ).values("ip_address")

    for log in logs:
        ip = log["ip_address"]
        SuspiciosIP.objects.get_or_create(
            ip_address=ip,
            defaults={"reason": "Accessed sensitive paths"},
        )
