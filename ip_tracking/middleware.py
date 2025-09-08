import logging
from django.core.cache import cache
from django.http import HttpResponseForbidden
import requests
from ip_tracking.models import BlockedIP, RequestLog
from django.utils.deprecation import MiddlewareMixin
from django.conf import settings
from django.utils import timezone


def get_client_ip(request):
    """Retrieve the client's IP address from the request."""
    x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded_for:
        ip = x_forwarded_for.split(",")[0]
    else:
        ip = request.META.get("REMOTE_ADDR")
    return ip


class IPTrackingMiddleware(MiddlewareMixin):
    """
    Middleware that:
        - Blocks requests from blacklisted IPs.
        - Logs non-blocked requests (IP, Path, timestamp, country, city)
    """

    def __init__(self, get_response=None):
        self.logger = logging.getLogger("ip_tracking")
        self.get_response = get_response
        self.geo_timeout = 5

    def process_request(self, request):
        try:
            ip_address = get_client_ip(request)
            if not ip_address:
                self.logger.warning("Could not determine client's IP address.")
                return None

            # Check if IP is blocked
            if cache.get(f"blocked_ip_{ip_address}"):
                return HttpResponseForbidden("Your IP has been blocked.")

            if BlockedIP.objects.filter(ip_address=ip_address).exists():
                cache.set(f"blocked_ip_{ip_address}", True, timeout=3600)
                return HttpResponseForbidden("Your IP has been blocked.")

            # Log the request
            geo_info = self.fetch_geolocation(ip_address)
            RequestLog.objects.create(
                ip_address=ip_address,
                path=request.path,
                country=geo_info.get("country"),
                city=geo_info.get("city"),
                timestamp=timezone.now(),
            )

            location_info = ""
            if geo_info.get("country") or geo_info.get("city"):
                location_info = f" from {geo_info.get('city', 'Unknown City')}, {geo_info.get('country', 'Unknown Country')}"
            elif not geo_info.get("country") and not geo_info.get("city"):
                location_info = " from an Unknown Location"
            self.logger.info(
                f"Request from IP: {ip_address}{location_info} to {request.path}"
            )

        except Exception as e:
            self.logger.error(f"Error in IPTrackingMiddleware: {e}")

        return None

    def fetch_geolocation(self, ip):

        geo_data = {"country": None, "city": None}

        apis = [
            {
                "url": f"http://ip-api.com/json/{ip_address}",
                "country_key": "country",
                "city_key": "city",
                "status_key": "status",
                "success_value": "success",
            },
            {
                "url": f"https://ipapi.co/{ip_address}/json/",
                "country_key": "country_name",
                "city_key": "city",
                "error_key": "error",
            },
            {
                "url": f"http://www.geoplugin.net/json.gp?ip={ip_address}",
                "country_key": "geoplugin_countryName",
                "city_key": "geoplugin_city",
            },
        ]

        for api in apis:
            try:
                response = requests.get(
                    api["url"],
                    timeout=self.geo_timeout,
                    headers={"User-Agent": "Mozilla/5.0"},
                )
                if response.status_code == 200:
                    data = response.json()
                    if "status_key" in api and data.get(api["status_key"]) != api.get(
                        "success_value"
                    ):
                        continue
                    if "error_key" in api and data.get(api["error_key"]):
                        continue
                    geo_data["country"] = data.get(api["country_key"])
                    geo_data["city"] = data.get(api["city_key"])
                    if geo_data["country"] or geo_data["city"]:
                        break
            except requests.RequestException as e:
                logging.error(f"Geolocation API error for {ip}: {e}")
                continue

        if not geo_data["country"] and not geo_data["city"]:
            self.logger.debug(f"All geolocation APIs failed for IP: {ip}")

        return geo_data

    def is_private_ip(self, ip):
        """Check if the given IP address is private."""
        try:
            from ipaddress import ip_address as ip_addr

            ip = ip_addr(ip)
            return ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast
        except ValueError:
            self.logger.error(f"Invalid IP address format: {ip}")
            return False

    def is_ip_blocked(self, ip):
        """Check if the given IP address is blocked."""
        if cache.get(f"blocked_ip_{ip}"):
            return True
        if BlockedIP.objects.filter(ip_address=ip).exists():
            cache.set(f"blocked_ip_{ip}", True, timeout=3600)
            return True
        return False

    def get_client_ip(self, request):
        """Extract the client's real IP address from the request headers."""

        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
        if x_forwarded_for:
            ip = x_forwarded_for.split(",")[0].strip()
        else:
            ip = request.META.get("REMOTE_ADDR")
        return ip
