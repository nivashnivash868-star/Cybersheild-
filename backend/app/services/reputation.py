"""Manual AbuseIPDB checks for one stored public source IP. No reports or automatic blocking."""
import json
from collections import OrderedDict
from ipaddress import ip_address
from threading import Lock
from time import monotonic

import httpx
from fastapi import HTTPException

from app.config import settings
from app.models import naive_utc_now
from app.utils.ratelimit import limiter

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
_cache = OrderedDict()
_lock = Lock()


def eligibility(event):
    if event.is_simulated:
        return "Simulated alerts stay local."
    try:
        ip = ip_address(event.source_ip or "")
    except ValueError:
        return "No valid source IP."
    if (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback
            or ip.is_link_local or getattr(ip, "ipv4_mapped", None) or "%" in str(ip)):
        return "Only public source IPs can be checked."
    if not settings.ABUSEIPDB_API_KEY:
        return "AbuseIPDB is disabled. An administrator can configure the server key."
    return None


def check(address, *, transport=None):
    ip = str(ip_address(address))
    with _lock:
        cached = _cache.get(ip)
        if cached and cached[0] > monotonic():
            return {**cached[1], "cached": True}
    if not limiter.hit("abuseipdb:worker", 30, 60):
        raise HTTPException(429, "IP check limit reached. Try again later.")
    try:
        with httpx.Client(timeout=4.0, follow_redirects=False, trust_env=False, transport=transport) as client:
            with client.stream("GET", CHECK_URL, params={"ipAddress": ip, "maxAgeInDays": 90},
                               headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json",
                                        "Accept-Encoding": "identity"}) as response:
                if response.status_code == 429:
                    raise HTTPException(429, "AbuseIPDB quota reached. Try again later.")
                response.raise_for_status()
                body = bytearray()
                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > 65536:
                        raise ValueError
                    body.extend(chunk)
        data = json.loads(body)["data"]
        score, reports = data["abuseConfidenceScore"], data["totalReports"]
        if (ip_address(data["ipAddress"]) != ip_address(ip) or type(score) is not int
                or not 0 <= score <= 100 or type(reports) is not int or reports < 0):
            raise ValueError
    except (httpx.HTTPError, ValueError, KeyError, TypeError, RecursionError):
        raise HTTPException(502, "No valid response from AbuseIPDB. Reputation is unknown.") from None
    result = {"provider": "AbuseIPDB", "ip": ip, "score": score, "reports": reports,
              "checked_at": naive_utc_now().isoformat() + "Z", "cached": False}
    with _lock:
        _cache[ip] = (monotonic() + 900, result)
        _cache.move_to_end(ip)
        if len(_cache) > 512:
            _cache.popitem(last=False)
    return result
