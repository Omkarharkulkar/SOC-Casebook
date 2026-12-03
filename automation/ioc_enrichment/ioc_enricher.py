#!/usr/bin/env python3
"""Passive IOC enrichment for SOC-Casebook. Python standard library only."""

import argparse
import base64
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone


HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}


def refang_ioc(value):
    """Normalize common defanged URL schemes and domain separators."""
    value = value.strip()
    value = re.sub(r"^hxxps://", "https://", value, flags=re.IGNORECASE)
    value = re.sub(r"^hxxp://", "http://", value, flags=re.IGNORECASE)
    return value.replace("[.]", ".")


def normalize_ioc(value):
    value = refang_ioc(value)
    if not value:
        raise ValueError("Empty IOC")

    if len(value) in HASH_LENGTHS and re.fullmatch(r"[a-fA-F0-9]+", value):
        return HASH_LENGTHS[len(value)], value.lower()

    try:
        return "ip", str(ipaddress.ip_address(value))
    except ValueError:
        pass

    if "://" in value:
        try:
            parsed = urllib.parse.urlsplit(value)
            hostname = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Invalid URL format or port") from exc
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Only HTTP and HTTPS URLs are supported")
        if not hostname or parsed.username or parsed.password:
            raise ValueError("Invalid URL or embedded credentials")
        host = hostname.encode("idna").decode("ascii").lower()
        netloc = f"[{host}]" if ":" in host else host
        if port:
            netloc += f":{port}"
        normalized = urllib.parse.urlunsplit((
            parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""
        ))
        return "url", normalized

    domain = value.rstrip(".").encode("idna").decode("ascii").lower()
    if len(domain) > 253 or not domain:
        raise ValueError("Invalid domain length")
    labels = domain.split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
           for x in labels):
        raise ValueError("Invalid domain format")
    if len(labels) < 2:
        raise ValueError("Domain must contain at least two labels")
    return "domain", domain


class VirusTotal:
    """VirusTotal API v3 passive lookups. Requires VIRUSTOTAL_API_KEY."""

    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key, timeout=15, retries=2):
        if not api_key:
            raise ValueError("VIRUSTOTAL_API_KEY is not configured")
        self.api_key = api_key
        self.timeout = timeout
        self.retries = retries
        self.cache = {}

    def lookup(self, kind, value):
        cache_key = (kind, value)
        if cache_key in self.cache:
            return dict(self.cache[cache_key])

        if kind == "ip":
            path = f"ip_addresses/{value}"
        elif kind == "domain":
            path = f"domains/{value}"
        elif kind == "url":
            encoded = base64.urlsafe_b64encode(
                value.encode()
            ).decode().rstrip("=")
            path = f"urls/{encoded}"
        else:
            path = f"files/{value}"

        request = urllib.request.Request(
            f"{self.BASE}/{path}",
            headers={"x-apikey": self.api_key, "Accept": "application/json"}
        )
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    data = json.loads(response.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as exc:
                if exc.code not in (429, 500, 502, 503, 504) or attempt >= self.retries:
                    raise
                retry_after = exc.headers.get("Retry-After", "")
                try:
                    wait = min(float(retry_after), 30)
                except (TypeError, ValueError):
                    wait = min(2 ** attempt, 30)
                time.sleep(wait)

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        if malicious:
            verdict = "malicious"
        elif suspicious:
            verdict = "suspicious"
        elif stats:
            verdict = "no_detections"
        else:
            verdict = "unknown"

        result = {
            "verdict": verdict,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": stats.get("harmless"),
            "undetected": stats.get("undetected"),
            "reputation": attrs.get("reputation"),
            "last_analysis_date": attrs.get("last_analysis_date"),
        }
        self.cache[cache_key] = result
        return dict(result)


def enrich(value, provider=None):
    timestamp = datetime.now(timezone.utc).isoformat()
    try:
        kind, normalized = normalize_ioc(value)
    except (ValueError, UnicodeError) as exc:
        return {
            "input": value, "status": "invalid",
            "error": str(exc), "checked_at": timestamp
        }

    result = {
        "input": value,
        "type": kind,
        "ioc": normalized,
        "source": "VirusTotal" if provider else None,
        "checked_at": timestamp,
        "status": "unknown",
        "verdict": "unknown",
    }

    if provider is None:
        result["note"] = "No enrichment provider configured"
        return result

    try:
        details = provider.lookup(kind, normalized)
        result.update(details)
        result["status"] = "success"
    except urllib.error.HTTPError as exc:
        result.update(status="error", error=f"HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        result.update(status="error", error=type(exc).__name__)
    except (ValueError, KeyError, json.JSONDecodeError):
        result.update(status="error", error="Invalid provider response")

    return result


def main():
    parser = argparse.ArgumentParser(description="Passive IOC enrichment")
    parser.add_argument("input", help="Text file containing one IOC per line")
    parser.add_argument("--delay", type=float, default=16,
                        help="Seconds between API requests (default: 16)")
    parser.add_argument("--output", default="ioc-enrichment.json",
                        help="Output JSON file")
    args = parser.parse_args()

    if args.delay < 15:
        parser.error("Delay must be at least 15 seconds for public API rate limits")

    try:
        with open(args.input, encoding="utf-8") as handle:
            indicators = [
                line.strip() for line in handle
                if line.strip() and not line.lstrip().startswith("#")
            ]
    except OSError as exc:
        parser.error(str(exc))

    key = os.environ.get("VIRUSTOTAL_API_KEY")
    provider = VirusTotal(key) if key else None

    results = []
    for index, indicator in enumerate(indicators):
        results.append(enrich(indicator, provider))
        if provider and index < len(indicators) - 1:
            time.sleep(args.delay)

    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2)

    print(f"Processed: {len(results)}")
    print(f"Output: {args.output}")
    print(f"Provider: {'VirusTotal' if provider else 'None (normalization only)'}")


if __name__ == "__main__":
    main()
