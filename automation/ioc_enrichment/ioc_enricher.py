#!/usr/bin/env python3
"""Passive IOC enrichment for SOC-Casebook. Python standard library only."""

import argparse
import base64
import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone


HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
DEFAULT_CACHE_PATH = "~/.cache/soc-casebook/virustotal-cache.json"
DEFAULT_CACHE_TTL = 24 * 60 * 60
RETRYABLE_HTTP_CODES = (429, 500, 502, 503, 504)


def refang_ioc(value):
    """Convert commonly defanged IOC notation into parseable indicators."""
    value = value.strip()
    value = value.replace("[:]", ":")
    value = re.sub(r"\[\.]|\(\.\)|\[dot\]", ".", value, flags=re.IGNORECASE)
    value = re.sub(r"^hxxps://", "https://", value, flags=re.IGNORECASE)
    value = re.sub(r"^hxxp://", "http://", value, flags=re.IGNORECASE)
    return value


def _normalize_domain(value):
    """Validate and normalize a domain name, including IDN labels."""
    try:
        domain = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid domain encoding") from exc

    if not domain or len(domain) > 253:
        raise ValueError("Invalid domain length")

    labels = domain.split(".")
    label_pattern = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"

    if any(not re.fullmatch(label_pattern, label) for label in labels):
        raise ValueError("Invalid domain format")

    if len(labels) < 2:
        raise ValueError("Domain must contain at least two labels")

    return domain


def normalize_ioc(value):
    """Return an IOC as a (type, normalized_value) tuple."""
    if not isinstance(value, str):
        raise ValueError("IOC must be a string")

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

        if not hostname or parsed.username is not None or parsed.password is not None:
            raise ValueError("Invalid URL or embedded credentials")

        try:
            ipaddress.ip_address(hostname)
            host = hostname.lower()
        except ValueError:
            host = _normalize_domain(hostname)

        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc += f":{port}"

        normalized = urllib.parse.urlunsplit((
            parsed.scheme.lower(),
            netloc,
            parsed.path or "/",
            parsed.query,
            "",
        ))
        return "url", normalized

    return "domain", _normalize_domain(value)


class VirusTotal:
    """VirusTotal API v3 passive lookups with a local persistent cache."""

    BASE = "https://www.virustotal.com/api/v3"

    def __init__(
        self,
        api_key,
        timeout=15,
        retries=2,
        cache_path=None,
        cache_ttl=DEFAULT_CACHE_TTL,
    ):
        if not api_key:
            raise ValueError("VIRUSTOTAL_API_KEY is not configured")

        self.api_key = api_key
        self.timeout = timeout
        self.retries = retries
        self.cache_path = os.path.expanduser(cache_path or DEFAULT_CACHE_PATH)
        self.cache_ttl = cache_ttl
        self.cache = {}
        self.cache_times = {}
        self._load_cache()

    def _load_cache(self):
        """Load unexpired successful results; ignore unusable cache files."""
        try:
            with open(self.cache_path, encoding="utf-8") as handle:
                stored = json.load(handle)

            if not isinstance(stored, dict) or stored.get("version") != 1:
                return

            entries = stored.get("entries", {})
            if not isinstance(entries, dict):
                return

            now = time.time()
            for key, entry in entries.items():
                if not isinstance(entry, dict):
                    continue

                cached_at = entry.get("cached_at")
                result = entry.get("result")

                if (
                    isinstance(cached_at, (int, float))
                    and not isinstance(cached_at, bool)
                    and isinstance(result, dict)
                    and 0 <= now - cached_at < self.cache_ttl
                ):
                    self.cache[key] = result
                    self.cache_times[key] = cached_at

        except (OSError, ValueError, TypeError):
            # Cache failures must never prevent a live lookup.
            return

    def _save_cache(self):
        """Write the cache atomically with owner-only file permissions."""
        directory = os.path.dirname(self.cache_path) or "."
        temporary_path = None

        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
            entries = {
                key: {
                    "cached_at": self.cache_times[key],
                    "result": result,
                }
                for key, result in self.cache.items()
                if key in self.cache_times
            }

            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=directory,
                prefix=".virustotal-cache-",
                suffix=".tmp",
                delete=False,
            ) as handle:
                temporary_path = handle.name
                json.dump(
                    {"version": 1, "entries": entries},
                    handle,
                    indent=2,
                )
                handle.write("\n")

            os.chmod(temporary_path, 0o600)
            os.replace(temporary_path, self.cache_path)

        except OSError:
            # A cache write failure must not discard a successful API result.
            pass

        finally:
            if temporary_path and os.path.exists(temporary_path):
                try:
                    os.unlink(temporary_path)
                except OSError:
                    pass

    def lookup(self, kind, value):
        """Look up one normalized IOC, using the cache when available."""
        cache_key = json.dumps([kind, value], separators=(",", ":"))
        cached_at = self.cache_times.get(cache_key)

        if cached_at is not None:
            age = time.time() - cached_at
            if 0 <= age < self.cache_ttl:
                return dict(self.cache[cache_key])

            self.cache.pop(cache_key, None)
            self.cache_times.pop(cache_key, None)

        if kind == "ip":
            path = f"ip_addresses/{value}"
        elif kind == "domain":
            path = f"domains/{value}"
        elif kind == "url":
            encoded = base64.urlsafe_b64encode(
                value.encode("utf-8")
            ).decode("ascii").rstrip("=")
            path = f"urls/{encoded}"
        elif kind in ("md5", "sha1", "sha256"):
            path = f"files/{value}"
        else:
            raise ValueError(f"Unsupported IOC type: {kind}")

        request = urllib.request.Request(
            f"{self.BASE}/{path}",
            headers={
                "x-apikey": self.api_key,
                "Accept": "application/json",
            },
        )

        data = None
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(
                    request,
                    timeout=self.timeout,
                ) as response:
                    data = json.loads(response.read().decode("utf-8"))
                break

            except urllib.error.HTTPError as exc:
                if exc.code not in RETRYABLE_HTTP_CODES or attempt >= self.retries:
                    raise

                retry_after = exc.headers.get("Retry-After", "")
                try:
                    wait = min(max(float(retry_after), 0), 30)
                except (TypeError, ValueError):
                    wait = min(2 ** attempt, 30)

                time.sleep(wait)

        if data is None:
            raise ValueError("VirusTotal returned no data")

        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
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
            "reputation": attributes.get("reputation"),
            "last_analysis_date": attributes.get("last_analysis_date"),
        }

        # Only successful provider responses are persisted.
        self.cache[cache_key] = result
        self.cache_times[cache_key] = time.time()
        self._save_cache()
        return dict(result)


def enrich(value, provider=None):
    """Normalize an IOC and optionally enrich it with a provider."""
    timestamp = datetime.now(timezone.utc).isoformat()

    try:
        kind, normalized = normalize_ioc(value)
    except (ValueError, UnicodeError) as exc:
        return {
            "input": value,
            "status": "invalid",
            "error": str(exc),
            "checked_at": timestamp,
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
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        result.update(status="error", error="Invalid provider response")

    return result


def main():
    parser = argparse.ArgumentParser(description="Passive IOC enrichment")
    parser.add_argument(
        "input",
        help="Text file containing one IOC per line",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=16,
        help="Seconds between API requests (default: 16)",
    )
    parser.add_argument(
        "--output",
        default="ioc-enrichment.json",
        help="Output JSON file",
    )
    parser.add_argument(
        "--cache",
        default=DEFAULT_CACHE_PATH,
        help="Persistent VirusTotal cache file",
    )
    args = parser.parse_args()

    if args.delay < 15:
        parser.error(
            "Delay must be at least 15 seconds for public API rate limits"
        )

    try:
        with open(args.input, encoding="utf-8") as handle:
            indicators = [
                line.strip()
                for line in handle
                if line.strip() and not line.lstrip().startswith("#")
            ]
    except OSError as exc:
        parser.error(str(exc))

    api_key = os.environ.get("VIRUSTOTAL_API_KEY")
    provider = (
        VirusTotal(api_key, cache_path=args.cache)
        if api_key
        else None
    )

    results = []
    for index, indicator in enumerate(indicators):
        results.append(enrich(indicator, provider))

        if provider and index < len(indicators) - 1:
            time.sleep(args.delay)

    try:
        with open(args.output, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2)
            handle.write("\n")
    except OSError as exc:
        parser.error(f"Could not write output: {exc}")

    print(f"Processed: {len(results)}")
    print(f"Output: {args.output}")
    print(
        "Provider: "
        f"{'VirusTotal' if provider else 'None (normalization only)'}"
    )


if __name__ == "__main__":
    main()
