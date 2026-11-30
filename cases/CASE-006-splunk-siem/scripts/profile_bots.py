import csv
import gzip
import json
from collections import Counter

BASE = "/home/omkarubuntu/case006-private/"

def show(title, counter, limit=10):
    print(f"\n{title}")
    for key, count in counter.most_common(limit):
        print(f"  {count:>8}  {key}")

def profile_iis():
    counts = {k: Counter() for k in ("method", "status", "client_ip", "uri")}
    times = []
    total = 0

    with gzip.open(BASE + "botsv1.iis.csv.gz", "rt",
                   encoding="utf-8-sig", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            total += 1
            times.append(row["_time"])
            parts = row["_raw"].split()
            if len(parts) >= 14:
                counts["method"][parts[3]] += 1
                counts["uri"][parts[4]] += 1
                counts["client_ip"][parts[8]] += 1
                counts["status"][parts[11]] += 1

    print("\n=== IIS ===")
    print("Records:", total)
    print("Time range:", min(times), "to", max(times))
    for key, counter in counts.items():
        show(key, counter)

def profile_http():
    counts = {k: Counter() for k in
              ("site", "http_method", "status", "src_ip", "dest_ip", "uri_path")}
    times = []
    total = 0
    malformed = 0

    with gzip.open(BASE + "botsv1.stream-http.csv.gz", "rt",
                   encoding="utf-8-sig", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            total += 1
            times.append(row["_time"])
            try:
                event = json.loads(row["_raw"])
            except (json.JSONDecodeError, TypeError):
                malformed += 1
                continue

            for key in counts:
                value = event.get(key)
                if value not in (None, ""):
                    counts[key][str(value)] += 1

    print("\n=== STREAM:HTTP ===")
    print("Records:", total)
    print("Malformed JSON:", malformed)
    print("Time range:", min(times), "to", max(times))
    for key, counter in counts.items():
        show(key, counter)

if __name__ == "__main__":
    profile_iis()
    profile_http()
