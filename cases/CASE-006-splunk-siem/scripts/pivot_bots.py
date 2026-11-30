import argparse
import csv
import gzip
import json
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime
from pathlib import Path

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
CLIENT_IP = "23.22.63.114"
SERVER_IP = "192.168.250.70"
EXTERNAL_IPS = {"23.22.63.114", "108.161.187.134"}


def write_csv(path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def iis_pivot(data, out):
    rows = []
    with gzip.open(data / "botsv1.iis.csv.gz", "rt",
                   encoding="utf-8-sig", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            parts = row["_raw"].split()
            if len(parts) < 14 or parts[8] != CLIENT_IP:
                continue
            raw_time = datetime.strptime(
                parts[0] + " " + parts[1], "%Y-%m-%d %H:%M:%S"
            )
            utc = raw_time
            rows.append({
                "time_utc": utc.isoformat() + "Z",
                "time_source": row["_time"],
                "client_ip": parts[8],
                "method": parts[3],
                "uri": parts[4],
                "status": parts[11],
                "user_agent": parts[9],
            })

    rows.sort(key=lambda x: x["time_utc"])
    write_csv(out / "iis-client-23.22.63.114.csv", rows,
              ["time_utc", "time_source", "client_ip", "method",
               "uri", "status", "user_agent"])
    print("IIS pivot rows:", len(rows))


def http_pivot(data, out):
    rows = []
    with gzip.open(data / "botsv1.stream-http.csv.gz", "rt",
                   encoding="utf-8-sig", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            try:
                event = json.loads(row["_raw"])
            except (json.JSONDecodeError, TypeError):
                continue

            serialized = json.dumps(event, ensure_ascii=False)
            if CLIENT_IP not in serialized and "3791.exe" not in serialized.lower():
                continue

            rows.append({
                "time_utc": event.get("timestamp", ""),
                "csv_time": row["_time"],
                "client_ip": event.get("c_ip", ""),
                "server_ip": event.get("s_ip", ""),
                "method": event.get("http_method", ""),
                "uri": event.get("uri", event.get("uri_path", "")),
                "site": event.get("site", ""),
                "status": event.get("status", ""),
                "mentions_3791_exe": "3791.exe" in serialized.lower(),
                "raw_event": serialized,
            })

    write_csv(out / "stream-http-ip-filename-pivot.csv", rows,
              ["time_utc", "csv_time", "client_ip", "server_ip",
               "method", "uri", "site", "status",
               "mentions_3791_exe", "raw_event"])
    print("Stream HTTP pivot rows:", len(rows))


def sysmon_pivots(data, out):
    event_counts = Counter()
    aug10_counts = Counter()
    processes = []
    networks = []

    with gzip.open(data / "botsv1.sysmon.csv.gz", "rt",
                   encoding="utf-8-sig", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            raw = row.get("_raw", "")
            try:
                root = ET.fromstring(raw)
            except ET.ParseError:
                continue

            system = root.find("e:System", NS)
            if system is None:
                continue

            event_id_node = system.find("e:EventID", NS)
            time_node = system.find("e:TimeCreated", NS)
            computer_node = system.find("e:Computer", NS)
            if event_id_node is None:
                continue

            event_id = event_id_node.text or ""
            event_counts[event_id] += 1
            utc = time_node.get("SystemTime", "") if time_node is not None else ""
            computer = computer_node.text if computer_node is not None else ""

            if utc.startswith("2016-08-10"):
                aug10_counts[event_id] += 1

            data_fields = {
                item.get("Name", ""): item.text or ""
                for item in root.findall(".//e:EventData/e:Data", NS)
            }

            if event_id == "1":
                image = data_fields.get("Image", "")
                parent = data_fields.get("ParentImage", "")
                command = data_fields.get("CommandLine", "")
                relevant = (
                    "php-cgi.exe" in image.lower()
                    or "3791.exe" in image.lower()
                    or ("cmd.exe" in image.lower()
                        and ("php-cgi.exe" in parent.lower()
                             or "3791.exe" in parent.lower()))
                )
                if relevant and utc.startswith("2016-08-10"):
                    processes.append({
                        "time_utc": utc,
                        "computer": computer,
                        "image": image,
                        "parent_image": parent,
                        "command_line": command,
                        "user": data_fields.get("User", ""),
                        "process_id": data_fields.get("ProcessId", ""),
                        "parent_process_id": data_fields.get("ParentProcessId", ""),
                        "sha256": data_fields.get("Hashes", ""),
                    })

            if event_id == "3":
                source_ip = data_fields.get("SourceIp", "")
                dest_ip = data_fields.get("DestinationIp", "")
                image = data_fields.get("Image", "")
                if (source_ip == SERVER_IP
                        and dest_ip in EXTERNAL_IPS
                        and data_fields.get("Initiated", "").lower() == "true"):
                    if utc.startswith("2016-08-10"):
                        networks.append({
                            "time_utc": utc,
                            "computer": computer,
                            "image": image,
                            "user": data_fields.get("User", ""),
                            "initiated": data_fields.get("Initiated", ""),
                            "source_ip": source_ip,
                            "source_port": data_fields.get("SourcePort", ""),
                            "destination_ip": dest_ip,
                            "destination_port": data_fields.get("DestinationPort", ""),
                            "process_id": data_fields.get("ProcessId", ""),
                        })

    write_csv(out / "sysmon-process-pivot.csv", processes,
              ["time_utc", "computer", "image", "parent_image",
               "command_line", "user", "process_id",
               "parent_process_id", "sha256"])
    write_csv(out / "sysmon-network-pivot.csv", networks,
              ["time_utc", "computer", "image", "user", "initiated",
               "source_ip", "source_port", "destination_ip",
               "destination_port", "process_id"])

    count_rows = [
        {"scope": "entire_export", "event_id": k, "count": v}
        for k, v in sorted(event_counts.items())
    ] + [
        {"scope": "2016-08-10_all_hosts", "event_id": k, "count": v}
        for k, v in sorted(aug10_counts.items())
    ]
    write_csv(out / "sysmon-event-counts.csv", count_rows,
              ["scope", "event_id", "count"])

    print("Sysmon process rows:", len(processes))
    print("Sysmon network rows:", len(networks))
    print("Sysmon event counts:", dict(event_counts))
    print("Sysmon 10-Aug event counts:", dict(aug10_counts))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    iis_pivot(args.data_dir, args.out_dir)
    http_pivot(args.data_dir, args.out_dir)
    sysmon_pivots(args.data_dir, args.out_dir)


if __name__ == "__main__":
    main()
