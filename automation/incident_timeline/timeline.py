from datetime import datetime, timezone
import json
import csv


def parse_timestamp(value):
    if not isinstance(value, str) or not value.strip():
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return timestamp.astimezone(timezone.utc)

    except ValueError:
        return None


def build_timeline(events):
    if not isinstance(events, list):
        raise ValueError("Events must be a list")

    timeline = []
    invalid_timestamps = []

    for index, event in enumerate(events):
        if not isinstance(event, dict):
            raise ValueError("Each event must be a JSON object")

        timestamp = parse_timestamp(event.get("timestamp"))

        record = dict(event)

        if timestamp is None:
            record["normalized_timestamp"] = None
            invalid_timestamps.append(record)
            continue

        record["normalized_timestamp"] = (
            timestamp.isoformat().replace("+00:00", "Z")
        )

        timeline.append(record)

    timeline.sort(
        key=lambda event: event["normalized_timestamp"]
    )

    return {
        "total_events": len(events),
        "valid_timestamp_events": len(timeline),
        "invalid_timestamp_events": len(invalid_timestamps),
        "timeline": timeline,
        "events_without_valid_timestamps": invalid_timestamps
    }


def export_json(result, output_file):
    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(result, file, indent=4)


def export_csv(result, output_file):
    fields = [
        "normalized_timestamp",
        "timestamp",
        "source",
        "hostname",
        "user",
        "event_id",
        "description"
    ]

    with open(output_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for event in result["timeline"]:
            writer.writerow({
                field: event.get(field, "")
                for field in fields
            })
