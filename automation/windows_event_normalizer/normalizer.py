import argparse
import json
import sys


def normalize_event(event):
    if not isinstance(event, dict):
        raise ValueError("Event must be a dictionary")

    system = event.get("System", {})
    event_data = event.get("EventData", {})

    if not isinstance(system, dict):
        raise ValueError("System must be a dictionary")

    if not isinstance(event_data, dict):
        raise ValueError("EventData must be a dictionary")

    provider = system.get("Provider", {})
    time_created = system.get("TimeCreated", {})

    if not isinstance(provider, dict):
        raise ValueError("Provider must be a dictionary")

    if not isinstance(time_created, dict):
        raise ValueError("TimeCreated must be a dictionary")

    return {
        "event_id": system.get("EventID"),
        "timestamp": time_created.get("SystemTime"),
        "computer": system.get("Computer"),
        "channel": system.get("Channel"),
        "provider": provider.get("Name"),
        "event_record_id": system.get("EventRecordID"),
        "event_data": dict(event_data)
    }


def normalize_events(events):
    if not isinstance(events, list):
        raise ValueError("Events must be a list")

    return [normalize_event(event) for event in events]


def export_json(records, output_file):
    if not isinstance(records, list):
        raise ValueError("Records must be a list")

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Normalize parsed Windows Event Log JSON records."
    )
    parser.add_argument("input_file", help="Input JSON file")
    parser.add_argument(
        "-o", "--output",
        default="normalized-events.json",
        help="Output JSON file"
    )
    args = parser.parse_args(argv)

    try:
        with open(args.input_file, encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, list):
            records = normalize_events(data)
        else:
            records = [normalize_event(data)]

        export_json(records, args.output)
        print(f"Normalized {len(records)} event(s) to {args.output}")
        return 0

    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
