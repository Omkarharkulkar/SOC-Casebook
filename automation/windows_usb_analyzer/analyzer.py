USB_EVENTS = {
    20001: "Device configured",
    20003: "Device started",
    2100: "Device installation requested",
    2102: "Device installation completed",
}


def analyze_usb_events(events):
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    results = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("each event must be a dictionary")

        event_id = event.get("event_id", event.get("EventID"))
        if isinstance(event_id, bool) or event_id not in USB_EVENTS:
            continue

        data = event.get("event_data", event.get("EventData", {}))
        if not isinstance(data, dict):
            data = {}

        results.append({
            "event_id": event_id,
            "activity": USB_EVENTS[event_id],
            "timestamp": event.get("timestamp"),
            "computer": event.get("computer"),
            "device_instance_id": data.get("DeviceInstanceId"),
            "device_description": data.get("DeviceDescription"),
            "class_name": data.get("ClassName"),
            "manufacturer": data.get("Manufacturer"),
            "driver_name": data.get("DriverName"),
            "user": data.get("User"),
            "review_required": True,
            "analyst_note": "Correlate device activity with asset inventory and approved usage.",
            "original_event": event,
        })

    return results
