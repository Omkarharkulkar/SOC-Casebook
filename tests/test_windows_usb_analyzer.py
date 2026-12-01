import unittest
from automation.windows_usb_analyzer.analyzer import analyze_usb_events


class TestUSBAnalyzer(unittest.TestCase):
    def setUp(self):
        self.event = {
            "event_id": 20001,
            "timestamp": "2026-12-01T10:00:00Z",
            "computer": "HOST-01",
            "event_data": {
                "DeviceInstanceId": "USB\\VID_1234",
                "DeviceDescription": "USB Storage Device",
                "ClassName": "USB",
                "Manufacturer": "Example",
                "DriverName": "usbdriver",
                "User": "analyst",
            },
        }

    def test_configured(self):
        self.assertEqual(analyze_usb_events([self.event])[0]["activity"], "Device configured")

    def test_started(self):
        self.assertEqual(analyze_usb_events([{"event_id": 20003}])[0]["activity"], "Device started")

    def test_install_requested(self):
        self.assertEqual(analyze_usb_events([{"event_id": 2100}])[0]["activity"], "Device installation requested")

    def test_install_completed(self):
        self.assertEqual(analyze_usb_events([{"event_id": 2102}])[0]["activity"], "Device installation completed")

    def test_device_id(self):
        self.assertEqual(analyze_usb_events([self.event])[0]["device_instance_id"], "USB\\VID_1234")

    def test_description(self):
        self.assertEqual(analyze_usb_events([self.event])[0]["device_description"], "USB Storage Device")

    def test_class_and_manufacturer(self):
        result = analyze_usb_events([self.event])[0]
        self.assertEqual(result["class_name"], "USB")
        self.assertEqual(result["manufacturer"], "Example")

    def test_driver(self):
        self.assertEqual(analyze_usb_events([self.event])[0]["driver_name"], "usbdriver")

    def test_user(self):
        self.assertEqual(analyze_usb_events([self.event])[0]["user"], "analyst")

    def test_host_and_timestamp(self):
        result = analyze_usb_events([self.event])[0]
        self.assertEqual(result["computer"], "HOST-01")
        self.assertEqual(result["timestamp"], "2026-12-01T10:00:00Z")

    def test_preserves_original(self):
        self.assertIs(analyze_usb_events([self.event])[0]["original_event"], self.event)

    def test_review_required(self):
        self.assertTrue(analyze_usb_events([self.event])[0]["review_required"])

    def test_ignores_unrelated(self):
        self.assertEqual(analyze_usb_events([{"event_id": 4624}]), [])

    def test_missing_fields(self):
        result = analyze_usb_events([{"event_id": 20001}])[0]
        self.assertIsNone(result["device_instance_id"])

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            analyze_usb_events("invalid")
        with self.assertRaises(ValueError):
            analyze_usb_events([None])


if __name__ == "__main__":
    unittest.main()
