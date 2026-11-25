import importlib.util
import os
import sys
import types
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)


def _load_module(dotted: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(dotted, os.path.join(ROOT, rel_path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[dotted] = mod
    spec.loader.exec_module(mod)
    return mod


try:
    import flask  # noqa: F401
    from app.services.anomaly_detector import detect_baseline_anomalies
    from app.services.ip_analyzer import classify_ip_address
    from app.services.log_analyzer import parse_log_payload
    from app.utils.validators import validate_ip_address, validate_registration, validate_upload
except ImportError:
    for pkg in ("app", "app.services", "app.utils"):
        if pkg not in sys.modules:
            sys.modules[pkg] = types.ModuleType(pkg)
    validators_mod = _load_module("app.utils.validators", "app/utils/validators.py")
    ip_mod = _load_module("app.services.ip_analyzer", "app/services/ip_analyzer.py")
    log_mod = _load_module("app.services.log_analyzer", "app/services/log_analyzer.py")
    anom_mod = _load_module("app.services.anomaly_detector", "app/services/anomaly_detector.py")

    validate_ip_address = validators_mod.validate_ip_address
    validate_registration = validators_mod.validate_registration
    validate_upload = validators_mod.validate_upload
    classify_ip_address = ip_mod.classify_ip_address
    parse_log_payload = log_mod.parse_log_payload
    detect_baseline_anomalies = anom_mod.detect_baseline_anomalies


class NetSentinelCoreUnitTests(unittest.TestCase):
    def test_log_parsing_csv_and_malformed(self):
        csv_data = (
            "timestamp,source_ip,destination_ip,source_port,destination_port,protocol,http_method,status_code,bytes_transferred,action\n"
            "2026-11-25T08:00:00Z,10.20.1.14,10.20.10.5,42001,443,HTTPS,GET,200,1200,ALLOW\n"
            "2026-11-25T08:00:05Z,not_an_ip,10.20.10.5,42002,22,SSH,,,400,FAILED_AUTH\n"
        )
        res = parse_log_payload(csv_data, "CSV")
        self.assertEqual(res["total_records"], 2)
        self.assertEqual(res["parsed_records"], 1)
        self.assertEqual(res["malformed_records"], 1)
        self.assertEqual(res["events"][0]["source_ip"], "10.20.1.14")

    def test_log_parsing_json_and_text(self):
        json_data = '{"events": [{"source_ip": "185.220.101.47", "destination_ip": "10.20.10.5", "destination_port": 22, "protocol": "SSH", "action": "FAILED_AUTH"}]}'
        res_json = parse_log_payload(json_data, "JSON")
        self.assertEqual(res_json["parsed_records"], 1)

        text_data = "2026-11-25T08:05:10Z sshd[1942]: Failed password for invalid user admin from 185.220.101.47 port 52001 ssh2 DST=10.20.10.5 DPT=22\n"
        res_text = parse_log_payload(text_data, "TEXT")
        self.assertEqual(res_text["parsed_records"], 1)
        self.assertEqual(res_text["events"][0]["action"], "FAILED_AUTH")

    def test_file_upload_validation(self):
        self.assertIsNotNone(validate_upload("payload.exe", 500, {"csv", "json", "log", "txt"}, 5_000_000))
        self.assertIsNotNone(validate_upload("empty.csv", 0, {"csv", "json", "log", "txt"}, 5_000_000))
        self.assertIsNotNone(validate_upload("huge.csv", 6_000_000, {"csv", "json", "log", "txt"}, 5_000_000))
        self.assertIsNone(validate_upload("valid.csv", 2048, {"csv", "json", "log", "txt"}, 5_000_000))

    def test_ip_validation_and_classification(self):
        self.assertTrue(validate_ip_address("192.168.1.10"))
        self.assertFalse(validate_ip_address("999.999.1.1"))
        self.assertEqual(classify_ip_address("10.20.1.5"), "PRIVATE")
        self.assertEqual(classify_ip_address("127.0.0.1"), "LOOPBACK")
        self.assertEqual(classify_ip_address("185.220.101.47"), "PUBLIC")

    def test_traffic_anomaly_detector(self):
        buckets = [
            {"bucket_time": "2026-11-25T08:00:00Z", "events": 5},
            {"bucket_time": "2026-11-25T08:01:00Z", "events": 6},
            {"bucket_time": "2026-11-25T08:02:00Z", "events": 4},
            {"bucket_time": "2026-11-25T08:03:00Z", "events": 5},
            {"bucket_time": "2026-11-25T08:04:00Z", "events": 48},
        ]
        anomalies = detect_baseline_anomalies(buckets, z_threshold=1.8, min_events=15)
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0]["bucket_events"], 48)

    def test_registration_validation(self):
        self.assertIsNotNone(validate_registration("ab", "bad", "123"))
        self.assertIsNone(validate_registration("soc_analyst", "analyst@example.com", "StrongPass!123"))


try:
    from app import create_app, db
    from app.models import InvestigationNote, NetworkEvent, SecurityAlert, User
    from app.services.detection_engine import run_detection_engine
    from config import TestConfig
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False


@unittest.skipUnless(FLASK_AVAILABLE, "Flask/SQLAlchemy packages not installed in active Python runtime")
class NetSentinelFlaskIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(TestConfig)
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.client = self.app.test_client()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    def test_authentication_and_access_control(self):
        resp = self.client.get("/dashboard")
        self.assertEqual(resp.status_code, 302)

        reg = self.client.post(
            "/register",
            data={
                "username": "admin_user",
                "email": "admin@netsentinel.local",
                "password": "StrongPassword123",
                "confirm_password": "StrongPassword123",
            },
            follow_redirects=True,
        )
        self.assertEqual(reg.status_code, 200)
        self.assertIn(b"Security Operations Dashboard", reg.data)

    def test_brute_force_port_scan_alert_generation_and_resolution(self):
        now = datetime.now(timezone.utc)
        for i in range(6):
            db.session.add(
                NetworkEvent(
                    timestamp=now + timedelta(seconds=i * 5),
                    source_ip="185.220.101.47",
                    destination_ip="10.20.10.5",
                    destination_port=22,
                    protocol="SSH",
                    action="FAILED_AUTH",
                )
            )
        for idx, port in enumerate([21, 22, 23, 25, 80, 443, 445, 3306, 3389]):
            db.session.add(
                NetworkEvent(
                    timestamp=now + timedelta(seconds=idx * 2),
                    source_ip="45.155.205.91",
                    destination_ip="10.20.10.12",
                    destination_port=port,
                    protocol="TCP",
                    action="DENY",
                )
            )
        db.session.commit()

        summary = run_detection_engine()
        self.assertGreaterEqual(summary["alerts_created"], 2)

        bf_alert = SecurityAlert.query.filter_by(category="BRUTE_FORCE").first()
        ps_alert = SecurityAlert.query.filter_by(category="PORT_SCAN").first()
        self.assertIsNotNone(bf_alert)
        self.assertIsNotNone(ps_alert)

        user = User(username="analyst1", email="a1@test.local", role="analyst")
        user.set_password("StrongPassword123")
        db.session.add(user)
        db.session.commit()

        note = InvestigationNote(alert_id=bf_alert.id, user_id=user.id, author_name=user.username, note="Verified brute force")
        db.session.add(note)
        bf_alert.status = "RESOLVED"
        db.session.commit()

        self.assertEqual(len(bf_alert.notes), 1)
        self.assertEqual(bf_alert.status, "RESOLVED")


if __name__ == "__main__":
    unittest.main()
