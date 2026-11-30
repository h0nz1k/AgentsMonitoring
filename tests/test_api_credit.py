from __future__ import annotations

import json
import tempfile
import unittest
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from agentsmon.api_credit import SNAPSHOT_FILENAME, load_projected, project_snapshot

NOW = datetime(2025, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
LOCAL_TODAY = date(2025, 6, 15)
EXPIRES_AT = "2025-06-15T20:16:00+01:00"


def _base(**overrides):
    snap = {
        "source": "console_manual",
        "grant_cents": 10_000,
        "remaining_cents": 5_000,
        "verified_at": (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
    }
    snap.update(overrides)
    return snap


class TestProjectSnapshot(unittest.TestCase):
    def test_json_round_trip_source(self):
        raw = json.loads(json.dumps(_base()))
        out = project_snapshot(raw, now=NOW, local_today=LOCAL_TODAY)
        self.assertIsNotNone(out)
        self.assertEqual(out["source"], "console_manual")

    def test_preserves_zero_remaining(self):
        out = project_snapshot(_base(remaining_cents=0), now=NOW, local_today=LOCAL_TODAY)
        self.assertEqual(out["remaining_cents"], 0)

    def test_rejects_extra_key(self):
        raw = _base()
        raw["bogus"] = 1
        self.assertIsNone(project_snapshot(raw, now=NOW, local_today=LOCAL_TODAY))

    def test_missing_expires_unknown(self):
        out = project_snapshot(_base(), now=NOW, local_today=LOCAL_TODAY)
        self.assertNotIn("expires_on", out)
        self.assertNotIn("expires_at", out)
        self.assertEqual(out["expiry_status"], "unknown")

    def test_null_expires_on_unknown(self):
        out = project_snapshot(_base(expires_on=None), now=NOW, local_today=LOCAL_TODAY)
        self.assertIsNone(out["expires_on"])
        self.assertEqual(out["expiry_status"], "unknown")

    def test_fresh_not_stale_at_24h(self):
        raw = _base(verified_at=(NOW - timedelta(hours=24)).isoformat().replace("+00:00", "Z"))
        out = project_snapshot(raw, now=NOW, local_today=LOCAL_TODAY)
        self.assertFalse(out["stale"])

    def test_stale_after_24h1s(self):
        raw = _base(verified_at=(NOW - timedelta(hours=24, seconds=1)).isoformat().replace("+00:00", "Z"))
        out = project_snapshot(raw, now=NOW, local_today=LOCAL_TODAY)
        self.assertTrue(out["stale"])

    def test_future_61s_rejected(self):
        raw = _base(verified_at=(NOW + timedelta(seconds=61)).isoformat().replace("+00:00", "Z"))
        self.assertIsNone(project_snapshot(raw, now=NOW, local_today=LOCAL_TODAY))

    def test_future_60s_accepted(self):
        raw = _base(verified_at=(NOW + timedelta(seconds=60)).isoformat().replace("+00:00", "Z"))
        self.assertIsNotNone(project_snapshot(raw, now=NOW, local_today=LOCAL_TODAY))

    def test_overflow_verified_at(self):
        raw = _base(verified_at="0001-01-01T00:00:00+01:00")
        self.assertIsNone(project_snapshot(raw, now=NOW, local_today=LOCAL_TODAY))

    def test_expiry_on_active(self):
        out = project_snapshot(_base(expires_on="2025-06-20"), now=NOW, local_today=LOCAL_TODAY)
        self.assertEqual(out["expiry_status"], "active")

    def test_expiry_on_today(self):
        out = project_snapshot(_base(expires_on="2025-06-15"), now=NOW, local_today=LOCAL_TODAY)
        self.assertEqual(out["expiry_status"], "expiring_today")

    def test_expiry_on_expired(self):
        out = project_snapshot(_base(expires_on="2025-06-14"), now=NOW, local_today=LOCAL_TODAY)
        self.assertEqual(out["expiry_status"], "expired")

    def test_stale_independent_of_expiry(self):
        raw = _base(
            verified_at=(NOW - timedelta(hours=24, seconds=1)).isoformat().replace("+00:00", "Z"),
            expires_on="2025-06-20",
        )
        out = project_snapshot(raw, now=NOW, local_today=LOCAL_TODAY)
        self.assertTrue(out["stale"])
        self.assertEqual(out["expiry_status"], "active")

    def test_expires_at_preserves_offset_string(self):
        out = project_snapshot(_base(expires_at=EXPIRES_AT), now=NOW, local_today=LOCAL_TODAY)
        self.assertEqual(out["expires_at"], EXPIRES_AT)
        self.assertEqual(out["expiry_status"], "expiring_today")

    def test_expires_at_active_future_day(self):
        out = project_snapshot(
            _base(expires_at="2025-06-20T20:16:00+01:00"), now=NOW, local_today=LOCAL_TODAY)
        self.assertEqual(out["expiry_status"], "active")

    def test_expires_at_expired_after_exact_time(self):
        # 20:16 CET = 19:16 UTC; NOW is 12:00 UTC same day → still expiring_today
        mid = datetime(2025, 6, 15, 19, 16, 0, tzinfo=timezone.utc)
        out = project_snapshot(_base(expires_at=EXPIRES_AT), now=mid, local_today=LOCAL_TODAY)
        self.assertEqual(out["expiry_status"], "expired")

    def test_expires_at_before_exact_time_same_day(self):
        just_before = datetime(2025, 6, 15, 19, 15, 59, tzinfo=timezone.utc)
        out = project_snapshot(
            _base(expires_at=EXPIRES_AT), now=just_before, local_today=LOCAL_TODAY)
        self.assertEqual(out["expiry_status"], "expiring_today")

    def test_expires_at_rejects_naive(self):
        self.assertIsNone(project_snapshot(
            _base(expires_at="2025-06-15T20:16:00"), now=NOW, local_today=LOCAL_TODAY))

    def test_expires_at_wins_over_expires_on(self):
        out = project_snapshot(
            _base(expires_at="2025-06-20T20:16:00+01:00", expires_on="2025-06-14"),
            now=NOW, local_today=LOCAL_TODAY)
        self.assertEqual(out["expiry_status"], "active")
        self.assertEqual(out["expires_on"], "2025-06-14")
        self.assertEqual(out["expires_at"], "2025-06-20T20:16:00+01:00")


class TestLoadProjected(unittest.TestCase):
    def test_missing_file_is_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(load_projected(tmp, now=NOW, local_today=LOCAL_TODAY))

    def test_loads_valid_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / SNAPSHOT_FILENAME
            path.write_text(json.dumps(_base(expires_at=EXPIRES_AT)), encoding="utf-8")
            out = load_projected(tmp, now=NOW, local_today=LOCAL_TODAY)
            self.assertIsNotNone(out)
            self.assertEqual(out["remaining_cents"], 5_000)
            self.assertEqual(out["expires_at"], EXPIRES_AT)

    def test_invalid_json_is_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / SNAPSHOT_FILENAME).write_text("{", encoding="utf-8")
            self.assertIsNone(load_projected(tmp, now=NOW, local_today=LOCAL_TODAY))


if __name__ == "__main__":
    unittest.main()
