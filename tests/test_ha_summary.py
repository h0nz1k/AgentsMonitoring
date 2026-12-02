"""GET /api/ha/summary — allowlisted read-only Home Assistant payload from the state cache."""
import http.client
import json
import os
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from agentsmon import dashboard as d


ADMIN, HA_NODE, OTHER_NODE = "owner@example.com", "homeassistant", "other-node"


def _walk_keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _walk_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk_keys(item)


SAMPLE_STATE = {
    "time": 1_700_000_000,
    "stale": False,
    "loading": False,
    "overall": {"level": "warning", "count": 2, "summary_cs": "1 kritický · 1 upozornění"},
    "attention": [
        {"severity": "critical", "text_cs": "Agent X: neběží"},
        {"severity": "warning", "text_cs": "Claude: vyčerpáno"},
        {"severity": "info", "text_cs": "Fronta čeká"},
    ],
    "agents": [
        {"name": "LANA", "label": "GPT-5", "alive": True, "waiting": False,
         "session_id": "SECRET-SESSION", "status_detail": "/home/secret", "cwd": "/secret",
         "restart": "codex resume SECRET"},
        {"name": "Writer", "label": "Claude Sonnet", "alive": False, "waiting": True},
    ],
    "services": [
        {"name": "Telegram Bridge", "state": "operational", "sla": 99.5,
         "health_url": "http://127.0.0.1:9/secret", "detail": "ok"},
        {"name": "HumanAgentWiki", "state": "outage", "sla": 90.0},
    ],
    "agent_tables": [{
        "id": "quotas", "kind": "quota", "rows": [
            {"name": "Claude", "cells": {"w": {"bars": [
                {"label": "5h", "percent": 40.0, "remaining": 60.0, "reset_at": 1_700_003_600},
                {"label": "7d", "percent": 100.0, "remaining": 0.0, "reset_at": 1_700_086_400,
                 "state": "EXHAUSTED"}]}}},
            {"name": "Cursor", "cells": {"w": {"bars": [
                {"label": "Included", "percent": 12.5, "remaining": 87.5, "reset_at": 1_700_050_000},
                {"label": "API", "percent": 3.0, "remaining": 97.0}]}}},
        ],
    }],
    "forecasts": [
        {"source": "Claude", "label": "7d", "will_exhaust_before_reset": True, "exhausted": True},
        {"source": "Cursor", "label": "Included", "will_exhaust_before_reset": False},
    ],
    "queue": {
        "enabled": True,
        "summary": {"queued": 4, "running": 1, "blocked": 2, "awaiting_pickup": 3, "failed": 0},
    },
}


class HaSummaryUnit(unittest.TestCase):
    def test_schema_allowlist_and_no_secrets(self):
        summary = d.build_ha_summary(SAMPLE_STATE, age=1.0, now=1_700_000_100)
        self.assertEqual(summary["schema"], d.HA_SUMMARY_SCHEMA)
        self.assertEqual(summary["overall"], "warning")
        self.assertEqual(summary["attention_count"], 2)
        self.assertEqual(summary["critical_count"], 1)
        self.assertEqual(summary["generated_at"], "2023-11-14T22:13:20Z")
        self.assertFalse(summary["stale"])
        self.assertEqual(summary["queue"], {"pending": 4, "running": 1, "blocked": 2, "review": 3})
        self.assertEqual(
            {(a["name"], a["model_label"], a["alive"], a["waiting"]) for a in summary["agents"]},
            {("LANA", "GPT-5", True, False), ("Writer", "Claude Sonnet", False, True)})
        self.assertEqual(summary["services"][0],
                         {"name": "Telegram Bridge", "state": "operational", "sla_24h": 99.5})
        claude7 = next(q for q in summary["quotas"] if q["provider"] == "Claude" and q["window"] == "7d")
        self.assertEqual(claude7["used_pct"], 100.0)
        self.assertEqual(claude7["remaining_pct"], 0.0)
        self.assertTrue(claude7["exhausted"])
        self.assertTrue(claude7["will_exhaust_before_reset"])
        self.assertEqual(claude7["reset_at"], "2023-11-15T22:13:20Z")
        keys = set(_walk_keys(summary))
        allowed = (d.HA_SUMMARY_KEYS | d.HA_QUOTA_KEYS | d.HA_AGENT_KEYS |
                   d.HA_SERVICE_KEYS | d.HA_QUEUE_KEYS | d.HA_RESERVE_KEYS)
        self.assertTrue(keys <= allowed, keys - allowed)
        self.assertEqual(summary["reserves"], [])
        self.assertIn("stale", claude7)
        self.assertFalse(claude7["stale"])
        blob = json.dumps(summary)
        for banned in ("SECRET", "session_id", "status_detail", "/home/secret", "resume",
                       "health_url", "cwd", "restart"):
            self.assertNotIn(banned, blob)

    def test_stale_when_cache_older_than_two_intervals(self):
        fresh = d.build_ha_summary(SAMPLE_STATE, age=d.HA_STALE_AFTER_SECONDS - 1)
        self.assertFalse(fresh["stale"])
        old = d.build_ha_summary(SAMPLE_STATE, age=d.HA_STALE_AFTER_SECONDS + 0.1)
        self.assertTrue(old["stale"])
        flagged = d.build_ha_summary({**SAMPLE_STATE, "stale": True}, age=0)
        self.assertTrue(flagged["stale"])

    def test_reserves_and_quota_stale_age_stable_within_minute(self):
        state = {
            **SAMPLE_STATE,
            "agent_tables": [{
                "id": "quotas", "kind": "quota", "rows": [
                    {"name": "Claude", "age": 40 * 3600 + 45, "cells": {"w": {"bars": [
                        {"label": "5h", "percent": 40.0, "remaining": 60.0, "state": "STALE",
                         "reset_at": 1_700_003_600},
                        {"label": "7d", "percent": 20.0, "remaining": 80.0, "state": "STALE",
                         "reset_at": 1_700_086_400}]}},
                     "reserves": [{
                         "kind": "reset", "provider": "claude", "label": "Claude limit reset",
                         "count": 1, "remaining_usd": None, "initial_usd": None,
                         "expires_at": "2026-12-05T08:00:00Z", "actionable_by": "owner",
                         "estimate": False,
                     }]},
                    {"name": "Codex", "age": 12, "cells": {"w": {"bars": [
                        {"label": "5h", "percent": 44.0, "remaining": 56.0, "reset_at": 1_700_003_600}]}},
                     "reserves": [{
                         "kind": "reset", "provider": "codex", "label": "Codex resets",
                         "count": 2, "remaining_usd": None, "initial_usd": None,
                         "expires_at": "2026-12-12T00:00:00Z", "actionable_by": "agent",
                         "estimate": False,
                     }]},
                ],
            }],
            "reserves": d.collect_reserves([{
                "rows": [
                    {"reserves": [{
                        "kind": "reset", "provider": "claude", "label": "Claude limit reset",
                        "count": 1, "remaining_usd": None, "initial_usd": None,
                        "expires_at": "2026-12-05T08:00:00Z", "actionable_by": "owner",
                        "estimate": False,
                    }]},
                    {"reserves": [{
                        "kind": "credit", "provider": "anthropic_api_credit",
                        "label": "Claude API kredit", "count": None,
                        "remaining_usd": 100.0, "initial_usd": 100.0,
                        "expires_at": "2026-12-30T19:16:00Z", "actionable_by": "agent",
                        "estimate": True,
                    }]},
                    {"reserves": [{
                        "kind": "reset", "provider": "codex", "label": "Codex resets",
                        "count": 2, "remaining_usd": None, "initial_usd": None,
                        "expires_at": "2026-12-12T00:00:00Z", "actionable_by": "agent",
                        "estimate": False,
                    }]},
                ],
            }]),
        }
        a = d.build_ha_summary(state, age=1.0, now=1_700_000_100)
        b = d.build_ha_summary(state, age=1.0, now=1_700_000_140)
        self.assertEqual(a["schema"], 1)
        self.assertEqual(a["schema"], d.HA_SUMMARY_SCHEMA)
        self.assertEqual({q["provider"] for q in a["quotas"]} & {"Claude", "Codex"}, {"Claude", "Codex"})
        claude5 = next(q for q in a["quotas"] if q["provider"] == "Claude" and q["window"] == "5h")
        claude5_b = next(q for q in b["quotas"] if q["provider"] == "Claude" and q["window"] == "5h")
        self.assertTrue(claude5["stale"])
        self.assertEqual(claude5["age_s"], 40 * 3600)
        self.assertEqual(claude5["age_s"] % 60, 0)
        self.assertEqual(claude5["age_s"], claude5_b["age_s"])
        self.assertEqual(a["reserves"], b["reserves"])
        self.assertEqual(
            {(r["kind"], r["provider"], r.get("count"), r.get("remaining_usd"), r.get("estimate"))
             for r in a["reserves"]},
            {("reset", "claude", 1, None, False),
             ("credit", "anthropic_api_credit", None, 100.0, True),
             ("reset", "codex", 2, None, False)},
        )
        # Additive: legacy keys still present and schema stays 1.
        for key in ("schema", "overall", "quotas", "agents", "services", "queue",
                    "generated_at", "stale", "attention_count", "critical_count"):
            self.assertIn(key, a)
        keys = set(_walk_keys(a))
        allowed = (d.HA_SUMMARY_KEYS | d.HA_QUOTA_KEYS | d.HA_AGENT_KEYS |
                   d.HA_SERVICE_KEYS | d.HA_QUEUE_KEYS | d.HA_RESERVE_KEYS)
        self.assertTrue(keys <= allowed, keys - allowed)

    def test_collect_reserves_drops_invalid_and_caps(self):
        from agentsmon import plugins
        good = {
            "kind": "reset", "provider": "codex", "label": "Codex", "count": 1,
            "remaining_usd": None, "initial_usd": None, "expires_at": None,
            "actionable_by": "agent", "estimate": False,
        }
        tables = [{"rows": [
            {"reserves": [good, {"kind": "nope"}, {**good, "provider": ""}, *(dict(good, count=i) for i in range(12))]},
            {"reserves": "bad"},
        ]}]
        got = d.collect_reserves(tables)
        self.assertTrue(all(r["provider"] == "codex" for r in got))
        self.assertLessEqual(len(got), 50)
        self.assertEqual(plugins.reserves_list([good, {"kind": "x"}, good] + [dict(good, count=i) for i in range(20)]),
                         [plugins.reserve_item(good)] * 2 + [plugins.reserve_item(dict(good, count=i)) for i in range(8)])


class HaSummaryHttp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, {"AGENTSMON_STATE": tmp.name})
        env.start()
        self.addCleanup(env.stop)
        d.invalidate_state_cache()
        d._state_building = False
        d._state_disk_checked = False
        self.addCleanup(d.invalidate_state_cache)
        self.dcfg = {
            "auth_mode": "tailscale",
            "admins": [ADMIN],
            "viewers": [],
            "ha_readonly_nodes": [HA_NODE],
        }
        self.server = d.make_server("127.0.0.1", 0, {"dashboard": dict(self.dcfg)})
        self.port = self.server.server_port
        th = threading.Thread(target=self.server.serve_forever, daemon=True)
        th.start()
        self.addCleanup(lambda: (self.server.shutdown(), self.server.server_close(), th.join(2)))
        d._state_cache = (time.monotonic(), json.dumps(SAMPLE_STATE).encode())
        d._state_disk_checked = True
        d._state_from_disk = False

    def req(self, method, path, login=None, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Host": f"127.0.0.1:{self.port}"}
        if login:
            h["Tailscale-User-Login"] = login
            h["X-Forwarded-For"] = "100.64.0.7"
        h.update(headers or {})
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r.status, data

    def test_empty_ha_readonly_nodes_is_404(self):
        srv = d.make_server("127.0.0.1", 0, {"dashboard": {
            "auth_mode": "tailscale", "admins": [ADMIN], "ha_readonly_nodes": []}})
        port = srv.server_port
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), th.join(2)))
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/ha/summary", headers={
            "Host": f"127.0.0.1:{port}", "Tailscale-User-Login": ADMIN, "X-Forwarded-For": "100.64.0.1"})
        self.assertEqual(conn.getresponse().status, 404)
        conn.close()

    def test_other_node_forbidden(self):
        status, body = self.req("GET", "/api/ha/summary", login=OTHER_NODE)
        self.assertEqual(status, 403)
        self.assertIn(b"forbidden", body)

    def test_allowed_node_gets_summary_from_cache_without_build(self):
        with patch.object(d, "_state", side_effect=AssertionError("build must not run")) as st, \
             patch.object(d, "_rebuild_state", side_effect=AssertionError("rebuild must not run")):
            status, raw = self.req("GET", "/api/ha/summary", login=HA_NODE)
            st.assert_not_called()
        self.assertEqual(status, 200)
        summary = json.loads(raw)
        self.assertEqual(summary["schema"], 1)
        self.assertEqual(summary["overall"], "warning")
        self.assertIn("quotas", summary)
        keys = set(_walk_keys(summary))
        allowed = (d.HA_SUMMARY_KEYS | d.HA_QUOTA_KEYS | d.HA_AGENT_KEYS |
                   d.HA_SERVICE_KEYS | d.HA_QUEUE_KEYS | d.HA_RESERVE_KEYS)
        self.assertTrue(keys <= allowed)
        self.assertIn("reserves", summary)

    def test_allowed_node_cannot_read_state_or_post(self):
        self.assertEqual(self.req("GET", "/api/state", login=HA_NODE)[0], 403)
        self.assertEqual(self.req("GET", "/", login=HA_NODE)[0], 403)
        status, body = self.req(
            "POST", "/api/agent/action", login=HA_NODE,
            headers={"Content-Type": "application/json", "X-Agentsmon": "action"},
            body=json.dumps({"name": "LANA", "action": "restart"}).encode())
        self.assertEqual(status, 403)
        self.assertIn(b"ha/summary", body)

    def test_tagged_node_via_whois_xff(self):
        with patch.object(d, "resolve_tailscale_node", return_value=HA_NODE) as who:
            status, raw = self.req(
                "GET", "/api/ha/summary",
                headers={"X-Forwarded-For": "100.84.133.100"})
            who.assert_called()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["schema"], 1)

    def test_stale_flag_from_cache_age(self):
        d._state_cache = (time.monotonic() - (d.HA_STALE_AFTER_SECONDS + 5),
                          json.dumps(SAMPLE_STATE).encode())
        status, raw = self.req("GET", "/api/ha/summary", login=HA_NODE)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["stale"])


class HaSummaryIdentity(unittest.TestCase):
    def test_login_maps_to_ha_readonly(self):
        class H(dict):
            def get_all(self, k):
                return [self[k]] if k in self else None
        ident = d.tailscale_identity(
            H({"Tailscale-User-Login": HA_NODE}), "127.0.0.1",
            {"admins": [ADMIN], "ha_readonly_nodes": [HA_NODE]})
        self.assertEqual(ident["role"], "ha-readonly")
        ident = d.tailscale_identity(
            H({"Tailscale-User-Login": OTHER_NODE, "X-Forwarded-For": "100.64.0.1"}),
            "127.0.0.1", {"admins": [ADMIN], "ha_readonly_nodes": [HA_NODE]})
        self.assertIsNone(ident["role"])


if __name__ == "__main__":
    unittest.main()


class QuotaFreshnessTableRefresh(unittest.TestCase):
    """A table that is being refreshed (`stale: true`) must not flap fresh quota rows to stale."""

    def _table(self, table_stale, age, state="OK"):
        return [{"stale": table_stale, "rows": [{"name": "Codex", "age": age, "cells": {"w": {"bars": [
            {"label": "5h", "percent": 24.0, "remaining": 76.0, "state": state}]}}}]}]

    def test_table_refresh_flag_does_not_mark_fresh_row_stale(self):
        self.assertEqual(d._quota_row_freshness(self._table(True, 59.2), "Codex", "5h"), (False, 0))
        self.assertEqual(d._quota_row_freshness(self._table(None, 59.2), "Codex", "5h"), (False, 0))

    def test_old_or_stale_bar_still_stale(self):
        old = d.HA_QUOTA_STALE_AFTER_SECONDS + 5
        self.assertTrue(d._quota_row_freshness(self._table(True, old, state=""), "Codex", "5h")[0])
        self.assertTrue(d._quota_row_freshness(self._table(True, d.HA_QUOTA_HARD_STALE_SECONDS + 5), "Codex", "5h")[0])
        self.assertTrue(d._quota_row_freshness(self._table(False, 10, "STALE"), "Codex", "5h")[0])


class QuotaFreshnessSlowProviders(unittest.TestCase):
    """Providers polled every 5 min (Claude) must not flap stale between polls."""

    def _t(self, age):
        return [{"rows": [{"name": "Claude", "age": age, "cells": {"w": {"bars": [
            {"label": "Claude 5h", "percent": 9.0, "remaining": 91.0, "state": "OK"}]}}}]}]

    def test_five_minute_poll_age_is_fresh(self):
        self.assertFalse(d._quota_row_freshness(self._t(299), "Claude", "Claude 5h")[0])

    def test_quarter_hour_without_update_is_stale_when_bar_has_no_state(self):
        t = self._t(16 * 60)
        t[0]["rows"][0]["cells"]["w"]["bars"][0]["state"] = ""
        self.assertTrue(d._quota_row_freshness(t, "Claude", "Claude 5h")[0])



class QuotaFreshnessTrustsPluginState(unittest.TestCase):
    """Vertex/GitHub poll every 30 min: a plugin-OK bar must not be flagged stale by the dashboard."""

    def _t(self, age, state="OK"):
        return [{"rows": [{"name": "Vertex AI", "age": age, "cells": {"w": {"bars": [
            {"label": "GCP Bonus", "percent": 41.0, "remaining": 59.0, "state": state}]}}}]}]

    def test_thirty_minute_poll_with_ok_state_is_fresh(self):
        self.assertFalse(d._quota_row_freshness(self._t(28 * 60), "Vertex AI", "GCP Bonus")[0])

    def test_plugin_stale_state_wins(self):
        self.assertTrue(d._quota_row_freshness(self._t(60, "STALE"), "Vertex AI", "GCP Bonus")[0])
