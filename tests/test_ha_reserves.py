"""Quota reserves: plugin row contract, state collection, HA summary + dashboard UI."""
import unittest

from agentsmon import dashboard as d
from agentsmon import plugins


def _reset(**overrides):
    base = {
        "kind": "reset", "provider": "codex", "label": "Codex resets", "count": 2,
        "remaining_usd": None, "initial_usd": None, "expires_at": "2026-12-12T00:00:00Z",
        "actionable_by": "agent", "estimate": False,
    }
    base.update(overrides)
    return base


def _credit(**overrides):
    base = {
        "kind": "credit", "provider": "anthropic_api_credit", "label": "Claude API kredit",
        "count": None, "remaining_usd": 100.0, "initial_usd": 100.0,
        "expires_at": "2026-12-30T19:16:00Z", "actionable_by": "agent", "estimate": True,
    }
    base.update(overrides)
    return base


class ProviderQuotasRowContract(unittest.TestCase):
    def test_claude_and_credit_rows_with_reserves_limit_resets_estimate(self):
        plugin = plugins.Plugin("provider-quotas", "1", {}, {})
        claude = {
            "id": "claude", "name": "Claude", "alive": True, "vendor": "anthropic",
            "age": 12, "actions_locked": True,
            "cells": {"weekly": {"text": "ok", "bars": [
                {"label": "5h", "percent": 5.0, "remaining": 95.0},
                {"label": "7d", "percent": 20.0, "remaining": 80.0},
            ]}},
            "limit_resets": {"count": 2, "expires_at": "2026-12-05T08:00:00Z"},
            "reserves": [_reset(provider="claude", label="Claude limit reset",
                                count=2, actionable_by="owner",
                                expires_at="2026-12-05T08:00:00Z")],
        }
        credit = {
            "id": "anthropic_api_credit", "name": "Claude API kredit", "alive": True,
            "vendor": "anthropic", "age": 0, "actions_locked": True, "estimate": True,
            "cells": {"weekly": {"text": "zbývá 100 $", "bars": [
                {"label": "API kredit", "percent": 0.0, "remaining": 100.0},
            ]}},
            "reserves": [_credit()],
        }
        result = plugins.validate_result(plugin, {
            "tables": [{"id": "providers", "title": "Kvóty", "rows": [claude, credit]}],
        })
        rows = {r["id"]: r for r in result["tables"][0]["rows"]}
        self.assertEqual(rows["claude"]["limit_resets"],
                         {"count": 2, "expires_at": "2026-12-05T08:00:00Z"})
        self.assertIsInstance(rows["claude"]["reserves"], list)
        self.assertEqual(rows["claude"]["reserves"][0]["kind"], "reset")
        self.assertEqual(rows["claude"]["reserves"][0]["actionable_by"], "owner")
        self.assertTrue(rows["anthropic_api_credit"]["estimate"])
        self.assertEqual(rows["anthropic_api_credit"]["reserves"][0]["remaining_usd"], 100.0)
        self.assertTrue(rows["anthropic_api_credit"]["reserves"][0]["estimate"])

    def test_unknown_row_field_still_rejected(self):
        with self.assertRaises(ValueError):
            plugins.row({"id": "x", "name": "X", "alive": True, "secret_blob": "no"}, "p")


class ReservesCollection(unittest.TestCase):
    def test_collects_from_two_plugins_and_drops_invalid(self):
        tables = [
            {"id": "provider-quotas:providers", "rows": [
                {"id": "claude", "name": "Claude", "reserves": [
                    _reset(provider="claude", label="Claude limit reset", count=1,
                           actionable_by="owner"),
                    {"kind": "reset"},  # invalid
                ]},
                {"id": "credit", "name": "Claude API kredit", "reserves": [_credit()]},
            ]},
            {"id": "codex-usage:providers", "rows": [
                {"id": "codex", "name": "Codex", "reserves": [
                    _reset(),
                    *(_reset(count=i) for i in range(15)),  # over per-row cap after validate
                ]},
            ]},
        ]
        # Simulate already-validated rows (cap applied at row()):
        tables[1]["rows"][0]["reserves"] = plugins.reserves_list(tables[1]["rows"][0]["reserves"])
        tables[0]["rows"][0]["reserves"] = plugins.reserves_list(tables[0]["rows"][0]["reserves"])
        got = d.collect_reserves(tables)
        providers = {r["provider"] for r in got}
        self.assertEqual(providers, {"claude", "anthropic_api_credit", "codex"})
        self.assertEqual(sum(1 for r in got if r["provider"] == "claude"), 1)
        self.assertLessEqual(sum(1 for r in got if r["provider"] == "codex"), 10)


class ReservesUi(unittest.TestCase):
    def test_page_renders_rezervy_row_and_hides_when_empty(self):
        page = d.PAGE
        self.assertIn("quota-reserves", page)
        self.assertIn("Rezervy", page)
        self.assertIn("formatReservesLine", page)
        self.assertIn("renderQuotaReserves", page)
        self.assertIn("el.hidden=!line", page)


if __name__ == "__main__":
    unittest.main()
