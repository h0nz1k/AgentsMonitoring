"""Optional Claude Console promotional API-credit snapshot (manual, offline).

Reads ``<state_dir>/claude_api_credit_snapshot.json`` when present. No network, keys, or
spending decisions — display/allowlist projection only.
"""
from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

_SOURCE = "console_manual"
_KEYS = frozenset({
    "source", "grant_cents", "remaining_cents", "verified_at", "expires_on", "expires_at",
})
_MAX_GRANT = 100_000_000
_STALE_AFTER = timedelta(hours=24)
_FUTURE_GRACE = timedelta(seconds=60)
_LOCAL_TZ = ZoneInfo("Europe/Prague")
SNAPSHOT_FILENAME = "claude_api_credit_snapshot.json"


def _utc_now(now: datetime) -> datetime:
    try:
        return now.astimezone(timezone.utc)
    except OverflowError:
        return now


def _parse_verified(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    try:
        return dt.astimezone(timezone.utc)
    except OverflowError:
        return None


def _parse_expires_on(value: object) -> date | str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) != 10:
        return "__bad__"
    try:
        return date.fromisoformat(value)
    except ValueError:
        return "__bad__"


def _parse_expires_at(value: object) -> datetime | str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        return "__bad__"
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return "__bad__"
    if dt.tzinfo is None or dt.utcoffset() is None:
        return "__bad__"
    try:
        dt.astimezone(timezone.utc)
    except OverflowError:
        return "__bad__"
    return dt


def _expiry_status_on(expires: date | None, *, local_today: date) -> str:
    if expires is None:
        return "unknown"
    if expires < local_today:
        return "expired"
    if expires == local_today:
        return "expiring_today"
    return "active"


def _expiry_status_at(expires: datetime, *, now_utc: datetime, local_today: date) -> str:
    try:
        exp_utc = expires.astimezone(timezone.utc)
        exp_local = expires.astimezone(_LOCAL_TZ).date()
    except OverflowError:
        return "unknown"
    if exp_utc <= now_utc:
        return "expired"
    if exp_local == local_today:
        return "expiring_today"
    return "active"


def project_snapshot(raw, *, now: datetime, local_today: date) -> dict | None:
    if not isinstance(raw, dict) or set(raw) - _KEYS:
        return None
    if raw.get("source") != _SOURCE:
        return None
    g, r, va = raw.get("grant_cents"), raw.get("remaining_cents"), raw.get("verified_at")
    if type(g) is not int or not (0 < g <= _MAX_GRANT):
        return None
    if type(r) is not int or not (0 <= r <= g):
        return None
    verified_utc = _parse_verified(va)
    if verified_utc is None:
        return None
    now_utc = _utc_now(now)
    if verified_utc - now_utc > _FUTURE_GRACE:
        return None
    stale = now_utc - verified_utc > _STALE_AFTER
    out: dict = {
        "source": _SOURCE,
        "grant_cents": g,
        "remaining_cents": r,
        "verified_at": verified_utc.isoformat().replace("+00:00", "Z"),
        "stale": stale,
        "expiry_status": "unknown",
    }
    has_at = "expires_at" in raw
    has_on = "expires_on" in raw
    if has_at:
        ex_at = _parse_expires_at(raw["expires_at"])
        if ex_at == "__bad__":
            return None
        out["expires_at"] = raw["expires_at"]
        if ex_at is not None:
            out["expiry_status"] = _expiry_status_at(ex_at, now_utc=now_utc, local_today=local_today)
    if has_on:
        ex_on = _parse_expires_on(raw["expires_on"])
        if ex_on == "__bad__":
            return None
        out["expires_on"] = raw["expires_on"]
        if not has_at or raw.get("expires_at") is None:
            out["expiry_status"] = _expiry_status_on(ex_on, local_today=local_today)
    return out


def load_projected(state_dir, *, now: datetime, local_today: date) -> dict | None:
    """Load and project ``claude_api_credit_snapshot.json`` from ``state_dir`` (or None)."""
    path = Path(state_dir) / SNAPSHOT_FILENAME
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        raw = json.loads(text)
    except json.JSONDecodeError:
        return None
    return project_snapshot(raw, now=now, local_today=local_today)
