"""Live status web page — `agentsmon dashboard`.

Pure standard-library HTTP server (no Flask/FastAPI). Serves one self-contained page that polls
``/api/state`` and renders the same layout as a clean status page: a **Persistent agents** table
and one availability card per **service** (status dot, Uptime / Availability-SLA / Latency
metrics, and a day-by-day availability timeline). A background thread probes services on an
interval and appends to the uptime DB, so just leaving the dashboard running builds history.
Binds 127.0.0.1 by default; optional HTTP Basic auth (config.dashboard.auth) or Tailscale Serve
identity headers (``dashboard.auth_mode: "tailscale"``, loopback bind only, admin/viewer roles).
UI text is Czech (lang=cs, Intl cs-CZ).
"""
from __future__ import annotations

import base64
import gzip
from functools import lru_cache
import ipaddress
import re
import unicodedata
import hashlib
import hmac
import json
from pathlib import Path
import os
import secrets
import shutil
import subprocess
import threading
import tempfile
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import alerts, config, db, detect, keepalive, metrics, probe, plugins, quota, workqueue


_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 14, 8, 1


def password_hash(password: str) -> str:
    """Hash a dashboard password for storage (we never keep the plaintext in config).

    Salted scrypt in the form ``scrypt$N$r$p$salt_hex$hash_hex``. Older configs hold an unsalted
    SHA-256 hex digest; :func:`verify_password` still accepts that (see ``legacy_password_hash``)."""
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${dk.hex()}"


def legacy_password_hash(password: str) -> str:
    """The pre-0.4 format: unsalted SHA-256 hex. Only for verifying old configs."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def is_legacy_hash(stored) -> bool:
    return isinstance(stored, str) and re.fullmatch(r"[0-9a-fA-F]{64}", stored.strip()) is not None


def verify_password(password: str, stored) -> bool:
    """Constant-time check of *password* against a scrypt or legacy SHA-256 hash."""
    if not isinstance(stored, str) or not isinstance(password, str):
        return False
    stored = stored.strip()
    pw = password.encode("utf-8")
    try:
        if stored.startswith("scrypt$"):
            _, n, r, p, salt, want = stored.split("$")
            n, r, p = int(n), int(r), int(p)
            if not (1 < n <= 2 ** 20 and n & (n - 1) == 0 and 0 < r <= 32 and 0 < p <= 16
                    and 128 * n * r <= 2 ** 28):
                return False
            want_b, salt_b = bytes.fromhex(want), bytes.fromhex(salt)
            if not 16 <= len(want_b) <= 64:
                return False
            got = hashlib.scrypt(pw, salt=salt_b, n=n, r=r, p=p,
                                 maxmem=128 * r * (n + p + 2) + 2 ** 20, dklen=len(want_b))
            return hmac.compare_digest(got, want_b)
        if is_legacy_hash(stored):
            return hmac.compare_digest(hashlib.sha256(pw).hexdigest().encode(), stored.lower().encode())
    except (ValueError, TypeError, MemoryError, OverflowError):
        return False
    return False


def _action_allowed(headers) -> bool:
    """A state-changing request must carry the ``X-Agentsmon`` header the page sets. A form or a
    plain fetch from another site cannot add a custom header without a CORS preflight (which
    this server never answers), so a page you happen to have open elsewhere cannot stop or
    restart your agents behind your back — even with HTTP auth cached (audit 2026-09-05)."""
    try:
        return (headers.get("X-Agentsmon") or "").strip().lower() == "action"
    except Exception:
        return False


def _basic_credentials(header):
    if not header or not header.startswith("Basic "):
        return None
    try:
        raw = base64.b64decode(header[6:], validate=True).decode("utf-8")
    except Exception:
        return None
    u, sep, pw = raw.partition(":")
    return (u, pw) if sep else None


_AUTH_CACHE: set = set()          # digests of recently verified headers: scrypt once, not per poll
_AUTH_CACHE_LOCK = threading.Lock()


def _auth_ok(header: str | None, user: str, pwhash: str) -> bool:
    creds = _basic_credentials(header)
    if creds is None or not user or not pwhash:
        return False
    key = hashlib.sha256(f"{pwhash}\0{user}\0{header}".encode("utf-8")).digest()
    with _AUTH_CACHE_LOCK:
        if key in _AUTH_CACHE:
            return True
    u, pw = creds
    ok_user = hmac.compare_digest(u.encode("utf-8"), str(user).encode("utf-8"))
    ok_pw = verify_password(pw, pwhash)
    if ok_user and ok_pw:
        with _AUTH_CACHE_LOCK:
            if len(_AUTH_CACHE) >= 64:
                _AUTH_CACHE.clear()
            _AUTH_CACHE.add(key)
        return True
    return False


def _bearer_ok(header, token: str) -> bool:
    if not token or not header or not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[7:].strip().encode("utf-8"), token.encode("utf-8"))


# ---- Host / Origin allowlist (anti DNS rebinding) ------------------------------------------------

def _split_hostport(value):
    """``'Name:8765'`` → ``('name', '8765')``, ``'[::1]'`` → ``('::1', None)``; None if malformed."""
    v = (value or "").strip().lower() if isinstance(value, str) else ""
    if not v or any(c in v for c in "/@ \t\\?#,"):
        return None
    if v.startswith("["):
        end = v.find("]")
        if end < 0:
            return None
        name, rest = v[1:end], v[end + 1:]
        if not rest:
            return name, None
        if not rest.startswith(":"):
            return None
        port = rest[1:]
    elif v.count(":") > 1:                   # bare IPv6 (config convenience; not valid in Host)
        return v, None
    else:
        name, sep, port = v.partition(":")
        if not sep:
            return name.rstrip("."), None
    if not port.isdigit() or not name:
        return None
    return name.rstrip("."), str(int(port))


def allowed_hosts(bind_host: str, port: int, cfg: dict | None = None) -> dict:
    """Names the dashboard answers to: ``{name: {None, 'port'}}`` (None = Host without a port).

    Bind address, loopback names, this machine's hostname (+ ``.local``/``.lan``) on the
    configured port, plus ``dashboard.allowed_hosts`` (``"name"`` = any of no-port/our port,
    ``"name:443"`` = exactly that)."""
    import socket
    port_s = str(int(port))
    names = {"127.0.0.1", "localhost", "::1"}
    bh = (bind_host or "").strip().lower().strip("[]")
    if bh in ("", "0.0.0.0", "::"):
        try:
            names.update(str(ai[4][0]).lower() for ai in socket.getaddrinfo(socket.gethostname(), None))
        except OSError:
            pass
    else:
        names.add(bh)
    try:
        hn = socket.gethostname().strip().lower().rstrip(".")
    except OSError:
        hn = ""
    if hn:
        for base in {hn, hn.split(".")[0]}:
            names.update({base, base + ".local", base + ".lan"})
    allow = {n: {None, port_s} for n in names if n}
    extra = ((cfg or {}).get("dashboard") or {}).get("allowed_hosts") or []
    if isinstance(extra, str):
        extra = [extra]
    for item in extra if isinstance(extra, (list, tuple)) else []:
        parsed = _split_hostport(item) if isinstance(item, str) else None
        if not parsed:
            continue
        name, p = parsed
        allow.setdefault(name, set()).update({p} if p else {None, port_s})
    return allow


def _host_allowed(value, allow: dict) -> bool:
    parsed = _split_hostport(value)
    return bool(parsed) and parsed[1] in allow.get(parsed[0], ())


def _origin_allowed(origin, allow: dict) -> bool:
    from urllib.parse import urlsplit
    try:
        u = urlsplit((origin or "").strip())
    except ValueError:
        return False
    return u.scheme in ("http", "https") and not u.path.strip("/") and _host_allowed(u.netloc, allow)


def _post_rejection(headers, allow: dict):
    """Why a state-changing request must be refused (``None`` = fine). Fetch-Metadata + Origin
    on top of the X-Agentsmon header: browsers always send them, curl/CLI does not."""
    if not _action_allowed(headers):
        return "x-agentsmon"
    site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    if site and site not in ("same-origin", "none"):
        return "sec-fetch-site"
    origin = headers.get("Origin")
    if origin is not None and not _origin_allowed(origin, allow):
        return "origin"
    return None


def _loopback_peer(ip) -> bool:
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_loopback


# ---- Tailscale identity (dashboard.auth_mode = "tailscale") -----------------------------------
#
# Tailscale Serve terminates HTTPS for the tailnet and proxies to http://127.0.0.1:<port>. For
# untagged user devices it adds Tailscale-User-Login / Tailscale-User-Name and strips any incoming
# copies of those headers. They are trusted only when (a) the server is bound to loopback
# (enforced at startup by check_auth_mode) and (b) the TCP peer is loopback.
#
# ACCEPTED LIMITATION: any local process (in particular one running as the same OS user,
# agentops) can connect to 127.0.0.1 and forge Tailscale-User-Login. That process already holds
# the same OS privileges (systemctl --user, tmux, kill), so the dashboard is not a security
# boundary against it; the audit log still records such requests.
#
# Roles: dashboard.admins (logins) -> admin; other logins -> viewer when dashboard.viewers holds
# "*" or the login, otherwise 403. A loopback request WITHOUT identity and without proxy headers
# (local scripts curling /api/state, /metrics) -> read-only viewer. A *proxied* request without
# identity (tagged device, Funnel) gets no access at all — unless the client Tailscale node name
# (LocalAPI/CLI whois on X-Forwarded-For) is listed in dashboard.ha_readonly_nodes, which grants
# role ``ha-readonly`` for GET /api/ha/summary only. Tailscale-User-Login matching that list also
# maps to ha-readonly (tests and user-owned devices). Empty ha_readonly_nodes disables the endpoint
# (404).

TS_LOGIN, TS_NAME = "Tailscale-User-Login", "Tailscale-User-Name"
ROLE_CS = {"admin": "správce", "viewer": "čtenář", "ha-readonly": "HA (jen čtení)"}
AUTH_MODES = ("basic", "tailscale")
_PROXY_HEADERS = ("X-Forwarded-For", "Forwarded", "Tailscale-Funnel-Request")
HA_SUMMARY_SCHEMA = 1
HA_SUMMARY_PATH = "/api/ha/summary"
HA_SUMMARY_KEYS = frozenset({
    "schema", "overall", "attention_count", "critical_count", "quotas", "agents", "services",
    "queue", "generated_at", "stale", "reserves",
})
HA_QUOTA_KEYS = frozenset({
    "provider", "window", "used_pct", "remaining_pct", "reset_at", "exhausted",
    "will_exhaust_before_reset", "stale", "age_s",
})
HA_RESERVE_KEYS = frozenset({
    "kind", "provider", "label", "count", "remaining_usd", "initial_usd",
    "expires_at", "actionable_by", "estimate",
})
HA_AGENT_KEYS = frozenset({"name", "model_label", "alive", "waiting"})
HA_SERVICE_KEYS = frozenset({"name", "state", "sla_24h"})
HA_QUEUE_KEYS = frozenset({"pending", "running", "blocked", "review"})
_whois_lock = threading.Lock()
_whois_cache: dict[str, tuple[float, str | None]] = {}
WHOIS_CACHE_SECONDS = 60.0


def check_auth_mode(host: str, dcfg: dict) -> str:
    """Validate ``dashboard.auth_mode``; tailscale mode must listen on a loopback literal."""
    mode = dcfg.get("auth_mode") or "basic"
    if mode not in AUTH_MODES:
        raise SystemExit(f"unknown dashboard.auth_mode {mode!r} (expected one of {', '.join(AUTH_MODES)})")
    if mode == "tailscale" and host not in ("127.0.0.1", "::1"):
        raise SystemExit(
            f"refusing to listen on {host} with dashboard.auth_mode=tailscale — identity headers are "
            "only trustworthy behind Tailscale Serve on loopback. Set dashboard.host to 127.0.0.1.")
    return mode


def _login_set(values) -> set:
    return {v.strip().lower() for v in values or [] if isinstance(v, str) and v.strip()}


def ha_readonly_nodes(dcfg: dict) -> set:
    """Normalised Tailscale node names allowed to call ``/api/ha/summary`` as ha-readonly."""
    return _login_set(dcfg.get("ha_readonly_nodes"))


def _decode_display_name(value: str) -> str:
    try:
        from email.header import decode_header, make_header
        value = str(make_header(decode_header(value)))
    except Exception:
        pass
    return "".join(c for c in value if c.isprintable())[:120]


def _forwarded_client_ip(headers) -> str | None:
    """First X-Forwarded-For hop (Tailscale Serve puts the tailnet client there)."""
    raw = headers.get("X-Forwarded-For") or ""
    if not raw:
        return None
    hop = raw.split(",", 1)[0].strip()
    if not hop or len(hop) > 64:
        return None
    try:
        return str(ipaddress.ip_address(hop.split("%", 1)[0]))
    except ValueError:
        return None


def _node_name_candidates(payload: dict) -> list[str]:
    """Short names from a Tailscale whois JSON payload (CLI or LocalAPI shape)."""
    out: list[str] = []
    node = payload.get("Node") if isinstance(payload.get("Node"), dict) else payload
    if not isinstance(node, dict):
        return out
    hi = node.get("Hostinfo") if isinstance(node.get("Hostinfo"), dict) else {}
    for key in ("HostName", "Hostname", "Name"):
        for src in (node, hi):
            val = src.get(key)
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
    dns = node.get("DNSName")
    if isinstance(dns, str) and dns.strip():
        out.append(dns.strip().rstrip(".").split(".", 1)[0])
    seen, uniq = set(), []
    for n in out:
        low = n.lower()
        if low not in seen:
            seen.add(low)
            uniq.append(n)
    return uniq


def resolve_tailscale_node(ip: str) -> str | None:
    """Best-effort Tailscale node hostname for a tailnet IP. Cached; never raises."""
    if not ip:
        return None
    now = time.monotonic()
    with _whois_lock:
        hit = _whois_cache.get(ip)
        if hit and now - hit[0] < WHOIS_CACHE_SECONDS:
            return hit[1]
    name = None
    try:
        proc = subprocess.run(
            ["tailscale", "whois", "--json", ip],
            capture_output=True, text=True, timeout=1.5, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            payload = json.loads(proc.stdout)
            cands = _node_name_candidates(payload if isinstance(payload, dict) else {})
            name = cands[0] if cands else None
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        name = None
    with _whois_lock:
        _whois_cache[ip] = (now, name)
    return name


def _ha_readonly_match(name: str | None, nodes: set) -> str | None:
    if not name or not nodes:
        return None
    low = name.strip().lower()
    if low in nodes:
        return name.strip()
    short = low.split(".", 1)[0]
    return name.strip() if short in nodes else None


def tailscale_identity(headers, peer, dcfg: dict) -> dict:
    """Resolve the caller: ``{"role": "admin"|"viewer"|"ha-readonly"|None, "user", "name", "source", "reason"}``.
    ``role`` None means: refuse (403)."""
    if not _loopback_peer(peer):
        return {"role": None, "user": None, "name": "", "source": "remote", "reason": "peer"}
    logins = headers.get_all(TS_LOGIN) or []
    login = logins[0].strip() if len(logins) == 1 else ""
    if len(logins) > 1 or (logins and (not login or len(login) > 254 or not login.isprintable())):
        return {"role": None, "user": None, "name": "", "source": "tailscale", "reason": "identity"}
    nodes = ha_readonly_nodes(dcfg)
    if not login:
        if any(headers.get(h) for h in _PROXY_HEADERS):
            if nodes:
                ip = _forwarded_client_ip(headers)
                matched = _ha_readonly_match(resolve_tailscale_node(ip) if ip else None, nodes)
                if matched:
                    return {"role": "ha-readonly", "user": matched, "name": matched,
                            "source": "tailscale-node", "reason": None}
            return {"role": None, "user": None, "name": "", "source": "proxy", "reason": "identity"}
        return {"role": "viewer", "user": None, "name": "", "source": "loopback", "reason": None}
    name = _decode_display_name(headers.get(TS_NAME) or "")
    low = login.lower()
    viewers = _login_set(dcfg.get("viewers"))
    if low in _login_set(dcfg.get("admins")):
        role = "admin"
    elif _ha_readonly_match(login, nodes):
        role = "ha-readonly"
    elif "*" in viewers or low in viewers:
        role = "viewer"
    else:
        role = None
    return {"role": role, "user": login, "name": name, "source": "tailscale",
            "reason": None if role else "not-allowed"}


# Step-up: destructive actions need a second, server-issued one-time confirmation. Plain agent
# restart stays single-confirm; multiplex gateway restart always needs step-up. Plugin action ids
# are matched by word so e.g. "redeem_reset" / "delete_x" count.
STEP_UP_ACTIONS = frozenset({"stop", "redeem_reset", "restart_gateway"})
_DANGER_RE = re.compile(r"(^|[_-])(redeem|reset|delete|remove|purge|kill|stop|wipe|revoke)([_-]|$)")


def needs_step_up(action, table, dcfg: dict) -> bool:
    if not isinstance(action, str):
        return False
    extra = {a for a in dcfg.get("step_up_actions") or [] if isinstance(a, str)}
    if action in STEP_UP_ACTIONS or action in extra:
        return True
    return table is not None and bool(_DANGER_RE.search(action))


def step_up_summary(action, name, table, row) -> str:
    who = name or row or "?"
    if table is None and action == "stop":
        return f"Zastavit agenta „{who}“"
    if action == "redeem_reset":
        return f"Uplatnit reset kvóty pro „{who}“ – nevratné"
    if action == "restart_gateway":
        from . import gateway_restart
        return gateway_restart.step_up_summary()
    return f"Spustit akci „{action}“ pro „{who}“"


class ConfirmTokens:
    """One-time confirmation tokens bound to (user, action, target), TTL seconds, in memory."""

    def __init__(self, ttl=120, clock=time.monotonic):
        try:
            ttl = float(ttl)
        except (TypeError, ValueError):
            ttl = 120.0
        self.ttl, self.clock = ttl if ttl > 0 else 120.0, clock
        self.items: dict = {}
        self.lock = threading.Lock()

    def issue(self, user, action, target) -> str:
        token = secrets.token_urlsafe(24)
        now = self.clock()
        with self.lock:
            for k in [k for k, v in self.items.items() if v[3] <= now]:
                del self.items[k]
            while len(self.items) >= 256:
                del self.items[next(iter(self.items))]
            self.items[token] = (user, action, tuple(target), now + self.ttl)
        return token

    def redeem(self, token, user, action, target):
        """``None`` when valid (and consumed); otherwise the reason. Any presented token is spent."""
        with self.lock:
            item = self.items.pop(token, None) if isinstance(token, str) else None
        if item is None:
            return "unknown"
        if item[3] <= self.clock():
            return "expired"
        if item[:3] != (user, action, tuple(target)):
            return "mismatch"
        return None


# ---- security headers ------------------------------------------------------------------------

CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy", CSP),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


# ---- rate limit + audit ----------------------------------------------------------------------

class _RateLimiter:
    """Per-key token bucket: *per_min* requests per minute, burst of the same size."""

    def __init__(self, per_min):
        try:
            per_min = float(per_min)
        except (TypeError, ValueError):
            per_min = 10.0
        self.rate, self.cap = per_min / 60.0, max(per_min, 1.0)
        self.buckets: dict = {}
        self.lock = threading.Lock()

    def allow(self, key, now=None) -> bool:
        if self.rate <= 0:
            return True
        now = time.monotonic() if now is None else now
        with self.lock:
            tokens, last = self.buckets.get(key, (self.cap, now))
            tokens = min(self.cap, tokens + (now - last) * self.rate)
            ok = tokens >= 1.0
            self.buckets[key] = (tokens - 1.0 if ok else tokens, now)
            if len(self.buckets) > 4096:          # forget idle (already refilled) peers
                for k in [k for k, (t, l) in self.buckets.items() if t + (now - l) * self.rate >= self.cap]:
                    del self.buckets[k]
            return ok


AUDIT_MAX_BYTES = 5 * 1024 * 1024
_AUDIT_LOCK = threading.Lock()


def audit_path() -> Path:
    return config.state_dir() / "audit.jsonl"


def _clip(value, n: int):
    if value is None:
        return None
    value = value if isinstance(value, str) else str(value)
    return value if len(value) <= n else value[:n] + "…"


def audit(entry: dict) -> None:
    """Append one JSON line to ``<state_dir>/audit.jsonl`` (0600); rotate to ``.1`` past 5 MB.
    Never raises: auditing must not break the action itself."""
    try:
        line = (json.dumps(entry, ensure_ascii=False, default=str) + "\n").encode("utf-8")
        with _AUDIT_LOCK:
            path = audit_path()
            try:
                if path.stat().st_size + len(line) > AUDIT_MAX_BYTES:
                    os.replace(path, path.with_name(path.name + ".1"))
            except FileNotFoundError:
                pass
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
    except Exception:
        pass


AGENT_TABLE = r"""
  <section class="mb-6" data-svc="KEY" HIDDEN>
    <div class="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 bg-white border-slate-200" role="button" tabindex="0" aria-expanded="true">
      <span class="svc-dot h-3 w-3 rounded-full bg-slate-300 shrink-0" aria-hidden="true"></span>
      <h2 class="text-base font-semibold">TITLE</h2>
      <span class="agents-count ml-auto text-sm font-medium text-slate-400">načítání…</span>
      <span class="svc-chev text-slate-400 text-xs ml-2 select-none" title="sbalit / rozbalit" aria-hidden="true">▾</span>
    </div>
    <div class="svc-body">
    <p class="scroll-hint text-xs text-slate-400 mb-1" aria-hidden="true">↔ tabulku lze posouvat do stran</p>
    <div class="rounded-lg border border-slate-200 bg-white overflow-x-auto">
      <table class="w-full text-sm agents-table" style="table-layout:auto"><thead>
        <tr class="text-xs uppercase tracking-wide text-slate-400 border-b border-slate-100">
          <th class="text-left font-medium px-2 py-2">Agent</th>
          <th class="text-left font-medium px-2 py-2">Model</th>
          <th class="text-left font-medium px-2 py-2">Relace / port</th>
          <th class="text-left font-medium px-2 py-2">Spuštěno</th>
          <th class="text-left font-medium px-2 py-2">Stav</th>
          <th class="text-right font-medium px-2 py-2"></th>
        </tr></thead>
        <tbody class="agent-rows"><tr><td colspan="6" class="px-3 py-3 text-slate-400">načítání…</td></tr></tbody>
      </table>
    </div>
    <p class="agents-note text-xs text-slate-400 mt-2">NOTE</p>
    </div>
  </section>"""


QUOTA_SECTION = r"""<template id="quota-table-tpl">
  <section class="mb-6 quota-section" data-svc="plugin">
    <div class="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 bg-white border-slate-200" role="button" tabindex="0" aria-expanded="true">
      <span class="svc-dot h-3 w-3 rounded-full bg-slate-300 shrink-0" aria-hidden="true"></span>
      <h2 class="text-base font-semibold">Kvóty</h2>
      <span class="agents-count ml-auto text-sm font-medium text-slate-400">načítání…</span>
      <span class="svc-chev text-slate-400 text-xs ml-2 select-none" title="sbalit / rozbalit" aria-hidden="true">▾</span>
    </div>
    <div class="svc-body">
      <p class="quota-reserves" hidden></p>
      <ul class="quota-cards" role="list"></ul>
      <details class="pod qc-note mt-1" data-key="quota-note" hidden><summary>Poznámka ke kvótám</summary><p class="pod-body agents-note" style="list-style:none;padding-left:0"></p></details>
    </div>
  </section>
</template>"""


QUEUE_SECTION = '<section id="fronta" class="mb-6 queue-section" data-svc="fronta" hidden aria-label="Fronta práce"><div class="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 bg-white border-slate-200" role="button" tabindex="0" aria-expanded="true"><span class="svc-dot h-3 w-3 rounded-full bg-slate-300 shrink-0" aria-hidden="true"></span><h2 class="text-base font-semibold">Fronta práce</h2><span class="agents-count ml-auto text-sm font-medium text-slate-400">načítání…</span><span class="svc-chev text-slate-400 text-xs ml-2 select-none" title="sbalit / rozbalit" aria-hidden="true">▾</span></div><div class="svc-body"><div class="q-bar"><div class="q-counters flex flex-wrap items-center gap-1" role="group" aria-label="Filtr podle stavu"></div><a class="q-gh q-link" hidden target="_blank" rel="noopener noreferrer">GitHub ↗</a></div><div class="q-tabs" role="tablist" aria-label="Pohled na frontu práce"></div><p class="q-note" role="status" hidden></p><div id="q-panel" role="tabpanel" aria-label="Položky fronty práce"><ul class="q-list" role="list"><li class="q-empty">načítání…</li></ul><button type="button" class="queue-more" hidden></button></div></div></section>'


PAGE = r"""<!DOCTYPE html><html lang="cs"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="light dark">
<title>Agenti</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🤖</text></svg>">
<style>
:root{--gap:0.75rem;--touch:44px}
.bar{transition:opacity .15s ease}.bar:hover{opacity:.65}
.copied-flash{color:#059669!important;transition:color .1s}
#toast{transition:opacity .2s ease}
.agent-rows td{overflow:hidden;vertical-align:middle}
.sid{display:block;overflow:hidden;text-overflow:ellipsis}
.sid-btn{display:inline-flex;align-items:center;justify-content:center;min-width:var(--touch);min-height:36px;padding:6px;border-radius:6px;color:#64748b}
.sid-btn:hover,.sid-btn:focus-visible{color:#0284c7;background:#f1f5f9;outline:2px solid #38bdf8;outline-offset:1px}
.sid-btn.sid-muted{color:#94a3b8;cursor:default}
.quota-stack{display:flex;flex-direction:column;gap:4px;min-width:0;max-width:100%}
.quota-row{display:flex;align-items:center;gap:6px;min-width:0;font-size:12px;line-height:1.25}
.quota-gauge{display:inline-flex;align-items:center;gap:6px;min-width:0;max-width:100%;padding:2px 4px;margin:-2px -4px;border-radius:6px;border:0;background:transparent;cursor:help;font:inherit;color:inherit;text-align:left}
.quota-gauge:focus-visible{outline:2px solid #38bdf8;outline-offset:1px}
.quota-gauge[aria-expanded="true"]{background:#f1f5f9}
.quota-name{flex:0 0 auto;min-width:1.75rem;color:#475569;font-weight:600}
.reset-pill{display:inline-flex;align-items:center;gap:.25rem;margin:0 .25rem;padding:.1rem .5rem;border:1px solid #fcd34d;border-radius:999px;background:#fffbeb;color:#92400e;font-size:12px;font-weight:600;white-space:nowrap;vertical-align:middle}
.reset-pill:hover{background:#fef3c7;border-color:#f59e0b}
.quota-until{font-size:12px;color:#94a3b8;font-variant-numeric:tabular-nums;white-space:nowrap}
.resets-sum{display:flex;flex-wrap:wrap;align-items:center;gap:.25rem .5rem;min-height:var(--touch);cursor:pointer;list-style:none}
.resets-sum::-webkit-details-marker{display:none}
.resets-sum::after{content:"▸";margin-left:auto;font-size:12px;color:#94a3b8}
.resets-details[open] .resets-sum::after{content:"▾"}
.resets-details[open] .resets-sum{margin-bottom:.25rem}
.resets-sum:focus-visible{outline:2px solid #38bdf8;outline-offset:2px}
.resets-extra .exh{color:#be123c;font-weight:700}
.resets-list{display:flex;flex-wrap:wrap;gap:.4rem;list-style:none;margin:0;padding:0}
.reset-chip{display:flex;flex-direction:column;gap:1px;min-width:9.5rem;padding:.35rem .6rem;border:1px solid #e2e8f0;border-radius:.5rem;background:#fff;font-size:12px;line-height:1.25}
.reset-chip .reset-when{font-weight:700;font-size:12px;color:#0f172a;font-variant-numeric:tabular-nums}
.reset-chip .reset-what{color:#334155;font-weight:600}
.reset-chip .reset-meta{color:#64748b}
.reset-chip.exhausted{border-color:#fda4af;background:#fff1f2}
.reset-chip.exhausted .reset-when{color:#be123c}
.reset-chip .reset-fc{color:#64748b;font-style:italic}
.reset-chip .reset-fc.warn{color:#b45309;font-weight:600;font-style:normal}
.reset-chip.will-exhaust{border-color:#fcd34d;background:#fffbeb}
.quota-track{flex:1 1 3.5rem;min-width:2.5rem;max-width:5.5rem;height:8px;background:#e2e8f0;border-radius:999px;overflow:hidden}
.quota-fill{display:block;height:100%;border-radius:999px}
.quota-pct{flex:0 0 auto;font-variant-numeric:tabular-nums;font-weight:600;min-width:3.5rem;text-align:right}
.quota-reset{flex:0 0 auto;color:#64748b;font-variant-numeric:tabular-nums}
.quota-state{flex:0 0 auto;font-size:12px;font-weight:700;letter-spacing:.02em;text-transform:uppercase}
.quota-state.ok{color:#059669}.quota-state.stale{color:#d97706}.quota-state.unavail{color:#94a3b8}
.quota-tip{display:none;position:absolute;z-index:40;max-width:min(22rem,calc(100vw - 1.5rem));padding:8px 10px;border-radius:8px;background:#0f172a;color:#f8fafc;font-size:12px;line-height:1.35;box-shadow:0 8px 24px rgba(15,23,42,.25);white-space:normal;word-break:break-word}
.quota-tip.open{display:block}
.quota-wrap{position:relative;display:inline-block;max-width:100%}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.agent-act{min-width:var(--touch);min-height:36px;justify-content:center}
.who{font-size:12px;color:#475569;border:1px solid #e2e8f0;border-radius:9999px;padding:1px 8px;background:#fff}
.who:empty{display:none}
.viewer-lock .agent-act{cursor:not-allowed;opacity:.45}
.svc-head{min-height:var(--touch);cursor:pointer}
.svc-head:focus-visible{outline:2px solid #38bdf8;outline-offset:2px}
.svc-head h2{pointer-events:none}
.scroll-hint{display:none}
.work-link{display:inline-flex;align-items:center;gap:.15rem;min-height:28px;margin-left:.35rem;padding:0 .45rem;border:1px solid #bae6fd;border-radius:999px;background:#f0f9ff;color:#0369a1;font-size:12px;font-weight:700;text-decoration:none;font-variant-numeric:tabular-nums;vertical-align:middle;white-space:nowrap}
a.work-link:hover,a.work-link:focus-visible{border-color:#38bdf8;outline:2px solid #38bdf8;outline-offset:1px}
.work-link.blocked{border-color:#fcd34d;background:#fffbeb;color:#92400e}.work-link.awaiting_pickup{border-color:#ddd6fe;background:#f5f3ff;color:#5b21b6}
.st-wait{color:#b45309;font-weight:600}.wait-ico{flex:0 0 auto;font-size:12px;line-height:1}
.row-wait>td:first-child{box-shadow:inset 3px 0 0 #f59e0b}
.acct-chip{display:inline-flex;align-items:center;gap:.3rem;min-height:var(--touch);max-width:100%;padding:0 .6rem;border:1px solid #e2e8f0;border-radius:999px;background:#fff;color:#334155;font-size:12px;font-weight:600;white-space:nowrap;text-decoration:none}
a.acct-chip:hover,a.acct-chip:focus-visible{border-color:#38bdf8;outline:2px solid #38bdf8;outline-offset:1px}
.acct-chip .acct-name{overflow:hidden;text-overflow:ellipsis;max-width:11rem}
.acct-chip .acct-win{font-variant-numeric:tabular-nums}
.acct-chip.warn{border-color:#fcd34d;background:#fffbeb;color:#92400e}
.acct-chip.err{border-color:#fda4af;background:#fff1f2;color:#be123c}
.quota-reserves{margin:0 0 .65rem;padding:.45rem .7rem;border-radius:.5rem;border:1px solid #e2e8f0;background:#f8fafc;color:#334155;font-size:13px;line-height:1.4}
.quota-reserves[hidden]{display:none!important}
.quota-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,22rem),1fr));gap:.75rem;list-style:none;margin:0;padding:0}
.quota-card{display:flex;flex-direction:column;gap:.35rem;min-width:0;padding:.65rem .8rem;border:1px solid #e2e8f0;border-radius:.5rem;background:#fff;scroll-margin:1rem;transition:box-shadow .3s ease}
.quota-card.exhausted{border-color:#fda4af}
.quota-card.flash{box-shadow:0 0 0 3px #38bdf8}
.quota-card:focus{outline:none}
.qc-head{display:flex;flex-wrap:wrap;align-items:center;gap:.4rem}
.qc-name{font-weight:600;font-size:14px}
.qc-users{font-size:12px;color:#64748b;margin:0}
.qc-exh{font-size:12px;font-weight:700;color:#be123c}
.fresh{display:inline-block;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:12px;font-weight:700;letter-spacing:.02em;border-radius:999px;padding:.1rem .5rem;margin-left:auto}
.fresh.ok{background:#ecfdf5;color:#047857}.fresh.stale{background:#fffbeb;color:#b45309}.fresh.unavail{background:#f1f5f9;color:#475569}
.qc-wins{display:flex;flex-direction:column;gap:.35rem}
.qc-win{display:flex;flex-wrap:wrap;align-items:center;column-gap:.45rem;row-gap:1px;font-size:12px;min-width:0}
.win-type{flex:0 0 3.2rem;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.03em;color:#64748b}
.win-label{flex:0 1 6.5rem;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:#334155;font-weight:600}
.qc-win .quota-track{flex:1 1 4rem;max-width:none}
.qc-win .quota-pct{min-width:5.2rem}
.qc-win .quota-reset,.qc-win .win-fc{flex:1 0 100%;padding-left:3.65rem;font-size:12px}
.win-fc{color:#64748b;font-style:italic}.win-fc.warn{color:#b45309;font-weight:600;font-style:normal}
.qc-actions{display:flex;flex-wrap:wrap;gap:.4rem}
.qc-actions .reset-pill{min-height:var(--touch);margin:0}
.pod{font-size:12px;color:#475569;white-space:normal}
.pod>summary{min-height:var(--touch);line-height:var(--touch);cursor:pointer;color:#0369a1;font-weight:600;width:max-content}
.pod>summary:focus-visible{outline:2px solid #38bdf8;outline-offset:1px}
.pod-body{margin:.1rem 0 .3rem;padding-left:1.1rem;list-style:disc;line-height:1.4;word-break:break-word;max-width:48rem}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:flex-end;margin-bottom:1rem}
.toolbar button{min-height:var(--touch);min-width:var(--touch);padding:0 12px;border-radius:8px;border:1px solid #e2e8f0;background:#fff;color:#334155;font-size:13px}
.toolbar button:hover,.toolbar button:focus-visible{border-color:#94a3b8;outline:2px solid #38bdf8;outline-offset:1px}
.toolbar button[aria-pressed="true"]{background:#f1f5f9;font-weight:600}
#app{max-width:min(1480px,100%);padding-left:max(1rem,env(safe-area-inset-left));padding-right:max(1rem,env(safe-area-inset-right))}
.metric-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:0.75rem}
@media (max-width:640px){
  .metric-grid{grid-template-columns:1fr}
  .quota-row{flex-wrap:wrap}
  .quota-gauge{flex-wrap:wrap;width:100%}
  .quota-track{flex:1 1 100%;max-width:none}
  th,td{font-size:12px}
  .scroll-hint{display:block}
}
@media (min-width:1440px){
  .quota-track{max-width:7rem}
}
.layout{display:block}
.col-main,.col-side{min-width:0}
@media (min-width:1280px){
  .layout{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(0,1fr);gap:1.25rem;align-items:start}
}
.svc-list{list-style:none;margin:0;padding:0;border:1px solid #e2e8f0;border-radius:.5rem;background:#fff}
.svc-item{padding:.25rem .75rem;border-top:1px solid #f1f5f9;scroll-margin:1rem;min-width:0}
.svc-item:first-child{border-top:0}
.svc-row{display:flex;flex-wrap:wrap;align-items:center;gap:.1rem .6rem;min-height:var(--touch);font-size:13px}
.svc-ico{flex:0 0 1.2rem;text-align:center;font-weight:700}
.svc-nm{flex:1 1 10rem;min-width:0;font-weight:600;overflow-wrap:anywhere}
.svc-st{font-size:12px;font-weight:600;white-space:nowrap}
.svc-lat{font-size:12px;color:#64748b;font-variant-numeric:tabular-nums;white-space:nowrap;min-width:4.5rem;text-align:right}
.svc-note{font-size:12px;color:#64748b;margin:0 0 .25rem 1.8rem;overflow-wrap:anywhere}
.svc-more{margin-left:1.8rem;min-width:0}
.svc-more>summary{min-height:2.25rem;line-height:2.25rem}
@media (max-width:639px){.svc-more,.svc-note{margin-left:0}.svc-more>summary{min-height:var(--touch);line-height:var(--touch)}.svc-lat{min-width:0}}
@media (prefers-reduced-motion:reduce){
  .bar,#toast,.copied-flash{transition:none!important}
}
.ovr{display:inline-flex;align-items:center;gap:.35rem;min-height:2rem;padding:0 .7rem;border:1px solid #e2e8f0;border-radius:999px;font-size:13px;font-weight:600;white-space:nowrap;background:#fff;color:#475569}
.ovr.ok{border-color:#a7f3d0;background:#ecfdf5;color:#047857}.ovr.warning{border-color:#fcd34d;background:#fffbeb;color:#92400e}.ovr.critical{border-color:#fda4af;background:#fff1f2;color:#be123c}
.attn{border:1px solid #fcd34d;border-radius:.5rem;background:#fffbeb;padding:.5rem .75rem}
.attn.critical{border-color:#fda4af;background:#fff1f2}
.attn h2{font-size:15px;font-weight:600;margin:0 0 .25rem}
.attn-list{list-style:none;margin:0;padding:0;display:flex;flex-direction:column}
.attn-item{display:flex;flex-wrap:wrap;align-items:center;gap:.25rem .6rem;min-height:var(--touch);border-top:1px solid rgba(148,163,184,.3);font-size:13px}
.attn-item:first-child{border-top:0}
.attn-ico{flex:0 0 1.4rem;text-align:center;font-weight:700}
.attn-item.critical .attn-ico{color:#be123c}.attn-item.warning .attn-ico{color:#b45309}.attn-item.info .attn-ico{color:#0369a1}
.attn-text{flex:1 1 16rem;min-width:0;word-break:break-word;color:#334155}
.attn-link,.q-link{display:inline-flex;align-items:center;min-height:var(--touch);color:#0369a1;font-weight:600;text-decoration:none}
.attn-link:hover,.attn-link:focus-visible,.q-link:hover,.q-link:focus-visible{text-decoration:underline;outline-offset:1px}
.attn-item .reset-pill{min-height:var(--touch);margin:0}
.q-bar{display:flex;flex-wrap:wrap;align-items:center;gap:.25rem .4rem;margin-bottom:.5rem}
.q-ctr{min-height:var(--touch);padding:0 .55rem;border:1px solid #e2e8f0;border-radius:999px;background:#fff;color:#334155;font-size:12px;font-weight:600;font-variant-numeric:tabular-nums}
.q-ctr[aria-pressed="true"]{background:#e0f2fe;border-color:#38bdf8;color:#075985}
.q-ctr.bad{color:#be123c;border-color:#fda4af}.q-ctr.warn{color:#92400e;border-color:#fcd34d}
.q-ctr:focus-visible,.q-tab:focus-visible{outline:2px solid #38bdf8;outline-offset:1px}
.q-sep{color:#94a3b8;font-size:12px}
.q-gh{margin-left:auto}
.q-tabs{display:flex;flex-wrap:wrap;gap:.25rem;margin-bottom:.5rem;border-bottom:1px solid #e2e8f0}
.q-tab{min-height:var(--touch);padding:0 .7rem;border:0;border-bottom:2px solid transparent;background:transparent;color:#475569;font-size:13px;font-weight:600}
.q-tab[aria-selected="true"]{border-bottom-color:#0284c7;color:#0369a1}
.q-note{margin:.25rem 0 .5rem;padding:.4rem .6rem;border:1px solid #fcd34d;border-radius:.4rem;background:#fffbeb;color:#92400e;font-size:12px}
.q-list{list-style:none;margin:0;padding:0;border:1px solid #e2e8f0;border-radius:.5rem;background:#fff}
.q-item{display:grid;grid-template-columns:3.5rem minmax(0,1fr) 9rem 8rem 8.5rem 5.5rem;align-items:center;gap:.25rem .6rem;padding:.3rem .7rem;border-top:1px solid #f1f5f9;font-size:13px}
.q-item:first-child{border-top:0}
.q-empty{padding:.75rem;color:#94a3b8;font-size:13px}
.q-num{font-variant-numeric:tabular-nums;font-weight:600}
.q-title{display:flex;align-items:center;gap:.35rem;min-width:0}
.q-title a,.q-title .q-tt{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;color:#0f172a;text-decoration:none}
.q-title a:hover,.q-title a:focus-visible{text-decoration:underline;color:#0369a1}
.q-mm{flex:0 0 auto;display:inline-flex;align-items:center;gap:.2rem;padding:.05rem .4rem;border:1px solid #fcd34d;border-radius:999px;background:#fffbeb;color:#92400e;font-size:12px;font-weight:700;cursor:help}
.q-badge{display:inline-flex;align-items:center;gap:.3rem;padding:.1rem .5rem;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap;width:max-content}
.q-badge.running{background:#e0f2fe;color:#075985}.q-badge.queued{background:#f1f5f9;color:#334155}
.q-badge.awaiting_pickup{background:#ede9fe;color:#5b21b6}.q-badge.blocked{background:#fffbeb;color:#92400e;border:1px solid #fcd34d}
.q-badge.failed{background:#fff1f2;color:#be123c;border:1px solid #fda4af}.q-badge.done{background:#ecfdf5;color:#047857}
.q-who,.q-age{color:#64748b;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.q-age{font-variant-numeric:tabular-nums}
.q-pr{display:flex;align-items:center;gap:.3rem;font-size:12px;white-space:nowrap}
.ci{font-weight:700}.ci.success{color:#059669}.ci.failure{color:#be123c}.ci.pending{color:#b45309}
.q-draft{padding:0 .35rem;border:1px solid #cbd5e1;border-radius:.3rem;font-size:12px;font-weight:700;color:#64748b;text-transform:uppercase}
.q-extra{grid-column:2 / -1;display:flex;flex-wrap:wrap;align-items:center;gap:0 .75rem;font-size:12px;color:#64748b}
.q-extra .pod>summary{min-height:2rem;line-height:2rem}
@media (max-width:639px){
  .q-list{border:0;background:transparent;display:flex;flex-direction:column;gap:.5rem}
  .q-item{display:flex;flex-wrap:wrap;border:1px solid #e2e8f0;border-radius:.5rem;background:#fff;padding:.5rem .7rem}
  .q-item:first-child{border-top:1px solid #e2e8f0}
  .q-title{flex:1 1 calc(100% - 4rem)}
  .q-title a,.q-num a,.q-pr a{min-height:var(--touch);display:inline-flex;align-items:center}
  .q-extra .pod>summary{min-height:var(--touch);line-height:var(--touch)}
  .q-gh{margin-left:0}
}
:root[data-theme="dark"] .ovr{background:#0f172a;border-color:#334155;color:#cbd5e1}
:root[data-theme="dark"] .ovr.ok{background:rgba(6,95,70,.35);border-color:#065f46;color:#6ee7b7}
:root[data-theme="dark"] .ovr.warning{background:rgba(120,53,15,.35);border-color:#b45309;color:#fcd34d}
:root[data-theme="dark"] .ovr.critical{background:rgba(136,19,55,.35);border-color:#9f1239;color:#fda4af}
:root[data-theme="dark"] .attn{background:rgba(120,53,15,.25);border-color:#b45309}
:root[data-theme="dark"] .attn.critical{background:rgba(136,19,55,.25);border-color:#9f1239}
:root[data-theme="dark"] .attn-text{color:#e2e8f0}
:root[data-theme="dark"] .attn-link,:root[data-theme="dark"] .q-link{color:#38bdf8}
:root[data-theme="dark"] .attn-item.critical .attn-ico{color:#fda4af}
:root[data-theme="dark"] .attn-item.warning .attn-ico{color:#fcd34d}
:root[data-theme="dark"] .attn-item.info .attn-ico{color:#7dd3fc}
:root[data-theme="dark"] .q-ctr{background:#0f172a;border-color:#334155;color:#e2e8f0}
:root[data-theme="dark"] .q-ctr[aria-pressed="true"]{background:rgba(7,89,133,.5);border-color:#38bdf8;color:#e0f2fe}
:root[data-theme="dark"] .q-ctr.bad{color:#fda4af;border-color:#9f1239}
:root[data-theme="dark"] .q-ctr.warn{color:#fcd34d;border-color:#b45309}
:root[data-theme="dark"] .q-tabs{border-color:#1e293b}
:root[data-theme="dark"] .q-tab{color:#94a3b8}
:root[data-theme="dark"] .q-tab[aria-selected="true"]{color:#38bdf8;border-bottom-color:#38bdf8}
:root[data-theme="dark"] .q-note{background:rgba(120,53,15,.3);border-color:#b45309;color:#fcd34d}
:root[data-theme="dark"] .q-list{background:#0f172a;border-color:#1e293b}
:root[data-theme="dark"] .q-item{border-color:#1e293b}
:root[data-theme="dark"] .q-title a,:root[data-theme="dark"] .q-title .q-tt{color:#e2e8f0}
:root[data-theme="dark"] .q-title a:hover{color:#38bdf8}
:root[data-theme="dark"] .q-mm{background:rgba(120,53,15,.35);border-color:#b45309;color:#fcd34d}
:root[data-theme="dark"] .q-badge.running{background:rgba(7,89,133,.45);color:#bae6fd}
:root[data-theme="dark"] .q-badge.queued{background:#1e293b;color:#cbd5e1}
:root[data-theme="dark"] .q-badge.awaiting_pickup{background:rgba(91,33,182,.4);color:#ddd6fe}
:root[data-theme="dark"] .q-badge.blocked{background:rgba(120,53,15,.35);color:#fcd34d;border-color:#b45309}
:root[data-theme="dark"] .q-badge.failed{background:rgba(136,19,55,.35);color:#fda4af;border-color:#9f1239}
:root[data-theme="dark"] .q-badge.done{background:rgba(6,95,70,.4);color:#6ee7b7}
:root[data-theme="dark"] .q-who,:root[data-theme="dark"] .q-age,:root[data-theme="dark"] .q-extra{color:#94a3b8}
:root[data-theme="dark"] .ci.success{color:#34d399}
:root[data-theme="dark"] .ci.failure{color:#fb7185}
:root[data-theme="dark"] .ci.pending{color:#fbbf24}
:root[data-theme="dark"] .q-draft{border-color:#475569;color:#94a3b8}
@media (max-width:639px){:root[data-theme="dark"] .q-list{background:transparent}
:root[data-theme="dark"] .q-item{background:#0f172a;border-color:#1e293b}
:root[data-theme="dark"] .q-item:first-child{border-top-color:#1e293b}
}
:root[data-theme="dark"] body.bg-slate-50{background-color:#020617!important;color:#e2e8f0!important}
:root[data-theme="dark"] .bg-white{background-color:#0f172a!important}
:root[data-theme="dark"] .bg-slate-50{background-color:#020617!important}
:root[data-theme="dark"] .bg-emerald-50{background-color:rgba(6,78,59,.35)!important}
:root[data-theme="dark"] .bg-rose-50{background-color:rgba(136,19,55,.35)!important}
:root[data-theme="dark"] .bg-amber-50{background-color:rgba(120,53,15,.3)!important}
:root[data-theme="dark"] .border-amber-200{border-color:#92400e!important}
:root[data-theme="dark"] .border-slate-200,:root[data-theme="dark"] .border-slate-100{border-color:#1e293b!important}
:root[data-theme="dark"] .border-emerald-200{border-color:#065f46!important}
:root[data-theme="dark"] .border-rose-200{border-color:#9f1239!important}
:root[data-theme="dark"] .text-slate-800,:root[data-theme="dark"] .text-slate-700{color:#e2e8f0!important}
:root[data-theme="dark"] .text-slate-600,:root[data-theme="dark"] .text-slate-500{color:#94a3b8!important}
:root[data-theme="dark"] .text-slate-400,:root[data-theme="dark"] .text-slate-300{color:#64748b!important}
:root[data-theme="dark"] .bg-slate-200,:root[data-theme="dark"] .bg-slate-300{background-color:#334155!important}
:root[data-theme="dark"] .bg-orange-100{background-color:rgba(154,52,18,.4)!important}
:root[data-theme="dark"] .text-orange-700{color:#fdba74!important}
:root[data-theme="dark"] .bg-emerald-100{background-color:rgba(6,95,70,.4)!important}
:root[data-theme="dark"] .text-emerald-700{color:#6ee7b7!important}
:root[data-theme="dark"] .bg-violet-100{background-color:rgba(91,33,182,.4)!important}
:root[data-theme="dark"] .text-violet-700{color:#c4b5fd!important}
:root[data-theme="dark"] .bg-amber-100{background-color:rgba(146,64,14,.4)!important}
:root[data-theme="dark"] .text-amber-700{color:#fcd34d!important}
:root[data-theme="dark"] .bg-rose-100{background-color:rgba(159,18,57,.4)!important}
:root[data-theme="dark"] .text-rose-700{color:#fda4af!important}
:root[data-theme="dark"] .bg-slate-100{background-color:rgba(51,65,85,.55)!important}
:root[data-theme="dark"] .bg-sky-100{background-color:rgba(7,89,133,.4)!important}
:root[data-theme="dark"] .text-emerald-600{color:#34d399!important}
:root[data-theme="dark"] .text-amber-600{color:#fbbf24!important}
:root[data-theme="dark"] .text-rose-600{color:#fb7185!important}
:root[data-theme="dark"] .text-sky-600{color:#38bdf8!important}
:root[data-theme="dark"] .hover\:bg-slate-100:hover{background-color:#1e293b!important}
:root[data-theme="dark"] .hover\:bg-rose-50:hover{background-color:rgba(136,19,55,.35)!important}
:root[data-theme="dark"] .sid-btn{color:#94a3b8}
:root[data-theme="dark"] .sid-btn:hover,:root[data-theme="dark"] .sid-btn:focus-visible{color:#38bdf8;background:#1e293b}
:root[data-theme="dark"] .quota-name{color:#94a3b8}
:root[data-theme="dark"] .quota-track{background:#334155}
:root[data-theme="dark"] .quota-reset{color:#94a3b8}
:root[data-theme="dark"] .reset-pill{background:rgba(120,53,15,.35);border-color:#b45309;color:#fcd34d}
:root[data-theme="dark"] .resets-extra .exh{color:#fda4af}
:root[data-theme="dark"] .reset-chip{background:#0f172a;border-color:#1e293b}
:root[data-theme="dark"] .reset-chip .reset-when{color:#e2e8f0}
:root[data-theme="dark"] .reset-chip .reset-what{color:#cbd5e1}
:root[data-theme="dark"] .reset-chip .reset-meta{color:#94a3b8}
:root[data-theme="dark"] .reset-chip.exhausted{background:rgba(136,19,55,.3);border-color:#9f1239}
:root[data-theme="dark"] .reset-chip.exhausted .reset-when{color:#fda4af}
:root[data-theme="dark"] .reset-chip .reset-fc{color:#94a3b8}
:root[data-theme="dark"] .reset-chip .reset-fc.warn{color:#fbbf24}
:root[data-theme="dark"] .reset-chip.will-exhaust{background:rgba(120,53,15,.3);border-color:#b45309}
:root[data-theme="dark"] .quota-state.unavail{color:#64748b}
:root[data-theme="dark"] .acct-chip{background:#0f172a;border-color:#334155;color:#e2e8f0}
:root[data-theme="dark"] .svc-list{background:#0f172a;border-color:#1e293b}
:root[data-theme="dark"] .svc-item{border-color:#1e293b}
:root[data-theme="dark"] .svc-lat,:root[data-theme="dark"] .svc-note{color:#94a3b8}
:root[data-theme="dark"] .work-link{background:rgba(7,89,133,.35);border-color:#0369a1;color:#bae6fd}
:root[data-theme="dark"] .work-link.blocked{background:rgba(120,53,15,.35);border-color:#b45309;color:#fcd34d}
:root[data-theme="dark"] .work-link.awaiting_pickup{background:rgba(91,33,182,.35);border-color:#6d28d9;color:#ddd6fe}
:root[data-theme="dark"] .st-wait{color:#fbbf24}
:root[data-theme="dark"] .acct-chip.warn{background:rgba(120,53,15,.35);border-color:#b45309;color:#fcd34d}
:root[data-theme="dark"] .acct-chip.err{background:rgba(136,19,55,.3);border-color:#9f1239;color:#fda4af}
:root[data-theme="dark"] .quota-reserves{background:#0f172a;border-color:#1e293b;color:#cbd5e1}
:root[data-theme="dark"] .quota-card{background:#0f172a;border-color:#1e293b}
:root[data-theme="dark"] .quota-card.exhausted{border-color:#9f1239}
:root[data-theme="dark"] .qc-users,:root[data-theme="dark"] .win-type,:root[data-theme="dark"] .win-fc{color:#94a3b8}
:root[data-theme="dark"] .win-label{color:#cbd5e1}
:root[data-theme="dark"] .qc-exh{color:#fda4af}
:root[data-theme="dark"] .fresh.ok{background:rgba(6,95,70,.4);color:#6ee7b7}
:root[data-theme="dark"] .fresh.stale{background:rgba(120,53,15,.4);color:#fcd34d}
:root[data-theme="dark"] .fresh.unavail{background:#1e293b;color:#94a3b8}
:root[data-theme="dark"] .pod{color:#94a3b8}
:root[data-theme="dark"] .pod>summary{color:#38bdf8}
:root[data-theme="dark"] .quota-gauge[aria-expanded="true"]{background:#1e293b}
:root[data-theme="dark"] .quota-tip{background:#e2e8f0;color:#0f172a}
:root[data-theme="dark"] .toolbar button{background:#0f172a;border-color:#1e293b;color:#e2e8f0}
:root[data-theme="dark"] #toast{background:#e2e8f0!important;color:#0f172a!important}


/* Redesign 003: A overview, B quota rows. Shared spacing: 4 / 8 / 12 / 16 / 24. */
:root{--bg:#f4f5f9;--card:#fff;--tx:#172033;--muted:#566176;--line:#dce0e9;--track:#e7eaf1;--ok:#17794f;--warn:#955400;--bad:#bc2945;--info:#365db5;color-scheme:light}
:root[data-theme="dark"]{--bg:#090c14;--card:#131925;--tx:#edf0f8;--muted:#adb7ca;--line:#2b3445;--track:#30394a;--ok:#6bddac;--warn:#f7ca78;--bad:#ff93a5;--info:#a5baff;color-scheme:dark}
body.bg-slate-50{background:var(--bg)!important;color:var(--tx)!important;font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.5}
body *{font-size:max(12px,1em)}
button,input,select,textarea{font-family:inherit!important}
h1,h2,h3,.qc-name,.attn-text b{ text-wrap:balance }
button,a[data-copy],a.work-link,.sid-btn,summary,.agent-act{min-height:44px!important;min-width:44px}
button,a,summary,[role="button"]{touch-action:manipulation}
a:focus-visible,button:focus-visible,summary:focus-visible{outline:2px solid var(--info);outline-offset:3px}
#app{max-width:1440px;padding:20px 16px 32px}
.topbar{display:flex;align-items:center;gap:8px;margin-bottom:24px}
.brand-mark{display:grid;place-items:center;width:44px;height:44px;border-radius:14px;background:linear-gradient(135deg,#5867d8,#8c5bce);color:white;font-size:28px;flex-shrink:0}
.brand{flex:1;min-width:0}.brand h1{font-size:26px;font-weight:750;letter-spacing:-.04em;line-height:1.1}.updated{font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px;margin-top:6px;white-space:nowrap}
.live-dot{width:6px;height:6px;background:var(--ok);border-radius:100%;box-shadow:0 0 0 3px color-mix(in srgb,var(--ok) 12%,transparent)}.live-dot.paused{background:var(--muted);box-shadow:none}
.topbar button{width:44px;flex-shrink:0;border:1px solid var(--line);border-radius:12px;color:var(--tx);background:var(--card);font-size:20px}
.who{background:var(--card);color:var(--muted);border-color:var(--line)}
.overview{padding:20px;border:1px solid var(--line);border-radius:24px;background:var(--card);margin-bottom:24px}.hero-top{display:flex;align-items:center;gap:16px}.hero-copy{min-width:0}.hero-title{font-size:22px;font-weight:700;letter-spacing:-.025em}.hero-copy p{color:var(--muted);font-size:14px;margin-top:6px}.status-ring{position:relative;flex:0 0 108px;height:108px}.status-ring svg{width:100%;height:100%;transform:rotate(-90deg)}.ring-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}.ring-center b{font-size:23px;letter-spacing:-.04em;white-space:nowrap}.ring-center span{font-size:12px;color:var(--muted)}
.overview-chips{display:flex;flex-wrap:wrap;gap:8px;margin-top:16px}.overview-chip{display:inline-flex;align-items:center;min-height:44px;padding:0 12px;border-radius:12px;border:1px solid var(--line);color:var(--muted);font-size:13px;text-decoration:none}
.attn,.attn.critical{background:transparent;border:0;padding:0;margin-bottom:24px}.attn h2{font-size:18px;margin-bottom:12px;font-weight:700}.attn-list{display:grid;gap:12px}.attn-item{display:flex;flex-wrap:wrap;align-items:center;gap:12px;padding:16px;border:1px solid var(--line);border-radius:18px;background:var(--card)}.attn-item+.attn-item{border-top:1px solid var(--line);margin:0}.attn-item.critical{border-color:color-mix(in srgb,var(--bad) 45%,var(--line));background:linear-gradient(110deg,color-mix(in srgb,var(--bad) 8%,var(--card)),var(--card))}.attn-item.warning{background:linear-gradient(110deg,color-mix(in srgb,var(--warn) 8%,var(--card)),var(--card))}.attn-ico{font-size:20px;flex:0 0 28px}.attn-text{flex:1;min-width:180px;color:var(--tx)!important;font-size:14px}.attn-text b{font-weight:600}.attn-text p{font-size:13px;color:var(--muted)}.attn-link{display:inline-flex;align-items:center;min-height:44px;color:var(--info);font-size:13px}.attn-more{color:var(--muted)}
.svc-head{border:0!important;background:transparent!important;padding:4px 0!important;gap:8px;margin-bottom:12px}.svc-head h2{font-size:18px}.svc-head .agents-count{font-size:12px}.svc-head .svc-dot{display:none}
.quota-cards{display:grid;grid-template-columns:1fr;gap:16px}.quota-card{padding:18px;border-radius:20px;background:var(--card);border-color:var(--line);gap:8px}.qc-head{display:flex;align-items:center;flex-wrap:nowrap;gap:10px}.provider-avatar{display:grid;place-items:center;width:42px;height:42px;border-radius:14px;flex:0 0 auto;background:linear-gradient(135deg,#455dc1,#8b63c4);color:#fff;font-size:14px;font-weight:700}.provider-avatar.anthropic{background:linear-gradient(135deg,#b65737,#96614d)}.provider-avatar.openai{background:linear-gradient(135deg,#19745c,#348879)}.provider-avatar.google{background:linear-gradient(135deg,#3c66ba,#7e58bb)}.provider-logo{display:inline-block;width:24px;height:24px;object-fit:contain;filter:invert(1)}.agent-provider-fallback{margin-right:5px}.agent-provider-logo{display:inline-block;width:14px;height:14px;object-fit:contain;vertical-align:-2px;margin-right:5px}:root[data-theme="dark"] .agent-provider-logo{filter:invert(1)}.provider-name{flex:1;min-width:0}.qc-name{display:block;font-size:16px;line-height:1.3;font-weight:650}.plan-label{display:block;color:var(--muted);font-size:12px}.provider-status{font-size:12px;font-weight:600;border-radius:9px;padding:5px 7px;background:var(--track);max-width:112px;text-align:center;line-height:1.3}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.info{color:var(--info)}.qc-users,.quota-legend{color:var(--muted);font-size:12px}.quota-legend{margin-top:4px}.qc-wins{display:block}.limit-row{display:flex;align-items:center;gap:14px;padding:14px 0}.limit-row+.limit-row{border-top:1px solid var(--line)}.limit-ring{width:72px;height:72px;flex:0 0 72px;border-radius:50%;background:conic-gradient(currentColor var(--remaining),var(--track) 0);position:relative;display:grid;place-items:center}.limit-ring::before{content:"";position:absolute;inset:6px;background:var(--card);border-radius:50%}.limit-ring span{position:relative;color:var(--tx);font-size:16px;font-weight:650;white-space:nowrap;font-variant-numeric:tabular-nums}.limit-copy{min-width:0;flex:1}.limit-copy b{font-size:14px;color:var(--tx)}.limit-reset{font-size:12px;color:var(--muted);margin-top:3px}.verdict{font-size:12px;line-height:1.5;margin-top:4px}.sub-limit{margin:0 0 12px 36px;padding:8px 12px;border-left:2px solid var(--line);color:var(--muted);font-size:12px}.credit-meta{padding:14px;background:var(--bg);border-radius:12px;font-size:13px;color:var(--muted)}.credit-pace{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin:12px 0}.credit-pace b{display:block;color:var(--tx);font-size:14px}.pod{color:var(--muted)}.pod>summary{display:flex;align-items:center;color:var(--info)}
.bg-white{background:var(--card)!important}.border-slate-100,.border-slate-200{border-color:var(--line)!important}.text-slate-400,.text-slate-300,.text-slate-500,.text-slate-600,.qc-users,.win-type,.win-fc,.q-who,.q-age,.q-extra,.svc-note,.svc-lat{color:var(--muted)!important}.text-slate-700,.text-slate-800,.attn-text,.q-title a,.q-title .q-tt{color:var(--tx)!important}
.svc-list,.q-list,.q-ctr,.q-item,.acct-chip,.reset-chip{background:var(--card);border-color:var(--line);color:var(--tx)}.q-tab,.q-empty{color:var(--muted)}.svc-item{border-color:var(--line)}.svc-more>summary{min-height:44px}.svc-note{font-size:12px}.svc-st{font-size:12px}.qc-exh{color:var(--bad)}.lat-spark{display:inline-block;vertical-align:-3px;color:var(--muted);opacity:.85}.attn-mute{min-height:44px;padding:0 8px}
.layout{display:flex;flex-direction:column;gap:8px}.col-main,.col-side{width:100%;min-width:0}#footer{font-size:12px;margin-top:24px;color:var(--muted)!important}
@media(min-width:1000px){#app{padding:28px 32px}.layout{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,1fr);gap:28px}.quota-cards{grid-template-columns:repeat(2,minmax(0,1fr))}.overview{padding:24px 28px}.status-ring{flex-basis:132px;height:132px}.ring-center b{font-size:28px}.hero-title{font-size:26px}.attn-list{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:699px){#btn-refresh{display:none}.topbar{gap:8px}.brand-mark{width:38px;height:38px}.brand h1{font-size:24px}.overview{padding:16px}.hero-top{gap:12px}.status-ring{flex-basis:96px;height:96px}.ring-center b{font-size:20px}.hero-title{font-size:20px}.hero-copy p{font-size:13px}.overview-chips{gap:6px}.overview-chip{padding:0 10px}.scroll-hint{display:none!important}.overflow-x-auto{overflow:visible!important}.agents-table,.svc-rows-wrap table{display:block!important;min-width:0!important;width:100%!important}.agents-table thead,.svc-rows-wrap thead{display:none}.agent-rows,.svc-rows{display:grid;gap:12px}.agent-rows tr,.svc-rows tr{display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;padding:12px;border:1px solid var(--line)!important;border-radius:16px;background:var(--card);min-width:0}.agent-rows td,.svc-rows td{display:block;max-width:100%;overflow:visible;white-space:normal!important;padding:4px!important;overflow-wrap:anywhere}.agent-rows td:first-child{flex:1 1 45%;font-size:16px}.agent-rows td:nth-child(2){flex:1 1 40%}.agent-rows td:last-child{margin-left:auto}.agent-rows .whitespace-nowrap,.svc-rows .whitespace-nowrap{white-space:normal!important}.agent-rows .quota-stack{max-width:100%}.agents-table{border:0}.agents-table .acct-chip{flex-wrap:wrap;white-space:normal}.svc-body>.overflow-x-auto{background:transparent!important;border:0}.svc-row{flex-wrap:wrap}.svc-nm{min-width:120px}.q-tabs{flex-wrap:wrap;overflow:visible}.q-tab{min-height:44px}.q-item{border-radius:16px;padding:14px}.svc-head{flex-wrap:wrap}.svc-head h2{flex:1}.svc-head .agents-count{max-width:70%;text-align:right}.limit-copy{overflow-wrap:anywhere}}


:root[data-theme] body.bg-slate-50{background:var(--bg)!important;color:var(--tx)!important}
:root[data-theme] .attn,:root[data-theme] .attn.critical{background:transparent;border:0}
:root[data-theme] .svc-head{background:transparent!important}
:root[data-theme] .text-slate-400,:root[data-theme] .text-slate-300,:root[data-theme] .text-slate-500,:root[data-theme] .text-slate-600{color:var(--muted)!important}
:root[data-theme] .text-slate-700,:root[data-theme] .text-slate-800{color:var(--tx)!important}
:root[data-theme] .quota-card,:root[data-theme] .q-item,:root[data-theme] .svc-list,:root[data-theme] .q-list{background:var(--card);border-color:var(--line)}
:root[data-theme] .qc-users,:root[data-theme] .svc-note,:root[data-theme] .svc-lat,:root[data-theme] .pod{color:var(--muted)}
:root[data-theme] .pod>summary,:root[data-theme] .attn-link{color:var(--info)}
.ring-center b{font-size:18px}.topbar a,.agent-rows a,.q-title a{min-width:44px;min-height:44px;display:inline-flex;align-items:center}.agent-name[data-copy]{display:inline-flex;align-items:center;min-width:44px;min-height:44px;cursor:pointer}
@media(max-width:699px){.ring-center b{font-size:16px}.agent-rows td[data-label]:nth-child(n+3):not(:last-child)::before{content:attr(data-label);display:block;font-size:12px;color:var(--muted)}.agent-rows td:nth-child(5){flex:1 1 45%}.agent-rows td:nth-child(4){flex:1 1 40%}}


/* Cards keep every agent field readable alongside the quota column, at every width. */
.agents-table{display:block!important;min-width:0!important;width:100%!important}.agents-table thead{display:none}.agent-rows{display:grid;gap:12px}.agent-rows tr{display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;padding:12px;border:1px solid var(--line)!important;border-radius:16px;background:var(--card);min-width:0}.agent-rows td{display:block;max-width:100%;overflow:visible;white-space:normal!important;padding:4px!important;overflow-wrap:anywhere}.agent-rows td:first-child{flex:1 1 45%;font-size:16px}.agent-rows td:nth-child(2){flex:1 1 40%}.agent-rows td:last-child{margin-left:auto}.agent-rows .whitespace-nowrap{white-space:normal!important}.agent-rows .acct-chip{flex-wrap:wrap;white-space:normal}.svc-body>.overflow-x-auto{background:transparent!important;border:0;overflow:visible}.agent-rows td[data-label]:nth-child(n+3):not(:last-child)::before{content:attr(data-label);display:block;font-size:12px;color:var(--muted)}.agent-rows td:nth-child(5){flex:1 1 45%}.agent-rows td:nth-child(4){flex:1 1 40%}
.q-list{display:grid;gap:12px;border:0;background:transparent}.q-item{display:flex;flex-wrap:wrap;gap:8px 12px;padding:16px;border:1px solid var(--line)!important;border-radius:16px;background:var(--card)}.q-title{flex:1 1 calc(100% - 64px)}.q-title a,.q-title .q-tt{white-space:normal;overflow:visible;overflow-wrap:anywhere}.q-extra{width:100%}.q-num a,.q-pr a{display:inline-flex;min-width:44px;min-height:44px;align-items:center}.svc-body>.overflow-x-auto{border:0!important}.agents-note{margin-top:12px}


.quota-cards{align-items:start}
:root[data-theme] .quota-until,:root[data-theme] .sid-btn.sid-muted,:root[data-theme] .q-tab,:root[data-theme] .q-draft{color:var(--muted)}

/* Round 2: balanced columns, one count model and compact operational rows. */
.overview{display:grid;grid-template-columns:minmax(0,1fr);gap:16px}.overview-chips{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));margin:0;gap:8px}.overview-chip{gap:8px;line-height:1.5;padding:10px;align-items:flex-start}.status-dot{width:8px;height:8px;flex:0 0 8px;border-radius:50%;background:currentColor;margin-top:6px}.overview-info{color:var(--muted);font-size:12px;margin:8px 0 0 112px}.ring-center b{font-size:32px!important}.hero-title{font-size:22px}.hero-copy p{line-height:1.6}.hero-copy{flex:1}#hero-resets{border-top:1px solid var(--line);padding-top:12px}#hero-resets h3{font-size:12px;color:var(--muted);font-weight:600;margin-bottom:8px}#hero-resets li{display:flex;justify-content:space-between;gap:10px;padding:7px 0;font-size:12px}#hero-resets small{display:block;color:var(--muted);font-size:12px}#hero-resets b{font-weight:500;white-space:nowrap;color:var(--info)}
.quota-cards{align-items:stretch}.quota-card{height:100%}.provider-status{white-space:nowrap;max-width:none;flex-shrink:0}.qc-name{text-wrap:initial}.plan-label{margin-top:2px}.qc-actions{margin-top:auto}.qc-note{font-size:12px;color:var(--muted);border:0;background:transparent}.qc-note summary{color:var(--muted)!important}.pod{font-size:12px}.pod-body{overflow-wrap:anywhere}.q-tabs{display:flex!important;flex-wrap:nowrap!important;overflow-x:auto!important;gap:4px;padding:4px;background:var(--track);border-radius:12px}.q-tab{white-space:nowrap;flex:0 0 auto;border:0;border-radius:8px;padding:8px 10px}.q-tab[aria-selected="true"]{background:var(--card);color:var(--tx)}.q-title a,.q-title .q-tt{display:-webkit-box!important;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;line-height:1.5;min-height:0}.q-num:empty,.q-pr:empty,.q-who:empty{display:none}.q-title{flex:1 1 calc(100% - 64px)}.q-extra .pod{width:100%}.q-counters{gap:2px}.q-sep{display:none}.q-item{gap:8px 12px}.q-badge{white-space:nowrap}
.agent-rows tr{display:grid!important;grid-template-columns:minmax(0,1fr) auto;gap:4px 12px;padding:12px!important}.agent-rows td{padding:0!important;min-width:0;max-width:100%}.agent-rows td:first-child{font-size:14px}.agent-rows td:nth-child(2){text-align:right}.agent-rows td:nth-child(3){grid-column:1;font-size:12px}.agent-rows td:nth-child(4){grid-column:1}.agent-rows td:nth-child(5){grid-column:2;grid-row:2 / span 2;justify-self:end;align-self:center}.agent-rows td:last-child{grid-column:1 / -1;justify-self:end}.agent-rows td:empty{display:none}.agent-rows td::before{display:none!important}.agent-rows .agent-name{min-height:44px}.agent-rows .acct-chip{font-size:12px;max-width:190px}.agents-note:empty{display:none}.st-wait{background:transparent!important;color:var(--warn)!important}.svc-nm{font-size:14px}.svc-row{gap:8px}.attn-more{padding:8px 12px;border:1px solid var(--line);border-radius:10px}.attn-item[hidden]{display:none}.attn-list{grid-template-columns:1fr}.attn-text{min-width:150px}.attn-link{margin-left:40px}.layout{gap:24px}.col-side{display:flex;flex-direction:column}.col-side #fronta{order:0}.col-side #agenti{order:1}.col-side #plugin-agent-tables{order:2}.col-side #services{order:3}
.credit-remaining{font-size:16px;color:var(--tx);margin-bottom:6px}.credit-pace{display:block;margin:10px 0}.qc-note summary{font-weight:400}.quota-card .pod{margin-top:auto}
@media(min-width:1100px){.layout{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:28px}.overview{padding:20px;grid-template-columns:minmax(0,1.4fr) minmax(0,1fr);gap:16px}.overview-chips{grid-column:1/-1}.overview-info{margin-left:124px}.status-ring{flex-basis:108px;height:108px}.hero-title{font-size:20px}.quota-cards{grid-template-columns:repeat(2,minmax(0,1fr))}.hero-top{align-items:center;gap:12px} .overview .status-ring{flex-basis:108px;height:108px}.hero-copy p{font-size:12px}.attn-list{grid-template-columns:repeat(2,minmax(0,1fr))}.attn-item{align-content:start}.attn-text{min-width:140px}.attn-link{margin-top:auto}#hero-resets{border-top:0;border-left:1px solid var(--line);padding:0 0 0 16px}#hero-resets ol{display:grid;gap:4px}#hero-resets li{display:block;border-left:2px solid var(--line);padding-left:10px}#hero-resets b{display:block;margin-top:4px}}
@media(min-width:700px) and (max-width:1099px){.layout{display:flex}.quota-cards{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:699px){.overview-chip{font-size:12px}.provider-avatar{width:34px;height:34px;border-radius:10px}.qc-head{gap:8px}.qc-name{font-size:15px}.quota-card{padding:16px}.overview-info{margin-left:108px}.hero-title{font-size:19px}.hero-copy p{font-size:12px}.attn-text{min-width:180px}.agent-rows .acct-chip{max-width:155px}}

/* Compact rows share the same structure, including agents without quota data. */
.queue-more{min-height:44px;padding:8px 14px;margin-top:12px;border:1px solid var(--line);border-radius:12px;color:var(--info);background:var(--card);font-size:13px}.q-title a{min-height:44px!important}.q-item{padding:12px 14px}.q-extra .pod>summary{min-height:44px;line-height:44px}.q-extra{display:flex;align-items:center;gap:10px}.q-extra>span{white-space:nowrap}.q-extra .pod{width:auto}.agent-rows{gap:8px}.agent-rows tr{gap:0 12px!important}.agent-rows td:nth-child(3){grid-column:1;grid-row:2;align-self:start}.agent-rows td:nth-child(4){grid-column:1;grid-row:3;align-self:start}.agent-rows td:nth-child(5){grid-column:2;grid-row:2 / span 2;align-self:start;max-width:100%}.agent-rows td:last-child{grid-column:2;grid-row:4;min-height:44px}.agent-rows .acct-chip{flex-wrap:nowrap!important;border-radius:10px;padding:0 8px;max-width:180px;gap:6px}.agent-rows .acct-name{max-width:100px}.agent-rows .acct-win{white-space:nowrap}.agent-rows td:first-child{min-height:44px;display:flex;align-items:center}.agent-rows td:nth-child(2){align-self:center}.agent-rows td:nth-child(3),.agent-rows td:nth-child(4){line-height:22px}.agent-rows td:last-child:empty{display:none}.agent-rows td:nth-child(5):last-child{grid-row:2 / span 2}.q-link,.work-link{color:var(--info)}
@media(min-width:1100px){.agent-rows tr{grid-template-columns:minmax(0,1fr) auto auto!important;align-items:center}.agent-rows td:first-child{grid-column:1;grid-row:1}.agent-rows td:nth-child(2){grid-column:2;grid-row:1}.agent-rows td:nth-child(3){grid-column:1;grid-row:2}.agent-rows td:nth-child(4){grid-column:1;grid-row:3}.agent-rows td:nth-child(5){grid-column:2;grid-row:2 / span 2}.agent-rows td:last-child{grid-column:3;grid-row:1 / span 3;display:flex;flex-direction:column;align-self:center}.agent-rows .agent-act{min-width:44px}.agent-rows .acct-chip{max-width:180px}.agent-rows .acct-name{max-width:95px}}
/* Round 3: readable badges, wrapping tabs and labels clear of the ring stroke. */
.cursor-model{color:#075985;background:#e0f2fe}
:root[data-theme="dark"] .cursor-model{color:#bae6fd;background:#0c4a6e}
.q-tabs{flex-wrap:wrap!important;overflow:visible!important;max-width:100%;box-sizing:border-box}
.q-tab{max-width:100%;white-space:normal;overflow-wrap:anywhere}
.ring-center{inset:18%;min-width:0;text-align:center}
.ring-center b{font-size:24px!important;line-height:1.1;max-width:100%;overflow-wrap:anywhere;white-space:normal}
.ring-center span{font-size:11px;line-height:1.2;max-width:100%}
.wait-ico svg{width:16px;height:16px;display:inline-block;vertical-align:middle}
.state-updating{font-size:12px;color:var(--muted)}
.quota-skeleton{min-height:180px;color:var(--muted);margin-bottom:16px}
.skeleton-line{height:28px;border-radius:8px;background:var(--track);margin-top:18px}
.provider-quota-row{display:flex;flex-direction:column;gap:8px}
.provider-quota-windows{display:grid;grid-template-columns:1fr 1fr;gap:10px 14px;align-items:start}
.provider-quota-windows .bar.empty,.provider-quota-windows .empty{color:var(--muted);font-size:12px;padding-top:8px}
.quota-edge-details{margin-top:8px;font-size:13px;color:var(--muted)}
.quota-edge-details>summary{cursor:pointer;list-style:none}
.quota-edge-details>summary::-webkit-details-marker{display:none}
.quota-edge-details[open]>summary{margin-bottom:8px}
.quota-edge-wrap{list-style:none}
@media(max-width:620px){.provider-quota-windows{grid-template-columns:1fr}}
</style>
<link rel="stylesheet" href="/static/dashboard.css">
</head><body class="bg-slate-50 text-slate-800 antialiased" data-role="__AGENTSMON_ROLE__">
<div id="toast" class="fixed left-1/2 bottom-5 -translate-x-1/2 bg-slate-800 text-white text-sm px-2 py-1.5 rounded-md shadow-lg opacity-0 pointer-events-none" style="z-index:50" role="status" aria-live="polite">&nbsp;</div>
<div id="app" class="mx-auto px-5 py-6">
  <header class="topbar">
    <div class="brand-mark" aria-hidden="true">✳</div>
    <div class="brand"><h1>Agenti</h1><p class="updated"><span class="live-dot"></span><span id="updated-age">Načítání…</span></p></div>
    <span id="whoami" class="who">__AGENTSMON_WHO__</span>
    <button type="button" id="btn-pause" aria-pressed="false" aria-label="Pozastavit obnovu" title="Pozastavit obnovu">Ⅱ</button>
    <button type="button" id="btn-theme" aria-label="Přepnout motiv" title="Přepnout motiv">◐</button>
    <button type="button" id="btn-refresh" title="Obnovit teď" aria-label="Obnovit teď">↻</button>
  </header>
  <div id="attn-live" class="sr-only" aria-live="polite" aria-atomic="true"></div>
<div class="layout"><div class="col-main">
  <section class="overview" aria-label="Celkový stav">
    <div class="hero-content"><div class="hero-top"><span id="state-updating" class="state-updating" hidden>aktualizuji…</span><div id="status-ring" class="status-ring"></div><div class="hero-copy"><h2 id="overall-pill">Načítání…</h2><p id="overview-summary"></p></div></div>
    <p id="overview-info" class="overview-info"></p></div><aside id="hero-resets" aria-label="Nejbližší obnovy"></aside><div id="overview-chips" class="overview-chips"></div>
  </section>
  <section id="attention" class="attn mb-4" hidden aria-labelledby="attn-h">
    <h2 id="attn-h">K řešení</h2><ul class="attn-list" role="list"></ul>
    <button type="button" class="attn-more" hidden></button>
  </section>
AGENT_TABLES_SIDE
</div>
<div class="col-side">
AGENT_TABLES_MAIN
  <section id="services" class="mb-6 svc-section" data-svc="services" hidden aria-label="Služby">
    <div class="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 bg-white border-slate-200" role="button" tabindex="0" aria-expanded="true">
      <span class="svc-dot h-3 w-3 rounded-full bg-slate-300 shrink-0" aria-hidden="true"></span>
      <h2 class="text-base font-semibold">Služby</h2>
      <span class="agents-count ml-auto text-sm font-medium text-slate-400">načítání…</span>
      <span class="svc-chev text-slate-400 text-xs ml-2 select-none" title="sbalit / rozbalit" aria-hidden="true">▾</span>
    </div>
    <div class="svc-body"><ul class="svc-list" role="list"></ul></div>
  </section>
</div>
</div>
  <p class="text-center text-xs text-slate-300" id="footer">automatická obnova</p>
</div>
AGENT_TABLES_TEMPLATES
<script>
// Theme preference is shared by all sections; system changes apply until explicitly selected.
const themeSystem=matchMedia("(prefers-color-scheme: dark)");
let themeChoice=null;
try{themeChoice=localStorage.getItem("agentsmon.theme");}catch(_){}
function applyTheme(){document.documentElement.dataset.theme=themeChoice==="light"||themeChoice==="dark"?themeChoice:themeSystem.matches?"dark":"light";}
applyTheme(); themeSystem.addEventListener?.("change",applyTheme);
document.getElementById("btn-theme").addEventListener("click",()=>{themeChoice=document.documentElement.dataset.theme==="dark"?"light":"dark";try{localStorage.setItem("agentsmon.theme",themeChoice);}catch(_){}applyTheme();});
let lastUpdated=null;
function updateAge(){
  const ageText=paused?"Obnova pozastavena":lastUpdated?((Date.now()-lastUpdated)<60000?"Právě aktualizováno":"Aktualizováno před "+fmtDuration((Date.now()-lastUpdated)/1000)):"Načítání…";
  const ageNode=document.getElementById("updated-age");if(ageNode.textContent!==ageText)ageNode.textContent=ageText;
  const dot=document.querySelector(".live-dot"), stopped=paused||document.visibilityState==="hidden";
  if(dot.classList.contains("paused")!==stopped) dot.classList.toggle("paused",stopped);
}
setInterval(updateAge,1000);
function renderOverviewChips(d){
  // Header chips = counts only (agents, services, queue, data age). Quota problems live solely
  // in „K řešení“ / the Kvóty section — never duplicated here (UX 24. 11.).
  const agents=[...(d.agents||[]),...(d.agent_tables||[]).filter(t=>t.kind!=="quota").flatMap(t=>t.rows||[])], services=d.services||[];
  const queue=d.queue&&d.queue.summary||{}, n=k=>Number(queue[k]||0);
  const alive=agents.filter(a=>a.alive&&!a.needs_login).length, healthy=services.filter(s=>s.state==="operational").length;
  const ageSec=Number(d.state_age_seconds), ageTxt=ageSec>=60?`${Math.round(ageSec/60)} min`:(ageSec>=0?`${Math.max(1,Math.round(ageSec))} s`:"–");
  const chips=[["#agenti",`Agenti ${alive}/${agents.length}`,alive===agents.length?"ok":"bad"],
    ["#services",`Služby ${healthy}/${services.length}`,healthy===services.length?"ok":"bad"],
    ["#fronta",`Fronta · ${n("running")} běží · ${n("queued")+n("awaiting_pickup")} čeká`+(n("blocked")||n("failed")?` · ${n("blocked")+n("failed")} blok/selh`:""),n("failed")?"bad":n("blocked")?"warn":"ok"],
    ["#attention",`Data ${ageTxt}`,d.stale||ageSec>30?"warn":"ok"]];
  setHTML(document.getElementById("overview-chips"),chips.map(([href,text,tone])=>`<a href="${href}" class="overview-chip" data-overview-link><i class="status-dot ${tone}" aria-hidden="true"></i><span>${esc(text)}</span></a>`).join(""));
}
document.addEventListener("click",e=>{const a=e.target.closest("[data-overview-link]");if(!a)return;const el=document.querySelector(a.getAttribute("href"));if(el&&el.dataset.collapsed==="1")setCollapsed(el,false,true);});
const STATE = {
  operational: ["bg-emerald-500", "V provozu", "text-emerald-600", "bg-emerald-50 border-emerald-200"],
  pending:     ["bg-amber-400", "Ověřuji…", "text-amber-700", "bg-amber-50 border-amber-200"],
  outage:      ["bg-rose-500", "Výpadek", "text-rose-600", "bg-rose-50 border-rose-200"],
  nodata:      ["bg-slate-300", "Bez dat / neběží", "text-slate-400", "bg-white border-slate-200"],
  stale:       ["bg-amber-400", "Zastaralá data", "text-amber-600", "bg-amber-50 border-amber-200"],
};
const VENDOR = { "anthropic":"bg-orange-100 text-orange-700", "openai":"bg-emerald-100 text-emerald-700",
  "google":"bg-violet-100 text-violet-700", "gold":"bg-amber-100 text-amber-700",
  "red":"bg-rose-100 text-rose-700", "cursor":"cursor-model",
  "other":"bg-slate-100 text-slate-600" };
// Only fixed local paths may become image URLs; unknown providers keep initials.
function providerLogo(vendor,name){
  const text=String(name||"");
  if(vendor==="other" && /github/i.test(text)) return "github";
  if(vendor==="google") return /vertex|cloud/i.test(text)?"googlecloud":"googlegemini";
  if(vendor==="anthropic") return /claude/i.test(text)?"claude":"anthropic";
  return vendor==="openai"||vendor==="cursor"?vendor:null;
}
function providerMark(vendor,name,small=false){
  const logo=providerLogo(vendor,name);
  if(logo) return `<img class="${small?"agent-provider-logo":"provider-logo"}" src="/static/logos/${logo}.svg" width="${small?14:24}" height="${small?14:24}" alt="" aria-hidden="true">`;
  const initials=esc(String(name||vendor||"?").replace(/[^A-Za-zÀ-ž0-9 ]/g,"").split(/ +/).filter(Boolean).map(n=>n[0]).join("").slice(0,2).toUpperCase());
  return small?`<span class="agent-provider-fallback" aria-hidden="true">${initials}</span>`:initials;
}
const NAME_BG = { "red":"bg-rose-100", "gold":"bg-amber-100", "green":"bg-emerald-100", "blue":"bg-sky-100" };
const LOCALE="cs-CZ";
const ROLE=document.body.dataset.role||"admin";   // server-rendered; the server enforces it anyway
const VIEWER_TIP="Akce smí spouštět jen správce (vaše role: čtenář)";
const SERVICE_LABELS={
  "Multi-Agent System Availability":"Dostupnost multiagentního systému",
  "Multi-agent system availability":"Dostupnost multiagentního systému",
  "Telegram Bridge":"Telegram most",
  "LANA Hermes Telegram Lane":"LANA Hermes · Telegram",
};
function serviceDisplayName(name){return SERVICE_LABELS[name]||name;}
function fmtDuration(s){if(s==null)return "–";const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);
  return d?`${d} d ${h} h`:h?`${h} h ${m} min`:`${m} min`;}
function fmtTime(u){return u?localWhen(u):"";}
function fmtLat(ms){return ms==null?"–":(ms<1?"<1 ms":ms+" ms");}
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
const q=(r,s)=>r.querySelector(s);
let paused=false, pollTimer=null, loadingState=true;
let tipSeq=0, TIP_NS="g";   // tooltip ids: per-row namespace + counter → stable across polls
let clockSkew=0;   // server time − browser time, so countdowns follow the host clock
function nowSec(){ return Date.now()/1000+clockSkew; }
function fmtIn(sec){
  sec=Math.max(0,Math.round(sec));
  if(sec<60) return "méně než minuta";
  const d=Math.floor(sec/86400), h=Math.floor(sec%86400/3600), m=Math.floor(sec%3600/60);
  if(d) return `${d} d ${h} h`;
  if(h) return `${h} h ${m} min`;
  return `${m} min`;
}
function fmtShort(sec){
  sec=Math.max(0,Math.round(sec));
  const d=Math.floor(sec/86400), h=Math.floor(sec%86400/3600), m=Math.floor(sec%3600/60);
  return fmtIn(sec);
}
function untilTxt(ts){ const s=ts-nowSec(); return s<=0?"probíhá reset…":"za "+fmtIn(s); }
function tickResets(){
  document.querySelectorAll("[data-reset-at]").forEach(el=>{
    const ts=Number(el.dataset.resetAt); if(!isFinite(ts)) return;
    if(el.dataset.short) el.textContent="↻ "+(ts<=nowSec()?"teď":"za "+fmtShort(ts-nowSec()));
    else el.textContent=(el.dataset.resetLabel?`reset ${el.dataset.resetLabel} · `:"")+untilTxt(ts);
  });
}
setInterval(tickResets, 30000);
// Burn-rate forecast (server: agentsmon/quota.py) → short Czech phrase, "" when unknown.
function fcClock(ts){
  const d=new Date(ts*1000), n=new Date(nowSec()*1000);
  const hm=d.toLocaleTimeString(LOCALE,{timeZone:"Europe/Prague",hour:"2-digit",minute:"2-digit"});
  return d.toDateString()===n.toDateString()?hm:d.toLocaleDateString(LOCALE,{timeZone:"Europe/Prague",day:"numeric",month:"numeric"})+" "+hm;
}
function fcText(f){
  if(!f) return "";
  if(f.will_exhaust_before_reset&&f.actionable&&f.exhaust_at) return `Dojde ~${fcClock(f.exhaust_at)} (před obnovou)`;
  if(f.projected_at_reset!=null) return `Vystačí – zbude ~${fmtPct(Math.max(0,100-Number(f.projected_at_reset)))}`;
  if(f.exhaust_at&&f.actionable) return `Dojde ~${fcClock(f.exhaust_at)}`;
  return "";
}
function initResetsPanel(){
  // Collapsed by default on phones (<640px), open on larger screens; the user's choice sticks.
  const d=document.querySelector("#resets-panel .resets-details"); if(!d) return;
  let v=null; try{ v=localStorage.getItem(collapseKey("resets")); }catch(e){}
  d.open=v==null?!(window.matchMedia&&window.matchMedia("(max-width:639px)").matches):v==="0";
}
document.addEventListener("click",e=>{
  const s=e.target.closest("#resets-panel summary"); if(!s) return;
  const d=s.parentElement;
  setTimeout(()=>{ try{ localStorage.setItem(collapseKey("resets"), d.open?"0":"1"); }catch(_){} },0);
});
function renderResets(list){
  const box=document.getElementById("hero-resets"), items=(list||[]).slice(0,3);
  box.hidden=!items.length;
  setHTML(box,`<h3>Nejbližší obnovy</h3><ol>${items.map(e=>`<li><span>${esc(czLabel(e.source))} <small>${esc(czLabel(e.label))}</small></span><b data-reset-at="${Number(e.reset_at)}">${esc(untilTxt(e.reset_at))}</b></li>`).join("")}</ol>`);
}

const SVC_ICON={operational:"✓",pending:"…",outage:"✕",stale:"⚠",nodata:"–"};
function timelineColor(pct){
  // Continuous colour: 100 % emerald → 0 % rose (statuspage-style, not binary).
  if(pct==null) return "bg-slate-200";
  const p=Math.max(0,Math.min(100,Number(pct)));
  if(p>=99.5) return "bg-emerald-500";
  if(p>=97) return "bg-emerald-400";
  if(p>=90) return "bg-lime-400";
  if(p>=75) return "bg-amber-400";
  if(p>=50) return "bg-orange-400";
  if(p>=25) return "bg-rose-400";
  return "bg-rose-500";
}
function timelineHtml(buckets, windowDays){
  const bars=(buckets||[]).map(b=>{
    const status=b.uptime_pct==null?"bez dat":`${b.uptime_pct} % dostupnost`;
    return `<div class="bar flex-1 rounded-sm h-full ${timelineColor(b.uptime_pct)}" title="${esc(new Date(b.start*1000).toLocaleDateString(LOCALE)+" · "+status)}"></div>`;
  }).join("");
  const start=(buckets&&buckets.length)?new Date(buckets[0].start*1000).toLocaleDateString(LOCALE):"";
  return `<div class="rounded-lg border border-slate-200 bg-white p-3 mb-2">`+
    `<div class="flex items-center justify-between mb-2 gap-2 flex-wrap"><h3 class="text-xs font-semibold text-slate-500">Historie dostupnosti</h3><span class="text-xs text-slate-400">posledních ${esc(windowDays)} dní</span></div>`+
    `<div class="svc-timeline flex items-end gap-[2px] h-8" role="img" aria-label="Historie dostupnosti za posledních ${esc(windowDays)} dní">${bars}</div>`+
    `<div class="flex items-center justify-between mt-2 text-xs text-slate-400 flex-wrap gap-2"><span>${esc(start)}</span>`+
    `<div class="flex items-center gap-3 flex-wrap"><span class="flex items-center gap-1"><span class="h-2 w-2 rounded-sm bg-emerald-500" aria-hidden="true"></span>V provozu</span>`+
    `<span class="flex items-center gap-1"><span class="h-2 w-2 rounded-sm bg-amber-400" aria-hidden="true"></span>Částečně</span>`+
    `<span class="flex items-center gap-1"><span class="h-2 w-2 rounded-sm bg-rose-500" aria-hidden="true"></span>Výpadek</span>`+
    `<span class="flex items-center gap-1"><span class="h-2 w-2 rounded-sm bg-slate-200" aria-hidden="true"></span>Bez dat</span></div><span>teď</span></div></div>`;
}
function incidentsHtml(list){
  const items=(list||[]).slice(0,8);
  if(!items.length) return "";
  return `<div class="rounded-lg border border-slate-200 bg-white p-3 mb-2">`+
    `<h3 class="text-xs font-semibold text-slate-500 mb-2">Incidenty</h3><ul class="text-xs text-slate-600 space-y-1">`+
    items.map(i=>{
      const from=new Date((i.start||0)*1000).toLocaleString(LOCALE);
      const to=i.end==null?"probíhá":new Date(i.end*1000).toLocaleString(LOCALE);
      const dur=fmtDuration(i.duration);
      return `<li><span class="font-medium">${esc(from)} → ${esc(to)}</span> · ${esc(dur)}`+
        (i.detail?`<span class="text-slate-400"> · ${esc(String(i.detail).slice(0,80))}</span>`:"")+`</li>`;
    }).join("")+`</ul></div>`;
}
function sparklineSvg(vals){
  const pts=(vals||[]).map(v=>v==null?null:Number(v)).filter(v=>v==null||isFinite(v));
  if(!pts.some(v=>v!=null)) return "";
  const nums=pts.filter(v=>v!=null);
  const lo=Math.min(...nums), hi=Math.max(...nums), span=Math.max(hi-lo,0.001);
  const w=72,h=18,n=pts.length;
  const path=pts.map((v,i)=>{
    if(v==null) return null;
    const x=n<=1?0:(i/(n-1))*w, y=h-((v-lo)/span)*(h-2)-1;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).filter(Boolean);
  if(path.length<2) return "";
  return `<svg class="lat-spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true"><polyline fill="none" stroke="currentColor" stroke-width="1.5" points="${path.join(" ")}"/></svg>`;
}
function svcMetric(s){
  if(s.metric==="agents") return {label:"Agenti",value:s.metric_value!=null?s.metric_value+" běží":"–",sub:"živě v tmux"};
  if(s.metric==="system_latency") return {label:"Průměrná latence",value:fmtLat(s.system_latency_ms),sub:(s.system_latency_n||0)+" zdroj"+(s.system_latency_n===1?"":"ů")};
  if(s.metric==="avg_latency") return {label:"Průměrná latence",value:fmtLat(s.avg_latency_ms),sub:"za "+s.sla_window_days+" dní"};
  return {label:"Latence",value:fmtLat(s.latency_ms),sub:s.metric_sub||"kontrola zdraví"};
}
function metricTile(label,value,sub){
  return `<div class="rounded-lg border border-slate-200 bg-white p-3"><p class="text-xs uppercase tracking-wide text-slate-400">${esc(label)}</p>`+
    `<p class="text-lg font-semibold mt-0.5">${esc(value)}</p><p class="text-xs text-slate-400">${esc(sub)}</p></div>`;
}
// One compact list row per service: icon + name + state + latency; history & metric tiles behind a disclosure.
function friendlyDetail(text){
  const t=String(text||"");
  if(/served=|lane_state=|cursor_json|--resume|[a-z_]+=(True|False)/.test(t)) return "";
  return t.replace(/All checks OK/g,"Vše v pořádku").replace(/(\d+\/\d+) bridges running/g,"$1 most běží").replace(/no data yet/g,"Zatím bez dat");
}
function gatewayRestartBtn(profile, lane, label){
  const tip=label||"Restartovat Hermes gateway";
  const dis=ROLE==="viewer"?" disabled aria-disabled=\"true\"":"";
  const btn=`<button type="button" class="agent-act inline-flex align-middle p-1 rounded text-slate-400 hover:text-sky-600 hover:bg-slate-100" data-act="restart_gateway" data-name="Hermes" data-profile="${esc(profile||"")}" data-lane="${esc(lane||"")}" title="${esc(tip)}" aria-label="${esc(tip)}"${dis}><svg viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6"/></svg></button>`;
  return ROLE==="viewer"?`<span class="viewer-lock" title="${esc(VIEWER_TIP)}">${btn}</span>`:btn;
}
function serviceItem(s, root=null){
  const st=STATE[s.state]||STATE.nodata, m=svcMetric(s), dk="svc:"+s.name;
  const note=(s.stale?`Poslední data před ${fmtDuration(s.data_age)} (${fmtTime(s.last_ts)}) – hodnoty nejsou aktuální. `:"")+friendlyDetail(s.detail);
  const gw=s.restart_gateway?gatewayRestartBtn(s.gateway_profile,s.name,"Restartovat Hermes gateway (celá multiplex)"):"";
  const spark=sparklineSvg(s.latency_sparkline);
  const html=`<div class="svc-row"><span class="svc-ico ${st[2]}" aria-hidden="true">${SVC_ICON[s.state]||"–"}</span>`+
      `<span class="svc-nm">${esc(serviceDisplayName(s.name))}</span>`+
      `<span class="svc-st ${st[2]}">${esc(st[1])}</span>`+
      `<span class="svc-lat" title="${esc(m.label+" · "+m.sub)}">${esc(m.value)}${spark?` ${spark}`:""}</span>${gw}</div>`+
    (note?`<p class="svc-note">${esc(note)}</p>`:"")+(s.detail&&!friendlyDetail(s.detail)?detailsBlock(s.detail,dk+":tech"):"")+
    `<details class="pod svc-more" data-key="${esc(dk)}"${OPEN_DETAILS.has(dk)?" open":""}><summary>Historie a metriky</summary>`+
      `<div class="metric-grid mb-2">${metricTile("Doba běhu",fmtDuration(s.uptime_seconds),"od první kontroly nebo posledního výpadku")}`+
      `${metricTile("Dostupnost",s.sla!=null?s.sla.toFixed(2)+" %":"–","za "+s.sla_window_days+" dní ("+(s.sla_samples||0)+" vzorků)")}`+
      `${metricTile(m.label,m.value,m.sub)}</div>`+
      renderRows(root, s.rows||[], s.row_details===true)+
      timelineHtml(s.timeline, s.timeline_days)+
      incidentsHtml(s.incidents)+
    `</details>`;
  return {key:s.name, cls:"svc-item", attrs:{id:s.anchor||null}, html};
}
function idealServices(s){
  return s.state==="operational"&&(s.sla==null||Number(s.sla)>=99);
}
function renderServices(list){
  const root=document.getElementById("services"); if(!root) return;
  root.hidden=!list.length; if(!list.length) return;
  const problem=list.some(s=>!idealServices(s));
  autoCollapseSection(root,"services",1,!problem);
  const bad=list.filter(s=>s.state==="outage").length, stale=list.filter(s=>s.state==="stale").length;
  const pend=list.filter(s=>s.state==="pending").length;
  const ok=list.filter(s=>s.state==="operational").length;
  const look=bad?STATE.outage:pend?STATE.pending:stale?STATE.stale:ok?STATE.operational:STATE.nodata;
  q(root,".svc-head").className="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 cursor-pointer "+look[3];
  q(root,".svc-dot").className="svc-dot h-3 w-3 rounded-full shrink-0 "+look[0];
  const cnt=q(root,".agents-count"); cnt.className="agents-count ml-auto text-sm font-medium "+look[2];
  cnt.textContent=`${ok}/${list.length} v provozu`;
  const ul=q(root,".svc-list");
  const focus=list.filter(s=>!idealServices(s)), ideal=list.filter(s=>idealServices(s));
  const rows=(focus.length?focus:list).map(s=>serviceItem(s));
  if(ideal.length&&focus.length){
    rows.push({key:"ideal-wrap",cls:"svc-ideal-wrap",html:
      `<details class="quota-edge-details"><summary>+ ${ideal.length} ${plural(ideal.length,"služba","služby","služeb")} nad 99 %</summary><ul class="svc-list" role="list">${ideal.map(s=>`<li class="svc-item" id="${esc(s.anchor||"")}">${serviceItem(s).html}</li>`).join("")}</ul></details>`});
  }
  patchRows(ul, rows, "li");
}
function renderRows(root, rows, details=false){
  // Per-check table inside a service's disclosure (HTML string; root kept for API compatibility).
  if(!rows.length) return "";
  return `<div class="svc-rows-wrap rounded-lg border border-slate-200 bg-white overflow-x-auto mb-2"><table class="w-full text-sm"><thead>`+
    `<tr class="text-xs uppercase tracking-wide text-slate-400 border-b border-slate-200"><th class="text-left font-medium px-2 py-2">Kontrola</th>`+
    `<th class="rows-value-label text-left font-medium px-2 py-2">${details?"Detail":"Adresa"}</th><th class="text-left font-medium px-2 py-2">Latence</th>`+
    `<th class="text-left font-medium px-2 py-2">Běh</th><th class="text-left font-medium px-2 py-2">Stav</th></tr></thead><tbody class="svc-rows">`+
  rows.map(r=>{
    const st=STATE[r.state]||STATE.nodata;
    const addr=r.url?r.url.replace(/^https?:\/\//,"").replace(/\/$/,""):"";
    const staleTip=r.stale?`zastaralá data: poslední před ${fmtDuration(r.data_age)} · `:"";
    const sla=r.sla!=null?` · ${r.sla.toFixed(2)} % / ${r.sla_samples||0} vzorků`:"";
    return `<tr class="border-b border-slate-100 last:border-0">`+
      `<td class="px-2 py-1.5 font-medium text-slate-700 whitespace-nowrap">${esc(r.name)}</td>`+
      `<td class="px-2 py-1.5"><span class="text-xs text-slate-500 ${details?'break-words':'font-mono whitespace-nowrap'}">${esc(details?(r.detail||''):addr)}</span></td>`+
      `<td class="px-2 py-1.5 text-slate-600 text-xs whitespace-nowrap">${fmtLat(r.latency_ms)}</td>`+
      `<td class="px-2 py-1.5 text-slate-600 text-xs whitespace-nowrap" title="čas od posledního skutečného výpadku${esc(sla)}">${fmtDuration(r.uptime_seconds)}</td>`+
      `<td class="px-2 py-1.5" title="${esc(staleTip)}${esc(r.detail||"")}${r.last_ts?" · "+esc(fmtTime(r.last_ts)):""}"><span class="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium ${st[2]}"><span class="h-2 w-2 rounded-full ${st[0]} shrink-0" aria-hidden="true"></span>${st[1]}</span></td>`+
    `</tr>`;}).join("")+`</tbody></table></div>`;
}
function quotaStateClass(state){
  const s=String(state||"").toUpperCase();
  if(s==="OK") return "ok";
  if(s==="STALE"||s==="ZASTARALÉ") return "stale";
  return "unavail";
}
function gaugeMetrics(b){
  const used=Number(b.percent);
  const state=String(b.state||"").toUpperCase();
  const remRaw=b.remaining;
  const remaining=(remRaw==null||remRaw==="")?(isFinite(used)?Math.max(0,Math.min(100,100-used)):null):Number(remRaw);
  const unavail=state==="UNAVAILABLE"||state==="NEDOSTUPNÉ"||state==="N/A"||remaining==null||!isFinite(used);
  const remShow=unavail?0:Math.max(0,Math.min(100,remaining));
  const fillCls=unavail?"bg-slate-300":(used>=90?"bg-rose-500":used>=70?"bg-amber-500":"bg-emerald-500");
  const pctTxt=unavail?"neznámé":`${Number(Number(remaining).toFixed(1))} % zbývá`;
  const usedTxt=unavail?"neznámé":`${Number(used.toFixed(1))} % využito`;
  const reset=b.reset_label?String(b.reset_label):(String(b.title||"").match(/reset\s+([^·|/]+)/i)||[])[1];
  const resetLabel=reset?String(reset).trim():"";
  const resetAt=Number(b.reset_at)>0?Number(b.reset_at):null;
  const resetTxt=reset?`reset ${resetLabel}${resetAt?" · "+untilTxt(resetAt):""}`:"reset —";
  const fcTxt=(unavail||used>=100)?"":fcText(b.forecast);
  const tip=[b.title||"", usedTxt, pctTxt, resetTxt, fcTxt, state?`stav ${state}`:"", b.freshness||""].filter(Boolean).join(" · ");
  const aria=unavail
    ?`${b.label||"kvóta"}: údaj není dostupný${state?`, ${state}`:""}`
    :`${b.label||"kvóta"}: zbývá ${remaining} procent, využito ${used} procent${state?`, stav ${state}`:""}`;
  return {used, state, remaining, unavail, remShow, fillCls, pctTxt, resetTxt, resetLabel, resetAt, tip, aria};
}
function placeTip(btn, tip){
  const r=btn.getBoundingClientRect();
  const pad=8; const tw=Math.min(352, window.innerWidth-2*pad);
  let left=Math.min(Math.max(pad, r.left), window.innerWidth-tw-pad);
  let top=r.bottom+6;
  tip.style.width=tw+"px";
  tip.style.left=left+"px";
  tip.style.top=top+"px";
  tip.style.position="fixed";
  requestAnimationFrame(()=>{
    const tr=tip.getBoundingClientRect();
    if(tr.bottom>window.innerHeight-pad){
      tip.style.top=Math.max(pad, r.top-tr.height-6)+"px";
    }
    if(tr.right>window.innerWidth-pad){
      tip.style.left=Math.max(pad, window.innerWidth-tr.width-pad)+"px";
    }
  });
}
function closeQuotaTips(except){
  document.querySelectorAll(".quota-tip.open").forEach(t=>{
    if(except && t===except) return;
    t.classList.remove("open");
    const btn=document.querySelector(`[aria-describedby="${t.id}"]`);
    if(btn) btn.setAttribute("aria-expanded","false");
  });
}
function renderAgentGauge(b){
  const m=gaugeMetrics(b);
  const id="qtip-"+TIP_NS+"-"+(++tipSeq);
  const short=m.unavail?"—":fmtPct(Math.round(m.remShow));
  return `<span class="quota-wrap">`+
    `<button type="button" class="quota-gauge" aria-expanded="false" aria-describedby="${id}" title="${esc(m.tip)}" data-quota-tip>`+
      `<span class="quota-name">${esc(b.label||"")}</span>`+
      `<span class="quota-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${m.unavail?0:Math.round(m.remShow)}" aria-valuetext="${esc(m.aria)}" aria-label="${esc(m.aria)}"><span class="quota-fill ${m.fillCls}" style="width:${m.remShow}%"></span></span>`+
      `<span class="sr-only">${esc(m.aria)}</span>`+
      `<span aria-hidden="true" class="text-xs text-slate-500 font-semibold tabular-nums">${esc(short)}</span>`+
      (m.resetAt&&!m.unavail?`<span aria-hidden="true" class="quota-until" data-reset-at="${m.resetAt}" data-short="1">↻ ${esc(fmtShort(m.resetAt-nowSec()))}</span>`:"")+
    `</button>`+
    `<span id="${id}" role="tooltip" class="quota-tip">${esc(m.tip)}</span>`+
  `</span>`;
}
function renderQuotaBar(b){
  const m=gaugeMetrics(b);
  return `<div class="quota-row" title="${esc(m.tip)}">`+
    `<span class="quota-name">${esc(b.label||"")}</span>`+
    `<span class="quota-track" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${m.unavail?0:Math.round(m.remShow)}" aria-valuetext="${esc(m.aria)}" aria-label="${esc(m.aria)}"><span class="quota-fill ${m.fillCls}" style="width:${m.remShow}%"></span></span>`+
    `<span class="quota-pct">${esc(m.pctTxt)}</span>`+
    (m.resetAt?`<span class="quota-reset" data-reset-at="${m.resetAt}" data-reset-label="${esc(m.resetLabel)}">${esc(m.resetTxt)}</span>`
               :`<span class="quota-reset">${esc(m.resetTxt)}</span>`)+
    (m.state?`<span class="quota-state ${quotaStateClass(m.state)}">${esc(m.state)}</span>`:"")+
  `</div>`;
}
function renderCell(cell, {compact=false}={}){
  if(!cell) return "–";
  const tones={ok:"text-emerald-600",warning:"text-amber-600",error:"text-rose-600",muted:"text-slate-400"};
  const bars=cell.bars||[];
  if(bars.length){
    // Persistent agents: exactly one simple gauge per column (5h / Týden).
    const shown=compact?bars.slice(0,1):bars;
    if(compact){
      return `<div class="quota-stack">${shown.map(renderAgentGauge).join("")}</div>`;
    }
    return `<div class="quota-stack" title="${esc(cell.title||"")}">${shown.map(renderQuotaBar).join("")}</div>`;
  }
  return `<span title="${esc(cell.title||"")}" class="${tones[cell.tone]||''} whitespace-nowrap text-xs">${esc(cell.text||"–")}</span>`;
}
// ---- Incremental rendering: keyed rows (data-key="r:…") + per-row HTML string diff ----
// A row's innerHTML is replaced only when its rendered string changed (countdown text excluded, it ticks
// on its own); focus, open quota tooltips and open <details> (OPEN_DETAILS) survive the 15 s poll.
const LAST_SIG={};
function sectionChanged(k,v){ const s=JSON.stringify(v===undefined?null:v); if(LAST_SIG[k]===s) return false; LAST_SIG[k]=s; return true; }
function cssEsc(s){ return (window.CSS&&CSS.escape)?CSS.escape(String(s)):String(s).replace(/["\\\[\]#.:]/g,"\\$&"); }
function hashStr(s){ let h=5381; s=String(s); for(let i=0;i<s.length;i++) h=((h<<5)+h+s.charCodeAt(i))|0; return (h>>>0).toString(36); }
function normHtml(h){ return String(h).replace(/(data-reset-at="[^"]*"[^>]*>)[^<]*/g,"$1"); }
function focusSel(a){
  const d=a.dataset||{};
  for(const k of ["act","copy","qtab","qfilter","acct","attn"]) if(d[k]!=null) return `[data-${k}="${cssEsc(d[k])}"]`;
  if(a.id) return "#"+cssEsc(a.id);
  if(a.tagName==="SUMMARY") return "summary";
  const href=a.getAttribute&&a.getAttribute("href"); if(href) return `a[href="${cssEsc(href)}"]`;
  const c=String(a.className||"").split(/\s+/).filter(Boolean)[0];
  return a.tagName.toLowerCase()+(c?"."+cssEsc(c):"");
}
function saveUi(scope){
  const f={tips:[...document.querySelectorAll(".quota-tip.open")].map(t=>t.id)}, a=document.activeElement;
  if(a&&a!==document.body&&scope.contains(a)){
    const det=a.closest("details[data-key]"), row=a.closest('[data-key^="r:"]');
    f.a=a; f.sel=focusSel(a);
    f.box=det&&scope.contains(det)?`details[data-key="${cssEsc(det.dataset.key)}"]`:row&&scope.contains(row)?`[data-key="${cssEsc(row.dataset.key)}"]`:null;
  }
  return f;
}
function restoreUi(scope,f){
  if(f.a&&document.activeElement!==f.a){
    let el=f.a.isConnected?f.a:null;
    if(!el){ const box=f.box?scope.querySelector(f.box):scope; el=box&&f.sel?box.querySelector(f.sel):null; }
    if(el) try{ el.focus({preventScroll:true}); }catch(_){}
  }
  f.tips.forEach(id=>{
    const t=document.getElementById(id); if(!t||t.classList.contains("open")) return;
    const b=document.querySelector(`[aria-describedby="${cssEsc(id)}"]`); if(!b) return;
    t.classList.add("open"); b.setAttribute("aria-expanded","true"); placeTip(b,t);
  });
}
function setHTML(el,html){
  if(!el) return false;
  const n=normHtml(html); if(el._h===n) return false;
  const f=saveUi(el); el.innerHTML=html; el._h=n; restoreUi(el,f); return true;
}
function patchRows(parent,rows,tag){
  // rows: [{key, html, cls, attrs}] → one element per key, reordered in place, innerHTML only when changed.
  if(!parent) return;
  const f=saveUi(parent), old=new Map(), seen=new Set();
  [...parent.children].forEach(c=>{ const k=c.getAttribute("data-key"); if(k&&k.startsWith("r:")&&!old.has(k)) old.set(k,c); else c.remove(); });
  let prev=null;
  rows.forEach(r=>{
    let k="r:"+r.key; while(seen.has(k)) k+="~"; seen.add(k);
    let el=old.get(k);
    if(el) old.delete(k); else { el=document.createElement(tag||"div"); el.setAttribute("data-key",k); }
    const cls=r.cls||""; if(el.className!==cls) el.className=cls;
    Object.entries(r.attrs||{}).forEach(([n,v])=>{ if(v==null){ if(el.hasAttribute(n)) el.removeAttribute(n); } else if(el.getAttribute(n)!==String(v)) el.setAttribute(n,String(v)); });
    const n=normHtml(r.html); if(el._h!==n){ el.innerHTML=r.html; el._h=n; }
    const want=prev?prev.nextSibling:parent.firstChild;
    if(el!==want) parent.insertBefore(el,want);
    prev=el;
  });
  old.forEach(el=>el.remove());
  restoreUi(parent,f);
}
// ---- P1: account chips, quota cards, details disclosure ----
let ACCTS={};                 // "table|row" → provider row (one account = one card)
const OPEN_DETAILS=new Set(); // <details data-key> the user opened; survives the 15 s re-render
const QUOTA_STALE_S=Math.min(3*15,1800); /* 3× default poll seconds; cap 30 min */
const ISO_RE=/\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?/g;
function fmtIsoText(t){
  return String(t==null?"":t).replace(ISO_RE,m=>{
    const d=new Date(m.replace(/(\.\d{3})\d+/,"$1"));
    return isNaN(d)?m:d.toLocaleString(LOCALE,{day:"numeric",month:"numeric",year:"numeric",hour:"2-digit",minute:"2-digit"});
  });
}
function detailsBlock(text,key){
  if(ROLE!=="admin") return "";
  const parts=fmtIsoText(text).split(/\s+·\s+/).map(s=>s.trim()).filter(Boolean);
  return `<details class="pod" data-key="${esc(key)}"${OPEN_DETAILS.has(key)?" open":""}><summary>Technické detaily</summary>`+
    `<ul class="pod-body">${parts.map(p=>`<li>${esc(p)}</li>`).join("")}</ul></details>`;
}
document.addEventListener("toggle",e=>{
  const d=e.target; if(!d||d.tagName!=="DETAILS"||!d.dataset||!d.dataset.key) return;
  if(d.open) OPEN_DETAILS.add(d.dataset.key); else OPEN_DETAILS.delete(d.dataset.key);
},true);
function allBars(row){
  const out=[]; Object.values((row&&row.cells)||{}).forEach(c=>((c&&c.bars)||[]).forEach(b=>out.push({b,c}))); return out;
}
function isUnavail(b){
  const s=String(b.state||"").toUpperCase();
  return s==="UNAVAILABLE"||s==="NEDOSTUPNÉ"||s==="N/A"||b.percent==null||!isFinite(Number(b.percent));
}
function fmtPct(v){ return Number(Number(v).toFixed(1)).toLocaleString(LOCALE)+" %"; }
function winType(b,cell){
  const l=String(b.label||"").toLowerCase();
  if(/\b5\s*h|5 hr|session/.test(l)) return "5h";
  if(/week|týd|\b7\s*d\b|weekly/.test(l)) return "týden";
  if(/bonus|kredit|credit|trial/.test(l)) return "kredit";
  if(!(Number(b.reset_at)>0)&&/kč|czk|usd|eur|\$|€/i.test(String((cell&&cell.text)||""))) return "kredit";
  if(/month|měs|included|\bapi\b|\bmin\b/.test(l)) return "měsíc";
  const s=Number(b.reset_at)>0?Number(b.reset_at)-nowSec():null;
  if(s!=null) return s>8*86400?"měsíc":s>6*3600?"týden":"5h";
  return "limit";
}
function sameAsType(label,typ){
  const l=String(label).trim().toLowerCase();
  return l===typ||(typ==="týden"&&/^(7d|week|weekly|týden)$/.test(l))||(typ==="5h"&&/^(5h|5 h)$/.test(l));
}
function worstWindow(row){
  let w=null;
  allBars(row).forEach(x=>{ if(isUnavail(x.b)) return; if(!w||Number(x.b.percent)>Number(w.b.percent)) w=x; });
  return w;
}
function renderAccountChip(a){
  const acc=a.quota_account||null;
  const row=acc?ACCTS[acc.table+"|"+acc.row]:null;
  const src=row||(allBars(a).length?a:null);
  if(!src) return "";
  const w=worstWindow(src), name=acc?acc.name:"kvóta";
  const used=w?Number(w.b.percent):null;
  const tone=used==null?"":used>=90?" err":used>=70?" warn":"";
  const lab=w?czLabel(w.b.label||winType(w.b,w.c)):"";
  const users=(acc&&acc.shared_with)||[];
  const shared=users.length>1?"Sdílený účet s: "+users.join(", "):(acc?"Účet používá jen tento agent":"");
  const lines=allBars(src).map(x=>`${x.b.label||winType(x.b,x.c)}: ${isUnavail(x.b)?"neznámé":"využito "+fmtPct(x.b.percent)}${x.b.reset_label?" · reset "+x.b.reset_label:""}`);
  const tip=[name,...lines,shared,acc?"Kliknutím přejdete na účet v sekci kvót.":""].filter(Boolean).join("\n");
  const resetAt=w&&Number(w.b.reset_at)>0?Number(w.b.reset_at):null;
  const aria=`${name}: nejvytíženější okno ${lab||"neznámé"}, využito ${used==null?"neznámé":fmtPct(used)}. ${shared}`;
  const inner=`<span class="acct-name">${esc(name.replace(/ · agentops$/, ""))}</span>`+
    `<span class="acct-win">${used==null?"bez dat":esc(fmtPct(used))}</span><span aria-hidden="true">→</span>`;
  return acc
    ?`<a class="acct-chip${tone}" href="#${esc(acc.anchor)}" data-acct="${esc(acc.anchor)}" title="${esc(tip)}" aria-label="${esc(aria)}">${inner}</a>`
    :`<span class="acct-chip${tone}" title="${esc(tip)}" aria-label="${esc(aria)}">${inner}</span>`;
}
function freshness(r){
  const bars=allBars(r).map(x=>x.b);
  const st=bars.map(b=>String(b.state||"").toUpperCase());
  const status=String(r.status||"");
  const reason=status&&!/^(ok|aktuální záznam)$/i.test(status)?status:"";
  if(r.alive===false||!bars.length||bars.every(isUnavail))
    return {cls:"unavail",txt:"NEDOSTUPNÉ",reason:reason||"poskytovatel nevrátil data"};
  if(st.some(s=>s==="STALE"||s==="ZASTARALÉ")||(r.age!=null&&r.age>QUOTA_STALE_S))
    return {cls:"stale",txt:"ZASTARALÉ",reason:r.age!=null?"data před "+fmtDuration(r.age):"plugin hlásí zastaralá data"};
  return {cls:"ok",txt:r.age==null?"aktuální":(r.age<60?"před chvílí":"před "+fmtDuration(r.age)),reason:""};
}
function formatLocalDate(ts){
  const opts={timeZone:"Europe/Prague"}, d=new Date(Number(ts)*1000), today=new Date(nowSec()*1000);
  const date=d.toLocaleDateString(LOCALE,opts), same=date===today.toLocaleDateString(LOCALE,opts);
  const hm=d.toLocaleTimeString(LOCALE,{...opts,hour:"2-digit",minute:"2-digit"});
  return same?"dnes "+hm:d.toLocaleDateString(LOCALE,{...opts,weekday:"short",day:"numeric",month:"numeric",...(d.getFullYear()!==today.getFullYear()?{year:"numeric"}:{})}).replace(",", "")+" "+hm;
}
function localWhen(ts){
  return formatLocalDate(ts);
}
function czLabel(s){
  return String(s||"").replace(/\bWeekend\b/gi,"víkend").replace(/weekly|week|\b7d\b/gi,"týden").replace(/month/gi,"měsíc").replace(/Included/gi,"v ceně").replace(/Actions min/gi,"Minuty sestavení").replace(/5h/g,"5 h").replace(/GCP Bonus/gi,"Zkušební kredit GCP").replace(/Free Trial/gi,"Zkušební kredit").replace(/\bAPI\b/g,"API");
}
function renderWindow(x){
  const b=x.b, m=gaugeMetrics(b), f=b.forecast||{};
  const warnFc=!!(f.will_exhaust_before_reset&&f.actionable&&f.exhaust_at);
  const tone=m.unavail?"info":m.used>=100?"bad":warnFc||m.used>=90?"warn":"ok";
  const expiry=b.meta&&b.meta.expires_at;
  const reset=m.unavail?"":m.resetAt?localWhen(m.resetAt):expiry?new Date(expiry).toLocaleDateString(LOCALE,{day:"numeric",month:"numeric",year:"numeric"}):fmtIsoText(b.reset_label||"");
  const verdict=m.unavail?"Údaj není dostupný":m.used>=100?"Vyčerpáno"+(reset?" – obnova "+reset:""):
    warnFc&&f.exhaust_at?"Dojde v "+localWhen(f.exhaust_at).replace(/ (\d{2}:\d{2})$/, " kolem $1"):
    f.projected_at_reset!=null?"Vystačí – zbude ~"+fmtPct(Math.max(0,100-Number(f.projected_at_reset))):"Předpověď zatím není dostupná";
  return `<div class="limit-row ${tone}"><div class="limit-ring" role="img" aria-label="${esc(m.aria)}" style="--remaining:${m.remShow}%"><span>${m.unavail?"–":esc(fmtPct(Math.round(m.remShow)))}</span></div>`+
    `<div class="limit-copy"><b>${esc(czLabel(b.label||winType(b,x.c)))}</b><p class="limit-reset">${reset?"↻ "+esc(reset):m.unavail?"Obnova není dostupná":"Obnova není určena"}</p><p class="verdict ${tone}">${esc(verdict)}</p></div></div>`;
}
function creditMeta(wins){
  const m=Object.assign({},...wins.map(x=>x.b.meta||{}));
  if(m.spent_usd==null) return "";
  const num=v=>Number(v).toLocaleString(LOCALE,{maximumFractionDigits:1});
  const expiry=typeof m.expires_at==="number"?m.expires_at:Date.parse(m.expires_at)/1000;
  const remainingUsd=m.remaining_usd!=null?Number(m.remaining_usd):m.initial_usd!=null?Math.max(0,Number(m.initial_usd)-Number(m.spent_usd)):null;
  const remainingCzk=m.remaining_czk!=null?m.remaining_czk:m.currency==="CZK"?m.remaining_credit:null;
  const days=expiry>nowSec()?Math.ceil((expiry-nowSec())/86400):null;
  const target=days&&remainingUsd!=null?remainingUsd/days:null;
  return `<div class="credit-meta">`+
    (remainingCzk!=null?`<p class="credit-remaining">zbývá ≈ <b>${esc(Math.round(remainingCzk).toLocaleString(LOCALE))} Kč</b></p>`:"")+
    `<p>utraceno ≈ ${esc(num(m.spent_usd))} USD (odhad)</p>`+
    `<p class="credit-pace">dnes ${m.today_usd!=null?esc(num(m.today_usd))+" USD":"bez údaje"} · cíl ≤ ${target!=null?esc(num(target))+" USD/den":"bez údaje"}</p>`+
    (expiry?`<p>Platnost do ${esc(new Date(expiry*1000).toLocaleDateString(LOCALE,{timeZone:"Europe/Prague",day:"numeric",month:"numeric",year:"numeric"}))}</p>`:"")+`</div>`;
}
function plural(n,one,few,many){ return n===1?one:(n>=2&&n<=4)?few:many; }
function isEdgeQuota(r){
  const n=String(r.name||""), wins=allBars(r);
  if(/Vertex|Fable|Bonus|kredit|GCP/i.test(n)) return true;
  const top=wins.filter(x=>!x.b.parent);
  return top.length>0&&top.every(x=>x.b.meta&&x.b.meta.spent_usd!=null||/bonus|kredit|credit/i.test(String(x.b.label||"")));
}
function renderQuotaCard(r,table){
  const f=freshness(r), wins=allBars(r);
  const primary=wins.filter(x=>!x.b.parent&&!(x.b.meta&&x.b.meta.spent_usd!=null)&&!/bonus|kredit|credit/i.test(String(x.b.label||"")));
  const edgeWins=wins.filter(x=>!x.b.parent&&!primary.includes(x));
  const exh=wins.filter(x=>!x.b.parent&&!isUnavail(x.b)&&Number(x.b.percent)>=100);
  const risk=wins.some(x=>{const f=x.b.forecast;return !x.b.parent&&f&&f.will_exhaust_before_reset&&f.actionable;});
  const plan=(String(r.status_detail||"").match(/(?:^| · )plán ([^·]+)/i)||[])[1]||r.label;
  const status=exh.length?"Vyčerpáno":risk?"Dojde dřív":f.cls!=="ok"?f.txt:"V pořádku";
  const users=r.used_by||[];
  const tones={ok:"text-emerald-600",warning:"text-amber-600",error:"text-rose-600",muted:"text-slate-400"};
  const textOnly=Object.values(r.cells||{}).filter(c=>c&&!(c.bars&&c.bars.length)&&c.text);
  const acts=renderActions(r,table,{lock:false});
  tipSeq=0; TIP_NS=hashStr("q:"+(r.anchor||r.id||r.name));
  const shortWin=primary.find(x=>/5\s*h|5h/i.test(String(x.b.label||"")))||primary[0];
  const longWin=primary.filter(x=>x!==shortWin).slice(-1)[0]||primary[1];
  const winHtml=(shortWin||longWin)
    ?`<div class="provider-quota-windows">${shortWin?renderWindow(shortWin):`<div class="bar empty">–</div>`}${longWin?renderWindow(longWin):`<div class="bar empty">–</div>`}</div>`
    :`<div class="qc-wins">${wins.filter(x=>!x.b.parent).map(x=>renderWindow(x)).join("")}</div>`;
  return {key:r.anchor||r.id||r.name, cls:"quota-card provider-quota-row"+(exh.length?" exhausted":""), attrs:{id:r.anchor||null,tabindex:"-1"}, html:
    `<div class="qc-head"><div class="provider-avatar ${esc(r.vendor||"other")}" aria-hidden="true">${providerMark(r.vendor,r.name)}</div><div class="provider-name"><span class="qc-name">${esc(/Vertex/i.test(r.name)?"Vertex AI · kredit 300 USD":czLabel(r.name))}</span><span class="plan-label">${esc(/Vertex/i.test(r.name)?"Zkušební kredit":czLabel(plan)||"Účet poskytovatele")}</span></div>`+
    `<span class="provider-status ${exh.length?"bad":risk?"warn":f.cls==="ok"?"ok":"info"}" title="${esc(risk?"Při současném tempu dojde před obnovou":f.reason)}">${esc(status)}</span></div>`+
    (exh.length?`<p class="qc-exh">⚠ vyčerpáno: ${esc(exh.map(x=>czLabel(x.b.label||winType(x.b,x.c))).join(", "))}</p>`:"")+
    `<p class="qc-users">${users.length?esc(plural(users.length,"používá: ","používají: ","používají: ")+users.join(", ")):"nepřiřazeno žádnému agentovi"}</p>`+
    `<p class="quota-legend">zbývá · ↻ obnova</p>${winHtml}`+
    wins.filter(y=>y.b.parent).map(y=>`<p class="sub-limit">z toho ${esc(czLabel(y.b.label))} ${esc(fmtPct(y.b.percent))}${y.b.cap!=null?" · strop "+esc(fmtPct(y.b.cap)):""}</p>`).join("")+
    creditMeta(wins)+
    textOnly.filter(c=>!creditMeta(wins)).map(c=>`<div class="text-xs ${tones[c.tone]||""}">${esc(czLabel(c.text))}</div>`).join("")+
    (edgeWins.length?`<details class="quota-edge-details"><summary>+ další</summary>${edgeWins.map(x=>renderWindow(x)).join("")}</details>`:"")+
    (acts?`<div class="qc-actions">${acts}</div>`:"")+
    (r.status_detail?detailsBlock(r.status_detail,"q:"+(r.anchor||r.id||r.name)):"")};
}
function reserveExpiryShort(iso){
  if(!iso) return "";
  const t=Date.parse(iso); if(!Number.isFinite(t)) return String(iso);
  return new Date(t).toLocaleDateString(LOCALE,{timeZone:"Europe/Prague",day:"numeric",month:"numeric"});
}
function formatReserveBit(r){
  if(!r||!r.provider) return "";
  const exp=reserveExpiryShort(r.expires_at);
  if(r.kind==="credit"){
    const amt=r.remaining_usd!=null?Number(r.remaining_usd).toLocaleString(LOCALE,{maximumFractionDigits:0}):"?";
    const money=(r.estimate?"~":"")+amt+" $";
    const who=/api|kredit|credit/i.test(String(r.label||r.provider))?"Claude API":czLabel(r.label||r.provider);
    return who+": "+money+(exp?" (do "+exp+")":"");
  }
  const n=Number(r.count); const count=Number.isFinite(n)?n:0;
  if(r.actionable_by==="owner"){
    return czLabel(r.provider||r.label)+": reset "+count+"×"+(exp?" (propadne "+exp+")":"")+" (klikni v claude.ai)";
  }
  return czLabel(r.provider||r.label)+": "+count+" "+plural(count,"reset","resety","resetů")+(exp?" (propadnou "+exp+")":"");
}
function formatReservesLine(list){
  return (list||[]).map(formatReserveBit).filter(Boolean).join(" · ");
}
function renderQuotaReserves(root,reserves){
  const el=q(root,".quota-reserves"); if(!el) return;
  const line=formatReservesLine(reserves);
  el.hidden=!line;
  el.textContent=line?("Rezervy · "+line):"";
}
function renderQuotaSection(root,t,reserves){
  const rows=t.rows||[];
  const main=rows.filter(r=>!isEdgeQuota(r)), edge=rows.filter(r=>isEdgeQuota(r));
  const exh=rows.filter(r=>allBars(r).some(x=>!isUnavail(x.b)&&Number(x.b.percent)>=100)).length;
  const bad=t.up===false||!!t.error;
  const head=q(root,".svc-head"), dot=q(root,".svc-dot"), cnt=q(root,".agents-count");
  const look=bad?STATE.outage:t.stale?STATE.stale:exh?["bg-amber-400","","text-amber-600","bg-amber-50 border-amber-200"]:STATE.operational;
  head.className="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 cursor-pointer "+look[3];
  dot.className="svc-dot h-3 w-3 rounded-full shrink-0 "+look[0];
  cnt.className="agents-count ml-auto text-sm font-medium "+look[2];
  cnt.textContent=`${rows.length} ${plural(rows.length,"účet","účty","účtů")}`+(exh?` · ${exh} ${plural(exh,"vyčerpaný","vyčerpané","vyčerpaných")}`:"")+(t.stale?" · aktualizuji…":"");
  if(reserves!==undefined) renderQuotaReserves(root,reserves);
  const cards=(main.length?main:rows).map(r=>renderQuotaCard(r,root.dataset.svc));
  if(edge.length&&main.length){
    const bits=edge.map(r=>{
      const w=allBars(r).filter(x=>!x.b.parent)[0];
      const rem=w&&!isUnavail(w.b)?fmtPct(Math.max(0,100-Number(w.b.percent||0))):"–";
      return `${czLabel(r.name)} ${rem}`;
    });
    cards.push({key:"edge",cls:"quota-edge-wrap",html:`<details class="quota-edge-details"><summary>+ další · ${esc(bits.join(" · "))}</summary><ul class="quota-cards edge-list" role="list">${edge.map(r=>`<li class="quota-card provider-quota-row">${renderQuotaCard(r,root.dataset.svc).html}</li>`).join("")}</ul></details>`});
  }
  patchRows(q(root,".quota-cards"), rows.length?cards
    :[{key:"empty",cls:"text-sm text-slate-400",html:esc(t.error||"Žádné účty.")}], "li");
  const note=q(root,".qc-note"), txt=[t.error,t.note].filter(Boolean).join(" ");
  note.hidden=!txt; q(note,".agents-note").textContent=txt;
}
document.addEventListener("click",e=>{
  const a=e.target.closest("a[data-acct]"); if(!a) return;
  const el=document.getElementById(a.dataset.acct); if(!el) return;
  e.preventDefault();
  const sec=el.closest("section"); if(sec&&sec.dataset.collapsed==="1") setCollapsed(sec,false,true);
  const reduce=window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  el.scrollIntoView({behavior:reduce?"auto":"smooth",block:"center"});
  el.classList.add("flash"); try{ el.focus({preventScroll:true}); }catch(_){}
  setTimeout(()=>{ const n=document.getElementById(a.dataset.acct); if(n) n.classList.remove("flash"); },2200);
  try{ history.replaceState(null,"","#"+a.dataset.acct); }catch(_){}
});
function cellFor(agent, col){
  const cells=agent.cells||{};
  if(cells[col.id]) return cells[col.id];
  for(const id of (col.aliases||[])){ if(cells[id]) return cells[id]; }
  return null;
}
function renderColumns(root,columns,quotaCol=false){
  const head=q(root,"thead tr");
  const titles=columns.map(c=>c.title).concat(quotaCol?["Kvóta"]:[]);
  const sig=JSON.stringify(titles); if(head.dataset.cols===sig) return; head.dataset.cols=sig;
  head.querySelectorAll(".plugin-column").forEach(n=>n.remove());
  titles.forEach(t=>{const th=document.createElement("th");th.className="plugin-column text-left font-medium px-2 py-2";th.textContent=t;head.insertBefore(th,head.lastElementChild);});
}
function renderActions(a,table,{lock=true}={}){
  const stopped=a.status==="Stopped (manual)"||a.status==="Zastaveno (ručně)";
  let defs;
  if(a.plugin){ defs=a.row_actions||[]; }
  else if(a.actions===false){
    defs=a.gateway_restart?[{id:"restart_gateway",label:"Restartovat Hermes gateway",icon:"restart"}]:[];
  }else{
    defs=[{id:"restart",label:"Restartovat "+a.name,icon:"restart"},
      stopped?{id:"stop",label:"Odebrat "+a.name,icon:"stop",confirm:`Odebrat agenta „${a.name}“ z Monitorování agentů? Soubory konverzace zůstanou na disku.`}
             :{id:"stop",label:"Zastavit "+a.name,icon:"stop"}];
  }
  const paths={restart:'M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6',stop:'M18 6 6 18M6 6l12 12',run:'M8 5l11 7-11 7z'};
  const prof=a.gateway_profile||"";
  const buttons=defs.map(x=>x.icon==='reset'
    ?`<button type="button" class="agent-act reset-pill" data-act="${esc(x.id)}" data-name="${esc(a.name)}" ${a.plugin?`data-table="${esc(table)}" data-row="${esc(a.id)}"`:''} data-confirm="${esc(x.confirm||'')}" title="${esc(x.confirm||x.label)}" aria-label="${esc(x.label)}">⟲ ${esc(x.label)}</button>`
    :`<button type="button" class="agent-act inline-flex align-middle p-1 rounded text-slate-400 ${x.icon==='stop'?'ml-0.5 hover:text-rose-600 hover:bg-rose-50':'hover:text-sky-600 hover:bg-slate-100'}" data-act="${esc(x.id)}" data-name="${esc(x.id==='restart_gateway'?'Hermes':a.name)}" ${x.id==='restart_gateway'?`data-profile="${esc(prof||'')}"`:''} ${a.plugin?`data-table="${esc(table)}" data-row="${esc(a.id)}"`:''} data-confirm="${esc(x.confirm||'')}" title="${esc(x.label)}" aria-label="${esc(x.label)}"><svg viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[x.icon]||paths.run}"/></svg></button>`).join("");
  if(ROLE==="viewer"&&buttons) return `<span class="viewer-lock" title="${esc(VIEWER_TIP)}">`+buttons.replace(/<button /g,'<button disabled aria-disabled="true" ')+'</span>';
  return buttons+(lock&&(a.actions===false||a.actions_locked)&&!a.gateway_restart?'<span class="text-xs text-slate-300 ml-0.5 align-middle" title="Akce řídí poskytovatel">🔒</span>':'');
}
function renderAgents(root, agents, summary=null, columns=[]){
  // Persistent agents: quota windows live once, in the account cards; each agent gets one account
  // chip instead of duplicated 5h/Týden gauges. Columns with any non-quota (text) cell remain.
  const isAgents=root.dataset.svc==="agents";
  const quotaCol=isAgents&&agents.some(a=>a.quota_account||allBars(a).length);
  if(isAgents) columns=columns.filter(c=>agents.some(a=>{const x=cellFor(a,c); return x&&!(x.bars&&x.bars.length);}));
  renderColumns(root, columns, quotaCol);
  const tb=q(root,".agent-rows");
  const on=agents.some(a=>a.alive&&!a.needs_login); const running=agents.filter(a=>a.alive&&!a.needs_login).length;
  q(root,".svc-head").className="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 cursor-pointer "+(on?"bg-emerald-50 border-emerald-200":"bg-white border-slate-200");
  q(root,".svc-dot").className="svc-dot h-3 w-3 rounded-full shrink-0 "+(on?"bg-emerald-500":"bg-slate-300");
  const cnt=q(root,".agents-count");
  const nWait=agents.filter(a=>a.waiting&&a.alive).length, waitTxt=nWait?` · ${nWait} čeká na vstup`:"";
  cnt.textContent=`${running}/${agents.length} v pořádku`+waitTxt;
  cnt.className="agents-count ml-auto text-sm font-medium "+(agents.length&&running===agents.length&&!nWait?"text-emerald-600":running?"text-amber-600":"text-slate-400");
  if(summary){
    const state=summary.up?STATE.operational:(summary.rows.length||summary.error?STATE.outage:STATE.nodata);
    q(root,".svc-head").className="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 cursor-pointer "+state[3];
    q(root,".svc-dot").className="svc-dot h-3 w-3 rounded-full shrink-0 "+state[0];
    cnt.textContent=`${running}/${agents.length} v pořádku`+waitTxt;
    cnt.className="agents-count ml-auto text-sm font-medium "+state[2];
    q(root,".agents-note").textContent=summary.error||summary.note||"";
  }
  if(!agents.length){patchRows(tb,[{key:"empty",html:`<td colspan="${6+columns.length+(quotaCol?1:0)}" class="px-3 py-3 text-slate-400">${esc(summary?(summary.error||"Žádní agenti."):"Žádné tmux relace.")}</td>`}],"tr");return;}
  const svgIcon=(d)=>`<svg viewBox="0 0 24 24" class="h-4 w-4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${d}"/></svg>`;
  const ICO_SESSION=svgIcon("M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71");
  const ICO_PORT=svgIcon("M4 9h16M4 15h16M10 3v18M14 3v18");
  const ICO_NONE=svgIcon("M12 8v4M12 16h.01M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0");
  const rows=agents.map(a=>{
    tipSeq=0; TIP_NS=hashStr((root.dataset.svc||"")+":"+(a.id||a.name));
    const tcls=VENDOR[a.vendor]||"bg-slate-100 text-slate-600";
    const copy=a.resume_cmd||a.session_id||"";
    let sid;
    if(a.session_id){
      const tip=[a.session_id, a.session_detail||"", copy&&copy!==a.session_id?copy:"", "kliknutím zkopírujete resume"].filter(Boolean).join(" · ");
      sid=`<button type="button" class="sid-btn" title="${esc(tip)}" aria-label="Kopírovat relaci ${esc(a.session_id)}" data-copy="${esc(copy)}">${ICO_SESSION}</button>`;
    }else if(a.kind==="daemon" && a.port){
      sid=`<span class="sid-btn sid-muted" title="port brány :${esc(a.port)}" aria-label="Port ${esc(a.port)}">${ICO_PORT}</span>`;
    }else{
      sid=`<span class="sid-btn sid-muted" title="bez relace" aria-label="Bez relace">${ICO_NONE}</span>`;
    }
    const pending=a.state==="pending";
    const ok=a.alive&&!a.needs_login&&!pending; const waiting=ok&&!!a.waiting;
    const dot=a.needs_login||pending?"bg-amber-500":(ok?"bg-emerald-500":(a.plugin?"bg-rose-500":"bg-slate-300"));
    const statusTxt=pending?"Ověřuji…":waiting?"Čeká na vstup":(a.status||(ok?"Běží":"Nečinný"));
    const longDetail=String(a.status_detail||"").length>90;
    const statusTip=pending?"Ověřuji výpadek – čekám na další kontroly"
      :waiting?["Čeká na vstup – agent v tmux čeká na potvrzení nebo odpověď",a.waiting_hint?`„${a.waiting_hint}“`:""].filter(Boolean).join(" · ")
      :[longDetail?a.status:(a.status_detail||a.status),
      ok&&a.latency_ms!=null?`latence ${fmtLat(a.latency_ms)}`:""].filter(Boolean).join(" · ");
    const stCls=waiting?"st-wait":(a.needs_login||pending)?"text-amber-600":(ok?"text-slate-600":"text-slate-400");
    const stIco=waiting?`<span class="wait-ico" aria-hidden="true">${svgIcon("M12 8v4l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0")}</span>`:`<span class="h-2 w-2 rounded-full ${dot} shrink-0" aria-hidden="true"></span>`;
    const w=a.work&&a.work.issue?a.work:null;
    let workHtml="";
    if(w){
      const wtip=`${w.state==="running"?"Pracuje na":"Přiřazeno"} #${w.issue}${w.title?": "+w.title:""}${w.state_label_cs?" · "+w.state_label_cs:""}`;
      const inner=`<span aria-hidden="true">↗</span>#${esc(w.issue)}`, u=ghUrl(w.url);
      workHtml=u?`<a class="work-link ${esc(w.state||"")}" href="${esc(u)}" target="_blank" rel="noopener noreferrer" title="${esc(wtip)}" aria-label="${esc(wtip)}">${inner}</a>`
        :`<span class="work-link ${esc(w.state||"")}" title="${esc(wtip)}">${inner}</span>`;
    }
    const cls="border-b border-slate-100 last:border-0";
    const nameBg=NAME_BG[a.name_color];
    const nameInner=esc(a.name);
    const sess=String(a.tmux_session||a.name||"");
    const attachCmd="tmux attach -t '"+sess.replace(/'/g,"'\\''")+"'";
    const nameCell=(a.kind!=="daemon")
      ? `<span class="agent-name cursor-pointer hover:text-sky-600" data-copy="${esc(attachCmd)}" title="${esc(attachCmd)} (kliknutím zkopírujete)">${nameInner}</span>`
      : nameInner;
    const tg=a.telegram_url?` <a href="${esc(a.telegram_url)}" target="_blank" rel="noopener" title="Otevřít @${esc(a.telegram_bot)} v Telegramu" aria-label="Telegram @${esc(a.telegram_bot)}" class="inline-flex align-middle ml-1 hover:opacity-70"><svg viewBox="0 0 24 24" class="h-4 w-4" fill="#229ED9" aria-hidden="true"><path d="M9.78 18.65l.28-4.23 7.68-6.92c.34-.31-.07-.46-.52-.19L7.74 13.3 3.64 12c-.88-.25-.89-.86.2-1.3l15.97-6.16c.73-.27 1.43.18 1.15 1.3l-2.72 12.81c-.19.91-.74 1.13-1.5.71L12.6 16.3l-1.99 1.93c-.23.23-.42.42-.83.42z"/></svg></a>`:"";
    const recovery=a.restart_warning?`<br><span class="text-xs text-amber-600" title="${esc(a.restart_warning)}">⚠ Nová konverzace</span>`:"";
    const html=
      `<td class="px-2 py-1.5 font-medium text-slate-700 whitespace-nowrap">${nameCell}${tg}${recovery}</td>`+
      `<td class="px-2 py-1.5 whitespace-nowrap"><span title="${esc(a.account?'Účet: '+a.account:a.label)}" class="inline-block rounded px-1.5 py-0.5 text-xs font-medium ${tcls}">${providerMark(a.vendor,a.name,true)}${esc(czLabel(a.label==="cursor_json"?"Cursor":a.label))}</span>${workHtml}${a.metadata_error?'<br><span class="text-xs text-amber-600">Neúplná data</span>':""}</td>`+

      `<td class="px-2 py-1.5 text-slate-500 text-xs whitespace-nowrap">${a.age!=null?"běží "+fmtDuration(a.age):""}</td>`+
      `<td class="px-2 py-1.5"><span title="${esc(fmtIsoText(statusTip))}" class="inline-flex items-center gap-1.5 whitespace-nowrap ${stCls}">${stIco}<span class="flex flex-col">${esc(friendlyDetail(statusTxt)|| (ok?"Běží":"Nečinný"))}</span></span>${longDetail?detailsBlock(a.status_detail,"a:"+(root.dataset.svc||"")+":"+(a.id||a.name)):""}</td>`+
      (isAgents?"":columns.map(c=>`<td class="px-2 py-1.5 text-xs">${renderCell(cellFor(a,c),{compact:isAgents})}</td>`).join(""))+
      (quotaCol?`<td class="px-2 py-1.5">${renderAccountChip(a)}</td>`:"")+
      `<td class="px-2 py-1.5 text-right whitespace-nowrap">${renderActions(a, root.dataset.svc)}</td>`;
    return {key:a.id||a.name, cls, html};
  });
  patchRows(tb, rows, "tr");
  const labels=[...root.querySelectorAll("thead th")].map(e=>e.textContent);
  tb.querySelectorAll("tr").forEach(tr=>[...tr.children].forEach((td,i)=>{const label=labels[i]||"";if(td.dataset.label!==label)td.dataset.label=label;}));
}
document.addEventListener("click",e=>{
  const btn=e.target.closest("[data-quota-tip]");
  if(!btn){ closeQuotaTips(); return; }
  const tip=document.getElementById(btn.getAttribute("aria-describedby"));
  if(!tip) return;
  const open=btn.getAttribute("aria-expanded")==="true";
  closeQuotaTips(open?null:tip);
  if(open){ btn.setAttribute("aria-expanded","false"); tip.classList.remove("open"); return; }
  btn.setAttribute("aria-expanded","true"); tip.classList.add("open"); placeTip(btn, tip);
});
document.addEventListener("keydown",e=>{
  if(e.key==="Escape") closeQuotaTips();
  const btn=e.target.closest("[data-quota-tip]");
  if(!btn||(e.key!=="Enter"&&e.key!==" ")) return;
  e.preventDefault(); btn.click();
});
document.addEventListener("focusin",e=>{
  const btn=e.target.closest("[data-quota-tip]");
  if(!btn) return;
  const tip=document.getElementById(btn.getAttribute("aria-describedby"));
  if(!tip) return;
  closeQuotaTips(tip); btn.setAttribute("aria-expanded","true"); tip.classList.add("open"); placeTip(btn, tip);
});
document.addEventListener("focusout",e=>{
  const btn=e.target.closest("[data-quota-tip]");
  if(!btn) return;
  setTimeout(()=>{
    if(document.activeElement&&document.activeElement.closest("[data-quota-tip]")===btn) return;
    closeQuotaTips();
  },0);
});
window.addEventListener("resize",()=>closeQuotaTips());
window.addEventListener("scroll",()=>closeQuotaTips(), true);
const OPEN_BY_DEFAULT=3;
const collapseKey=n=>"agentsmon.collapsed:"+n;
function setCollapsed(root,collapsed,persist){
  const b=q(root,".svc-body"),c=q(root,".svc-chev"); if(!b) return;
  b.hidden=collapsed; if(c) c.textContent=collapsed?"▸":"▾"; root.dataset.collapsed=collapsed?"1":"0";
  const head=q(root,".svc-head"); if(head) head.setAttribute("aria-expanded", collapsed?"false":"true");
  if(persist){ try{ localStorage.setItem(collapseKey(root.dataset.cname||""),collapsed?"1":"0"); }catch(e){} }
}
function initCollapse(root,name,index){
  if(root.dataset.cname===name) return;
  root.dataset.cname=name; let v=null; try{ v=localStorage.getItem(collapseKey(name)); }catch(e){}
  setCollapsed(root, v==null ? index>=OPEN_BY_DEFAULT : v==="1", false);
}
function autoCollapseSection(root,name,index,preferCollapsed){
  // When everything is healthy, start collapsed; auto-expand on a problem unless the user chose.
  // Avoid touching the DOM when the desired state already matches (keeps incremental refresh quiet).
  if(root.dataset.cname===name){
    let v=null; try{ v=localStorage.getItem(collapseKey(name)); }catch(e){}
    if(v==null&&preferCollapsed===false&&root.dataset.collapsed==="1") setCollapsed(root,false,false);
    return;
  }
  root.dataset.cname=name; let v=null; try{ v=localStorage.getItem(collapseKey(name)); }catch(e){}
  setCollapsed(root, v==null ? (preferCollapsed||index>=OPEN_BY_DEFAULT) : v==="1", false);
}
document.addEventListener("click",e=>{
  const h=e.target.closest(".svc-head"); if(!h||e.target.closest("a,button")) return;
  const root=h.closest("section"); if(!root) return;
  setCollapsed(root, root.dataset.collapsed!=="1", true);
});
document.addEventListener("keydown",e=>{
  if(e.key!=="Enter"&&e.key!==" ") return;
  const h=e.target.closest(".svc-head"); if(!h||e.target!==h) return;
  e.preventDefault();
  const root=h.closest("section"); if(!root) return;
  setCollapsed(root, root.dataset.collapsed!=="1", true);
});
// ---- Fronta práce (server: agentsmon/workqueue.py, read-only) ----
const Q_TAB_KEY="agentsmon.queue.tab";
const Q_TABS=[["aktivni","Aktivní"],["problem","Blokováno/Selhalo"],["nezarazene","Nezařazené"],["hotovo","Hotovo 24 h"],["vse","Vše"]];
const Q_STATE={running:["▶","Běží"],queued:["◷","Ve frontě"],awaiting_pickup:["⧗","Čeká na převzetí"],blocked:["⛔","Blokováno"],failed:["✕","Selhalo"],done:["✓","Hotovo"]};
const CI_ICON={success:["✓","CI úspěšné"],failure:["✕","CI selhalo"],pending:["…","CI probíhá"]};
let QTAB=(()=>{ try{ const v=localStorage.getItem(Q_TAB_KEY); return Q_TABS.some(t=>t[0]===v)?v:"aktivni"; }catch(e){ return "aktivni"; } })();
let QFILTER=null;   // "state:<s>" from a header counter; overrides the tab until cleared
let QDATA=null, queueExpanded=false;
function ghUrl(u){ return (typeof u==="string"&&/^https:\/\/github\.com\//.test(u))?u:null; }
function ghLink(u,html,cls,label){
  const s=ghUrl(u);
  return s?`<a class="${cls||""}" href="${esc(s)}" target="_blank" rel="noopener noreferrer"${label?` aria-label="${esc(label)}"`:""}>${html}</a>`:html;
}
function fmtAgo(s){
  if(s==null||!isFinite(Number(s))) return "–";
  s=Math.max(0,Math.round(Number(s))); if(s<60) return "před chvílí";
  const d=Math.floor(s/86400),h=Math.floor(s/3600),m=Math.floor(s/60);
  return d?`před ${d} d`:h?`před ${h} h`:`před ${m} min`;
}
function qMatch(it,view){
  if(view&&view.startsWith("state:")) return !!it.tracked&&it.state===view.slice(6);
  if(view==="nezarazene") return !it.tracked;
  if(!it.tracked) return false;               // untracked items live only in „Nezařazené“
  if(view==="aktivni") return it.state==="running"||it.state==="queued"||it.state==="awaiting_pickup";
  if(view==="problem") return it.state==="blocked"||it.state==="failed";
  if(view==="hotovo") return it.state==="done"&&!(Number(it.age_seconds)>86400);
  return true;
}
function workerLabel(name){
  return ({cursor_json:"Cursor",claude_json:"Claude",codex_json:"Codex"})[name]||name;
}
function qItem(it){
  const st=Q_STATE[it.state]||["•",it.state];
  const label=it.state_label_cs||st[1];
  const t=it.task||null, pr=it.pr||null;
  const key="qi:"+(it.kind||"")+":"+(it.issue||(t&&t.id)||it.title||"");
  const num=it.issue?ghLink(it.url,`#${esc(it.issue)}`,"q-link",`${it.kind==="pr"?"PR":"Issue"} #${it.issue} na GitHubu`)
    :"";
  const title=ghUrl(it.url)
    ?`<a href="${esc(it.url)}" target="_blank" rel="noopener noreferrer" title="${esc(it.title)}">${esc(it.title)}</a>`
    :`<span class="q-tt" title="${esc(it.title)}">${esc(it.title)}</span>`;
  const mm=it.mismatch?`<span class="q-mm" tabindex="0" title="${esc(it.mismatch)}" aria-label="Nesoulad: ${esc(it.mismatch)}"><span aria-hidden="true">⚠</span>nesoulad</span>`:"";
  const who=[workerLabel(it.worker),it.profile].filter(Boolean).join(" · ");
  let prHtml="";
  if(pr&&pr.number){
    const ci=CI_ICON[pr.ci];
    prHtml=ghLink(pr.url,`PR #${esc(pr.number)}`,"q-link",`PR #${pr.number}${pr.title?": "+pr.title:""}`)+
      (ci?`<span class="ci ${esc(pr.ci)}" role="img" title="${ci[1]}" aria-label="${ci[1]}">${ci[0]}</span>`:"")+
      (pr.draft?`<span class="q-draft" title="Rozpracovaný PR">Rozpracováno</span>`:"")+
      (pr.review==="APPROVED"?`<span class="ci success">schváleno</span>`:pr.review==="CHANGES_REQUESTED"?`<span class="ci failure">změny</span>`:"");
  }
  const tries=t&&(Number(t.attempts)||Number(t.max_retries))?`pokus ${Number(t.attempts)||0}${Number(t.max_retries)?"/"+Number(t.max_retries):""}`:"";
  const det=[];
  if(t){ det.push(`Úloha ${t.id||"?"} · stav ${t.status||"?"}`); if(t.lane) det.push("větev "+t.lane); if(t.error) det.push("chyba: "+t.error); }
  if(it.mismatch) det.push("⚠ "+it.mismatch);
  if((it.labels||[]).length) det.push("štítky: "+it.labels.join(", "));
  if(!it.tracked) det.push("Nezařazeno: bez štítku stavu a bez úlohy supervisoru");
  const details=ROLE==="admin"&&det.length?`<details class="pod" data-key="${esc(key)}"${OPEN_DETAILS.has(key)?" open":""}><summary>Technické detaily</summary>`+
    `<ul class="pod-body">${det.map(p=>`<li>${esc(p)}</li>`).join("")}</ul></details>`:"";
  return {key, cls:"q-item", html:
    `<span class="q-num">${num}</span>`+
    `<span class="q-title">${title}${mm}</span>`+
    `<span class="q-badge ${esc(it.state)}"><span aria-hidden="true">${st[0]}</span>${esc(label)}</span>`+
    `<span class="q-who" title="${esc(who)}">${who?esc(who):""}</span>`+
    `<span class="q-pr">${prHtml||""}</span>`+
    `<span class="q-age" title="${esc(it.updated_at?"aktualizováno "+fmtTime(it.updated_at):"")}">${esc(fmtAgo(it.age_seconds))}</span>`+
    ((tries||details)?`<div class="q-extra">${tries?`<span>${esc(tries)}</span>`:""}${details}</div>`:"")};
}
function renderQueue(qd){
  const root=document.getElementById("fronta"); if(!root) return;
  QDATA=qd||null;
  if(!qd||!qd.enabled){ root.hidden=true; return; }
  root.hidden=false; initCollapse(root,"fronta",1);
  const s=qd.summary||{}, m=qd.meta||{}, items=qd.items||[];
  const n=k=>Number(s[k])||0, slots=n("running_slots_max")||2;
  const look=n("failed")?STATE.outage:(n("blocked")||m.stale&&!qd.loading)?STATE.stale:qd.loading?STATE.nodata:STATE.operational;
  q(root,".svc-head").className="svc-head flex items-center gap-2.5 mb-3 rounded-lg border px-3 py-2 cursor-pointer "+look[3];
  q(root,".svc-dot").className="svc-dot h-3 w-3 rounded-full shrink-0 "+look[0];
  const cnt=q(root,".agents-count"); cnt.className="agents-count ml-auto text-sm font-medium "+look[2];
  const prob=n("failed")+n("blocked");
  cnt.textContent=qd.loading?"načítání…":`běží ${n("running")}/${slots} · čeká ${n("queued")+n("awaiting_pickup")}`+(prob?` · ${prob} ${plural(prob,"problém","problémy","problémů")}`:"");
  const ctrs=[["running",`běží ${n("running")}/${slots}`,""],["queued",`fronta ${n("queued")}`,""],
    ["awaiting_pickup",`čeká ${n("awaiting_pickup")}`,""],["blocked",`blok ${n("blocked")}`,n("blocked")?"warn":""],
    ["failed",`selhalo ${n("failed")}`,n("failed")?"bad":""],["done",`hotovo 24 h ${n("done_24h")}`,""]];
  setHTML(q(root,".q-counters"),ctrs.map((c,i)=>(i?`<span class="q-sep" aria-hidden="true">·</span>`:"")+
    `<button type="button" class="q-ctr ${c[2]}" data-qfilter="${c[0]}" aria-pressed="${QFILTER==="state:"+c[0]}" title="Filtrovat: ${esc(Q_STATE[c[0]][1])}">${esc(c[1])}</button>`).join(""));
  const gh=q(root,".q-gh"), repo=ghUrl(m.repo_url);
  gh.hidden=!repo; if(repo){ gh.href=repo; gh.title="Otevřít "+(m.repo||"repozitář")+" na GitHubu"; }
  setHTML(q(root,".q-tabs"),Q_TABS.map(([id,lab])=>{
    const c=items.filter(it=>qMatch(it,id)).length, sel=!QFILTER&&QTAB===id;
    return `<button type="button" role="tab" class="q-tab" data-qtab="${id}" aria-selected="${sel}" aria-controls="q-panel">${esc(lab)} <span class="tabular-nums">(${c})</span></button>`;
  }).join(""));
  const parts=[], errs=m.source_errors||[];
  if(m.stale&&!qd.loading) parts.push("Zastaralá data fronty"+(m.last_success_at?` – poslední úspěšné načtení ${fmtAgo(nowSec()-Number(m.last_success_at))}`:""));
  if(errs.length) parts.push("Chyby zdrojů: "+errs.join(" · "));
  const note=q(root,".q-note"); note.hidden=!parts.length; note.textContent=parts.join(". ");
  const view=QFILTER||QTAB, matched=items.filter(it=>qMatch(it,view)), shown=queueExpanded?matched:matched.slice(0,4);
  const more=q(root,".queue-more"); more.hidden=matched.length<=4; more.textContent=queueExpanded?"Zobrazit méně":`Zobrazit další (${matched.length-4})`;
  more.onclick=()=>{queueExpanded=!queueExpanded;renderQueue(QDATA);};
  patchRows(q(root,".q-list"),(qd.loading&&!items.length)?[{key:"empty",cls:"q-empty",html:"načítání…"}]
    :shown.length?shown.map(qItem):[{key:"empty",cls:"q-empty",html:QFILTER?"Žádné položky v tomto stavu.":"Žádné položky."}],"li");
}
function setQueueView(tab,filter){
  queueExpanded=false;
  if(tab){ QTAB=tab; try{ localStorage.setItem(Q_TAB_KEY,tab); }catch(_){} }
  QFILTER=filter||null; renderQueue(QDATA);
}
document.addEventListener("click",e=>{
  const t=e.target.closest("[data-qtab]");
  if(t){ setQueueView(t.dataset.qtab,null); const b=document.querySelector(`[data-qtab="${t.dataset.qtab}"]`); if(b) b.focus(); return; }
  const c=e.target.closest("[data-qfilter]");
  if(c){ const f="state:"+c.dataset.qfilter; setQueueView(null,QFILTER===f?null:f);
    const b=document.querySelector(`[data-qfilter="${c.dataset.qfilter}"]`); if(b) b.focus(); }
});
// ---- Vyžaduje pozornost + celkový stav (spočítáno na serveru: compute_attention) ----
const ATTN_ICON={critical:["✕","Kritické"],warning:["⚠","Upozornění"],info:["ℹ","Informace"]};
let lastAttnCount=null, attentionExpanded=false;
function renderAttention(list,ov){
  const box=document.getElementById("attention"); if(!box) return;
  // Client-side dedupe by title text — each problem once even if the payload repeats.
  const raw=Array.isArray(list)?list:[], seen=new Set();
  const items=raw.filter(a=>{const k=String(a.text_cs||a.title_cs||""); if(seen.has(k)) return false; seen.add(k); return true;});
  const total=Number(ov&&ov.total)||items.length;
  const countText=String(Number(ov&&ov.critical||0)+Number(ov&&ov.warning||0));
  box.hidden=!items.length;
  box.className="attn mb-4"+(ov&&ov.level==="critical"?" critical":"");
  document.getElementById("attn-h").textContent="K řešení";
  setHTML(q(box,".attn-list"),items.map(a=>{
    const ic=ATTN_ICON[a.severity]||ATTN_ICON.info, href=typeof a.href==="string"?a.href:"";
    let link="";
    if(/^#[A-Za-z0-9_-]+$/.test(href)){
      const id=href.slice(1);
      link=`<a class="attn-link" href="${esc(href)}" data-attn="${esc(id)}"`+(a.queue_tab?` data-qtab-go="${esc(a.queue_tab)}"`:"")+
        (id.startsWith("kvota-")?` data-acct="${esc(id)}"`:"")+`>Detail →</a>`;
    }else if(ghUrl(href)){
      link=`<a class="attn-link" href="${esc(href)}" target="_blank" rel="noopener noreferrer">GitHub ↗</a>`;
    }
    const cut=String(a.text_cs||"").indexOf(": ");
    const title=a.title_cs||(cut>0?a.text_cs.slice(0,cut):a.text_cs);
    const detail=a.detail_cs||(cut>0?a.text_cs.slice(cut+2):"");
    const x=a.action;
    let act="";
    if(x&&x.kind==="row_action"&&x.table&&x.row){
      act=renderActions({plugin:true,name:x.name||x.row,id:x.row,
        row_actions:[{id:x.id,label:x.label,icon:x.icon||"reset",confirm:x.confirm||""}]},x.table,{lock:false});
    }else if(x&&x.id==="restart_gateway"){
      act=gatewayRestartBtn(x.profile,x.lane||"",x.label||"Restartovat Hermes gateway");
    }
    const cd=Number(a.reset_at)>0?` <span class="tabular-nums text-slate-500" data-reset-at="${Number(a.reset_at)}">${esc(untilTxt(Number(a.reset_at)))}</span>`:"";
    const mute=ROLE==="admin"&&a.mute_key
      ?`<button type="button" class="attn-mute agent-act text-xs text-slate-400 hover:text-slate-700" data-act="mute_attention" data-mute-key="${esc(a.mute_key)}" data-mute-hours="4" data-name="${esc(title)}" title="Ztlumit na 4 hodiny" aria-label="Ztlumit na 4 hodiny">Ztlumit 4 h</button>`
      :"";
    return `<li class="attn-item ${esc(a.severity)}"${!attentionExpanded&&items.indexOf(a)>=6?" hidden":""}><span class="attn-ico" aria-hidden="true">${ic[0]}</span>`+
      `<span class="attn-text"><span class="sr-only">${ic[1]}: </span><b>${esc(title)}</b>${detail?`<p>${esc(detail)}</p>`:""}${cd}</span>${act}${mute}${link}</li>`;
  }).join(""));
  const more=q(box,".attn-more"); more.hidden=items.length<=6; more.textContent=attentionExpanded?"Zobrazit méně":`Zobrazit další (${items.length-6})`;
  more.onclick=()=>{attentionExpanded=!attentionExpanded;renderAttention(list,ov);};
  const pill=document.getElementById("overall-pill"), lv=(ov&&ov.level)||"ok";
  pill.className="hero-title "+lv;
  pill.textContent=ov?ov.text_cs:"Načítání…";
  document.getElementById("overview-info").textContent=ov&&ov.info?`+ ${ov.info} ${plural(ov.info,"informace","informace","informací")}`:"";
  document.getElementById("overview-summary").textContent=ov&&ov.summary_cs||"";
  
  const parts=[[Number(ov&&ov.critical)||0,"var(--bad)"],[Number(ov&&ov.warning)||0,"var(--warn)"]];
  let offset=0;
  const segments=Number(countText)?parts.map(([n,color])=>{const length=n/Number(countText)*100;const svg=`<circle cx="60" cy="60" r="50" pathLength="100" fill="none" stroke="${color}" stroke-width="9" stroke-dasharray="${Math.max(0,length-1)} ${101-length}" stroke-dashoffset="${-offset}"/>`;offset+=length;return n?svg:"";}).join(""):`<circle cx="60" cy="60" r="50" fill="none" stroke="var(--ok)" stroke-width="9"/>`;
  const loadingOv=lv==="loading"&&!Number(countText);
  setHTML(document.getElementById("status-ring"),loadingOv
    ?`<svg viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="50" fill="none" stroke="var(--line)" stroke-width="9"/></svg><div class="ring-center"><b>…</b><span>načítání</span></div>`
    :`<svg viewBox="0 0 120 120" aria-hidden="true">${segments}</svg><div class="ring-center"><b>${Number(countText)?esc(countText):"✓"}</b><span>${Number(countText)?"k řešení":"v pořádku"}</span></div>`);
  document.title=(Number(countText)?`(${countText}) `:"")+"Agenti";
  if(lastAttnCount!==null&&countText!==lastAttnCount)
    document.getElementById("attn-live").textContent=total?`K řešení: ${countText}`:"Vše v provozu";
  lastAttnCount=countText;
}
document.addEventListener("click",e=>{
  const a=e.target.closest("a[data-attn]"); if(!a||a.dataset.acct) return;   // quota links: data-acct handler
  const el=document.getElementById(a.dataset.attn); if(!el) return;
  e.preventDefault();
  const sec=el.closest("section"); if(sec&&sec.dataset.collapsed==="1") setCollapsed(sec,false,true);
  if(a.dataset.qtabGo) setQueueView(a.dataset.qtabGo,null);
  const more=el.matches&&el.matches(".svc-item")?q(el,"details.svc-more"):null; if(more&&!more.open) more.open=true;
  const reduce=window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  el.scrollIntoView({behavior:reduce?"auto":"smooth",block:"start"});
});
function syncTables(box,list,all,d){
  // Plugin agent tables live in the left column, quota tables in the right one; rebuilt only when the set changes.
  const wanted=list.map(t=>t.id+"/"+(t.kind||"")).join("|");
  if(box.dataset.keys!==wanted){
    box.innerHTML="";
    list.forEach(t=>{
      const tplId=t.kind==="quota"?"quota-table-tpl":"agent-table-tpl";
      const root=document.getElementById(tplId).content.firstElementChild.cloneNode(true);
      root.dataset.svc=t.id; box.appendChild(root);
    });
    box.dataset.keys=wanted;
    list.forEach(t=>{ delete LAST_SIG["t:"+t.id]; });
  }
  list.forEach((t,i)=>{
    const root=box.children[i], h=q(root,"h2"); if(h.textContent!==t.title) h.textContent=t.title; if(t.anchor&&root.id!==t.anchor) root.id=t.anchor;
    const quotaSig=t.kind==="quota"?[t,i===0?d.reserves:null]:[t,d.columns];
    if(sectionChanged("t:"+t.id,quotaSig)){
      if(t.kind==="quota") renderQuotaSection(root,t,i===0?d.reserves||[]:undefined);
      else renderAgents(root,t.rows,t,d.columns||[]);
    }
    initCollapse(root,t.id,all.indexOf(t)+1);
  });
}
async function refresh(){
  try{
    const d=await (await fetch("/api/state",{credentials:"same-origin"})).json();
    const nextLoading=!!(d.loading||d.plugin_loading||(d.plugins||[]).some(p=>p.loading));
    if(nextLoading!==loadingState){loadingState=nextLoading;schedulePoll();}
    const pending=(d.plugins||[]).filter(p=>p.loading);
    const skeletons=document.getElementById("quota-loading-cards");
    if(sectionChanged("plugin_pending",[pending.map(p=>p.id),!!d.loading])){
      patchRows(skeletons,(pending.length?pending:d.loading?[{id:"state"}]:[]).map(p=>({
        key:p.id,cls:"quota-card quota-skeleton",attrs:{"aria-busy":"true"},
        html:`<p>${esc(p.id==="state"?"Kvóty":p.id)} · načítám…</p><div class="skeleton-line"></div><div class="skeleton-line"></div>`
      })),"div");
    }
    const updating=document.getElementById("state-updating"), hideUpdating=!(d.stale||d.state_age_seconds>30);
    if(updating.hidden!==hideUpdating) updating.hidden=hideUpdating;
    if(typeof d.time==="number") clockSkew=d.time-Date.now()/1000;
    // Quotas/resets stay out of the header; keep the aside empty (markup retained for a11y hooks).
    if(sectionChanged("resets",[])) renderResets([]);
    try{ if(sectionChanged("attention",[d.attention,d.overall])) renderAttention(d.attention,d.overall); }catch(err){ console.error("attention",err); }
    ACCTS={};
    (d.agent_tables||[]).forEach(t=>{ if(t.kind==="quota") (t.rows||[]).forEach(r=>{ ACCTS[t.id+"|"+r.id]=r; }); });
    const agentsRoot=document.querySelector('section[data-svc="agents"]');
    if(sectionChanged("agents",[d.agents,d.columns,d.agent_tables])) renderAgents(agentsRoot, d.agents, null, d.columns||[]);
    const agentsOk=(d.agents||[]).every(a=>a.alive&&!a.needs_login&&!a.waiting&&a.state!=="pending");
    autoCollapseSection(agentsRoot,"agents",0,agentsOk);
    try{ if(sectionChanged("queue",d.queue)) renderQueue(d.queue); }catch(err){ console.error("queue",err); }
    const allTables=d.agent_tables||[];
    syncTables(document.getElementById("plugin-agent-tables"), allTables.filter(t=>t.kind!=="quota"), allTables, d);
    syncTables(document.getElementById("plugin-tables"), allTables.filter(t=>t.kind==="quota"), allTables, d);
    // Only when there is nothing to show yet: a background refresh of already visible (stale-marked)
    // quota data is not "loading" for the reader.
    const plWait=!!d.plugin_loading&&!(d.agent_tables||[]).length;
    const pl=document.getElementById("plugin-loading"); if(pl.hidden!==!plWait) pl.hidden=!plWait;
    const errors=document.getElementById("plugin-errors");
    if(sectionChanged("plugin_errors",d.plugin_errors)) errors.replaceChildren();
    if(!errors.childElementCount) (d.plugin_errors||[]).forEach(p=>{
      const box=document.createElement("div"); box.className="mb-4 border border-rose-200 bg-rose-50 rounded-lg p-3";
      box.textContent=p.name+": "+p.detail; errors.appendChild(box);
    });
    if(sectionChanged("services",d.services)) renderServices(d.services||[]);
    lastUpdated=Date.now(); if(sectionChanged("overview",[d.agents,d.agent_tables,d.services,d.queue])) renderOverviewChips(d);
    document.getElementById("footer").textContent="aktualizováno "+new Date().toLocaleTimeString(LOCALE)+(paused?" · pozastaveno":" · automatická obnova")+` · jádro v${d.core.version} (${{clean:"beze změn",modified:"upraveno",unknown:"neznámý stav"}[d.core.state]||"neznámý stav"})`;
  }catch(e){document.getElementById("footer").textContent="spojení ztraceno…";}
}
function copyText(text){
  if(navigator.clipboard && window.isSecureContext){ return navigator.clipboard.writeText(text); }
  const ta=document.createElement("textarea"); ta.value=text; ta.style.position="fixed"; ta.style.opacity="0";
  document.body.appendChild(ta); ta.focus(); ta.select();
  try{ document.execCommand("copy"); }catch(e){} document.body.removeChild(ta);
  return Promise.resolve();
}
let _toastTimer;
function showToast(msg){
  const t=document.getElementById("toast"); if(!t) return;
  t.textContent=msg; t.style.opacity="1";
  clearTimeout(_toastTimer); _toastTimer=setTimeout(()=>{ t.style.opacity="0"; }, 1300);
}
document.addEventListener("click", e=>{
  const el=e.target.closest("[data-copy]"); if(!el) return;
  copyText(el.dataset.copy).then(()=>{
    el.classList.add("copied-flash");
    setTimeout(()=>el.classList.remove("copied-flash"), 700);
    showToast("✓ Zkopírováno do schránky");
  });
});
async function watchLaneAfterRestart(lane, maxMs){
  const name=lane||"LANA Hermes Telegram Lane", deadline=Date.now()+(maxMs||180000);
  showToast("↻ Čekám na připojení lane…");
  while(Date.now()<deadline){
    await new Promise(r=>setTimeout(r,5000));
    try{
      const d=await fetch("/api/state",{credentials:"same-origin"}).then(r=>r.json());
      const s=(d.services||[]).find(x=>x.name===name);
      if(s&&s.state==="operational"){ showToast("✓ Lane připojena"); return; }
    }catch(_){}
  }
  showToast("⚠ Lane stále odpojená");
}
document.addEventListener("click", async e=>{
  const btn=e.target.closest(".agent-act"); if(!btn) return;
  if(ROLE==="viewer"){ showToast("⚠ "+VIEWER_TIP); return; }
  const name=btn.dataset.name, act=btn.dataset.act;
  if(btn.dataset.confirm && !confirm(btn.dataset.confirm)) return;
  if(act==="stop" && !btn.dataset.confirm && !confirm(`Zastavit agenta „${name}“? Nebude automaticky restartován, dokud nestisknete ↻.`)) return;
  btn.disabled=true; btn.classList.add("opacity-40");
  const toastMsg=act==="mute_attention"?"Ztlumuji upozornění…"
    :(act==="redeem_reset"?"⟲ Uplatňuji reset pro ":btn.dataset.table?"Spouštím akci pro ":act==="restart"||act==="restart_gateway"?"↻ Restartuji ":"✕ Zastavuji ")+name+"…";
  showToast(toastMsg);
  try{
    const body=JSON.stringify({name,action:act,table:btn.dataset.table,row:btn.dataset.row,
      profile:btn.dataset.profile||undefined,
      mute_key:btn.dataset.muteKey||undefined,
      hours:btn.dataset.muteHours?Number(btn.dataset.muteHours):undefined});
    const send=async tok=>{
      const h={"Content-Type":"application/json","X-Agentsmon":"action"};
      if(tok) h["X-Agentsmon-Confirm"]=tok;
      const r=await fetch("/api/agent/action",{method:"POST",credentials:"same-origin",headers:h,body});
      return [r, await r.json().catch(()=>({}))];
    };
    let [r,j]=await send();
    if(r.status===428 && j && j.confirm_token){
      // Step-up: the server repeats exactly what will happen; the one-time token expires.
      if(!confirm(`Potvrzení nevratné akce\n\n${j.summary||(act+" – "+name)}\n\nOpravdu pokračovat? Potvrzení platí ${j.expires_in||120} s.`)){
        showToast("Akce zrušena"); btn.disabled=false; btn.classList.remove("opacity-40"); return;
      }
      [r,j]=await send(j.confirm_token);
    }
    showToast((j&&j.ok?"✓ ":"⚠ ")+((j&&j.message)||(r.ok?"hotovo":"selhalo")));
    if(act==="restart_gateway"&&j&&j.ok) await watchLaneAfterRestart(btn.dataset.lane||j.lane,180000);
  }catch(err){ showToast("⚠ "+err); }
  setTimeout(refresh, act==="restart"||act==="restart_gateway"?2500:600);
});
function schedulePoll(){
  clearInterval(pollTimer);
  if(!paused&&document.visibilityState!=="hidden") pollTimer=setInterval(refresh, loadingState?1000:POLL*1000);
}
document.getElementById("btn-refresh").addEventListener("click",()=>refresh());
document.getElementById("btn-pause").addEventListener("click",ev=>{
  paused=!paused;
  ev.currentTarget.setAttribute("aria-pressed", paused?"true":"false");
  ev.currentTarget.textContent=paused?"▷":"Ⅱ";
  ev.currentTarget.setAttribute("aria-label",paused?"Spustit obnovu":"Pozastavit obnovu");
  schedulePoll();
  showToast(paused?"Automatická obnova pozastavena":"Automatická obnova běží");
  if(!paused) refresh();
  updateAge();
});
document.addEventListener("visibilitychange",()=>{schedulePoll();if(document.visibilityState==="visible"&&!paused) refresh();updateAge();});
initResetsPanel(); refresh(); schedulePoll();
</script></body></html>"""


PAGE=PAGE.replace('AGENT_TABLES_MAIN',
    QUEUE_SECTION+AGENT_TABLE.replace('KEY','agents').replace('HIDDEN','').replace('TITLE','Persistentní agenti')
        .replace('NOTE','')
        .replace('data-svc="agents"','id="agenti" data-svc="agents"')+
    '<div id="plugin-agent-tables"></div>').replace('AGENT_TABLES_SIDE',
    '<div id="plugin-tables"></div><div id="quota-loading-cards" class="quota-cards" role="status" aria-label="Načítání kvót"></div>'
    '<div id="plugin-loading" role="status" hidden class="mb-4 border border-slate-200 bg-slate-50 text-slate-600 rounded-lg p-3">'
    'Načítám kvóty a data pluginů…</div><div id="plugin-errors"></div>').replace('AGENT_TABLES_TEMPLATES',
    QUOTA_SECTION+
    '<template id="agent-table-tpl">'+AGENT_TABLE.replace('KEY','plugin').replace('HIDDEN','')
        .replace('TITLE','Agenti').replace('NOTE','')+'</template>')


STALE_FACTOR = 3   # last sample older than 3 × its check interval → "Zastaralá data", never green


def _staleness(cur, interval: int, now: float | None = None, service: str | None = None,
               min_outage: int = 3) -> tuple[str | None, bool, int | None]:
    """(state, stale, age_seconds) for the latest sample. A sample older than STALE_FACTOR × the
    check interval is reported as ``stale`` — a probe that stopped writing must not keep the last
    green value forever (Telegram most showed "V provozu" from data 6 days old).

    When ``service`` is set, down samples use ``db.probe_state`` so the first N−1 fails after a
    success show as yellow ``pending`` instead of an immediate outage.
    """
    if not cur:
        return "nodata", False, None
    now = time.time() if now is None else now
    age = max(0, int(now - (cur["ts"] or 0)))
    if age > STALE_FACTOR * max(1, int(interval or 60)):
        return "stale", True, age
    if service:
        return db.probe_state(service, min_outage), False, age
    return ("operational" if cur["up"] else "outage"), False, age


def _service_state(cfg: dict, running_agents: int = 0) -> list[dict]:
    interval = int(cfg.get("probe", {}).get("interval_seconds", 60) or 60)
    win_days = int(cfg.get("probe", {}).get("sla_window_days", 90))
    tdays = int(cfg.get("probe", {}).get("timeline_days", 90))
    min_outage = int(cfg.get("probe", {}).get("min_outage_samples", 3))
    out = []
    for s in cfg.get("services", []):
        name = s.get("name")
        if not name:
            continue
        cur = db.last(name)
        sla_pct, samples = db.sla(name, win_days * 86400)
        lat = cur["latency"] if (cur and cur["latency"] is not None) else None
        metric = s.get("metric", "latency")   # "latency" | "agents" (show running-agent count)
        state, stale, data_age = _staleness(
            cur, s.get("interval_seconds") or interval, service=name, min_outage=min_outage)
        detail = cur["detail"] if cur else "no data yet"
        if state == "pending" and cur:
            fails = db.consecutive_downs(name, limit=min_outage + 1)
            detail = f"čekám na potvrzení výpadku ({fails}/{min_outage})" + (
                f" · {detail}" if detail and detail != "no data yet" else "")
        card = {
            "name": name,
            "up": state in ("operational", "pending"),
            "state": state, "stale": stale, "data_age": data_age,
            "detail": detail,
            "last_ts": cur["ts"] if cur else None,
            "latency_ms": round(lat * 1000) if lat is not None else None,
            "avg_latency_ms": (lambda a: round(a * 1000) if a is not None else None)(db.avg_latency(name, win_days * 86400)),
            "latency_sparkline": db.latency_sparkline(name, 86400, 24),
            "health_url": s.get("health_url"),
            "metric": metric, "metric_value": running_agents if metric == "agents" else None,
            "metric_sub": s.get("latency_label", "module" if s.get("command") else "health check"),
            "source": s.get("source", "config"),
            "row_details": s.get("row_details") is True,
            "rows": _service_rows(name, win_days, min_outage, s.get("interval_seconds") or interval),
            "uptime_seconds": db.uptime_seconds(name, min_outage),
            "sla": sla_pct, "sla_window_days": win_days, "sla_samples": samples,
            "timeline": db.timeline(name, tdays * 86400, tdays), "timeline_days": tdays,
            "incidents": db.incidents(name, tdays * 86400, min_outage),
            "maintenance": db.list_maintenance(name),
        }
        from . import gateway_restart
        if gateway_restart.is_lane_service(card):
            card["restart_gateway"] = True
            card["gateway_profile"] = gateway_restart.profile_for_name(name, cfg)
        out.append(card)
    return out


def _service_rows(service: str, win_days: int, min_outage: int, interval: int = 60) -> list[dict]:
    """Per-row state for a module that reports ``rows`` (one website/tunnel/db per line). Each row
    is its own sample series ``"<service> › <row>"`` with uptime and SLA like a service."""
    out = []
    for r in probe.service_rows(service):
        rname = service + probe.ROW_SEP + r["name"]
        cur = db.last(rname)
        sla_pct, samples = db.sla(rname, win_days * 86400)
        lat = cur["latency"] if (cur and cur["latency"] is not None) else None
        state, stale, data_age = _staleness(cur, interval, service=rname, min_outage=min_outage)
        out.append({"name": r["name"], "url": r.get("url") or "",
                    "up": state in ("operational", "pending"),
                    "state": state, "stale": stale, "data_age": data_age,
                    "detail": cur["detail"] if cur else "no data yet", "last_ts": cur["ts"] if cur else None,
                    "latency_ms": round(lat * 1000) if lat is not None else None,
                    "sla": sla_pct, "sla_samples": samples,
                    "uptime_seconds": db.uptime_seconds(rname, min_outage),
                    "latency_sparkline": db.latency_sparkline(rname, 86400, 24)})
    return out


def _tg_link(value: str) -> tuple[str, str]:
    """Normalise a Telegram reference (``@bot``, ``bot``, or a full ``https://t.me/bot`` URL) into
    (url, username)."""
    v = (value or "").strip()
    if v.startswith("http"):
        return v, v.rstrip("/").split("/")[-1].lstrip("@")
    uname = v.lstrip("@")
    return f"https://t.me/{uname}", uname


def _agents_state(cfg: dict) -> list[dict]:
    """Pinned daemons (OpenClaw/Hermes…) first, then running tmux agents, with config display
    overrides (tag → label, vendor → tag colour) applied."""
    overrides = {a["name"]: a for a in cfg.get("agents", []) if a.get("name")}
    from .identity import restart_warnings
    warnings = restart_warnings(cfg)
    # Sessions listed in `hidden_sessions` are owned by a dedicated module (e.g. the sandbox
    # agents block) and must not also appear in this auto-discovered list, where they get a wrong
    # model tag. Each entry is an exact session name or a `prefix*` glob (reported 2026-09-15).
    hidden = cfg.get("hidden_sessions", []) or []
    def _hidden(name):
        for h in hidden:
            if h.endswith("*") and name.startswith(h[:-1]):
                return True
            if name == h:
                return True
        return False
    min_outage = int(cfg.get("probe", {}).get("min_outage_samples", 3))
    tmux = [a for a in detect.configured_agents(cfg)
            if (a["alive"] or a['name'] in overrides) and not _hidden(a["name"])]
    for a in tmux:
        ov = overrides.get(a["name"], {})
        if a['name'] in warnings:
            a['restart_warning'] = warnings[a['name']]
        if ov.get("tag"):
            a["label"] = ov["tag"]
        if ov.get("vendor"):
            a["vendor"] = ov["vendor"]
        if ov.get("restart") and not a.get('identity_conflict') and a.get('session_id'):
            from .identity import explicit_id
            old = explicit_id(ov['restart'], detect.UUID_RE)
            if old == a['session_id']:
                a['resume_cmd'] = ov['restart']
        # Same outage debounce as services / pinned daemons (one blip ≠ critical);
        # pending = yellow retries, outage only after min_outage consecutive fails.
        if a.get("status") not in _STOPPED:
            st = detect._debounce_state(a["name"], bool(a.get("alive")), min_outage)
            a["state"] = st
            a["alive"] = st != "outage"
    agents = detect.pinned_agents(cfg.get("pinned_daemons", []), min_outage=min_outage) + tmux
    # Telegram deep-link icon. Two sources, explicit wins:
    #  1) an explicit `telegram` field on an agent/daemon config entry (for daemons with their OWN
    #     native bot, e.g. OpenClaw/Hermes) — value is a @username or a full t.me URL;
    #  2) auto: a tmux session bridged via Agent2Telegram (reads only the non-secret bot username).
    explicit = {d["name"]: d["telegram"] for d in
                (cfg.get("pinned_daemons", []) + cfg.get("agents", []))
                if d.get("name") and d.get("telegram")}
    links = detect.telegram_links()
    for a in agents:
        bot = explicit.get(a.get("name")) or links.get(a.get("name"))
        if bot:
            url, uname = _tg_link(bot)
            a["telegram_bot"] = uname
            a["telegram_url"] = url
    return agents


def _set_enabled(name: str, enabled: bool) -> None:
    """Persist enabled=true/false on the named agent/daemon in the RAW config file (so keepalive
    stops reviving a stopped agent). Targeted edit — preserves the rest of the user's file."""
    path = config.DEFAULT_PATH
    try:
        raw = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return
    changed = False
    for key in ("agents", "daemons"):
        for entry in raw.get(key, []):
            if entry.get("name") == name:
                entry["enabled"] = enabled
                changed = True
    if changed:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(raw, indent=2, ensure_ascii=False), encoding="utf-8")
        os.chmod(path, 0o600)


def _remove_agent(name: str) -> bool:
    """Drop a stopped agent's entry from the RAW config file (targeted edit, rest preserved)."""
    path = config.DEFAULT_PATH
    try:
        raw = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return False
    agents = raw.get("agents", [])
    kept = [a for a in agents if a.get("name") != name]
    if len(kept) == len(agents):
        return False
    raw["agents"] = kept
    path.write_text(json.dumps(raw, indent=2, ensure_ascii=False), encoding="utf-8")
    os.chmod(path, 0o600)
    return True


def _agent_action(name: str, action: str) -> tuple[bool, str]:
    """Dashboard row actions. action: 'restart' | 'stop'. Returns (ok, message)."""
    cfg = config.load()
    tmux_bin = shutil.which(cfg.get("tmux_bin", "tmux")) or "tmux"
    agent = next((a for a in cfg.get("agents", []) if a.get("name") == name), None)
    daemon = next((d for d in cfg.get("daemons", []) if d.get("name") == name), None)
    if not agent and not daemon:
        return False, f"unknown agent '{name}'"
    if daemon and not daemon.get('manager'):
        from . import managed, wizard
        owner = managed.discover(daemon)
        if owner:
            # bootout removes the live PID. Remember its owner before stopping,
            # so a later restart cannot fall back to a standalone command.
            try:
                raw = json.loads(config.DEFAULT_PATH.read_text())
                entry = next(d for d in raw['daemons'] if d['name'] == name)
                entry['manager'] = owner
                if not wizard._write_json(config.DEFAULT_PATH, raw):
                    raise OSError('save failed')
            except (OSError, ValueError, KeyError, StopIteration):
                return False, 'Could not preserve the service owner; action refused.'
            daemon = {**daemon, 'manager':owner}
    if action == "restart":
        if agent:
            from . import identity
            live = detect.discover_agents(config.agent_matches(cfg))
            pins = identity.pin_sessions(cfg, live)
            agent = identity.safe_restart(agent, live, pins)
            if agent is None:
                return False, 'Restart blocked: configure a safe fresh_start command.'
        # Re-enable (in case it was stopped) and relaunch fresh so it picks up new config (e.g. MCP).
        _set_enabled(name, True)
        if agent:
            identity.record_restart(agent)
            if agent.get('restart_warning'):
                keepalive._log(f"agent '{name}': WARNING: {agent['restart_warning']}")
            keepalive._start(agent, tmux_bin, recreate=True)   # kill session + recreate + resume cmd
            return True, agent.get('restart_warning') or f"restarting {name}"
        from . import managed
        return managed.action(daemon, 'restart')
    if action == "stop":
        # A second stop on an already stopped agent removes it from the dashboard/config.
        # Only the monitoring entry goes; conversation files and the CLI stay untouched.
        if agent and not agent.get("enabled", True) and subprocess.run(
                [tmux_bin, "has-session", "-t", name], capture_output=True, timeout=10).returncode != 0:
            return (True, f"removed {name}") if _remove_agent(name) else (False, f"could not remove {name}")
        # Disable first so keepalive won't revive it, then kill the session / process.
        _set_enabled(name, False)
        if agent:
            subprocess.run([tmux_bin, "kill-session", "-t", name], capture_output=True, timeout=10)
            return True, f"stopped {name}"
        from . import managed
        return managed.action(daemon, 'stop')
    return False, f"unknown action '{action}'"


def _state() -> bytes:
    return json.dumps(_state_data()).encode()


STATE_FRESH_SECONDS = 4.0
STATE_MAX_AGE_SECONDS = 300.0
SNAPSHOT_MAX_AGE_SECONDS = 900.0
#: Idle background rebuild cadence. Open browsers poll and trigger fresher rebuilds themselves;
#: a 1 s loop would rebuild the state (~2 s CPU) and re-run plugin subprocesses non-stop on a shared host.
BACKGROUND_REFRESH_SECONDS = 30
#: HA summary ``stale`` when cache age exceeds twice the idle background refresh interval.
HA_STALE_AFTER_SECONDS = 2 * BACKGROUND_REFRESH_SECONDS
#: Per-quota row older than 3× refresh (or bar/table STALE) → ``quotas[].stale`` in HA summary.
# Freshness has ONE source of truth: the plugin, which knows each provider's poll interval
# (Cursor 90 s, Claude 5 min, Vertex/GitHub 30 min) and marks its bars STALE. The dashboard
# only (a) uses this age fallback for bars that carry no state and (b) applies a hard ceiling
# so a plugin bug can never present day-old numbers as current.
HA_QUOTA_STALE_AFTER_SECONDS = 15 * 60
HA_QUOTA_HARD_STALE_SECONDS = 6 * 3600
#: Only after this many consecutive background rebuild failures (with a stale cache) do we
#: surface „Stav se nepodařilo obnovit“. A slow/timeouting plugin alone must not flip overall.
STATE_REBUILD_FAIL_LIMIT = 3
_state_lock = threading.Lock()
_state_cache: tuple | None = None
_state_building = False
_state_generation = 0
_state_disk_checked = False
_state_from_disk = False
_state_rebuild_failures = 0


def _loading_state() -> dict:
    return {"agents": [], "agent_tables": [], "services": [], "plugins": [],
            "plugin_errors": [], "columns": [], "resets": [], "reserves": [], "forecasts": {},
            "queue": {}, "attention": [], "plugin_loading": True, "loading": True,
            "overall": {"level": "loading", "summary_cs": "Načítám…"}}


def _read_snapshot():
    try:
        path = config.state_dir() / "state-snapshot.json"
        age = time.time() - path.stat().st_mtime
        if not 0 <= age < SNAPSHOT_MAX_AGE_SECONDS or path.stat().st_size > 8*1024*1024:
            return None
        data = json.loads(path.read_bytes())
        if not isinstance(data, dict) or not isinstance(data.get("agents"), list):
            return None
        return (time.monotonic() - age, json.dumps(data).encode())
    except (OSError, ValueError, TypeError):
        return None


def _write_snapshot(body):
    path = config.state_dir() / "state-snapshot.json"
    fd, name = tempfile.mkstemp(prefix=".state-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(body)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _retain_pending_tables(data, previous, age):
    """Keep last-good plugin rows while that plugin is still loading *or* failed (stale).

    A timeout/error is a per-plugin warning with retained data — never a reason to clear the
    snapshot or force global ``loading`` after the first successful publish.
    """
    retain_ids = {p['id'] for p in data.get('plugins', []) if p.get('loading') or p.get('error')}
    if not retain_ids:
        return data
    existing = {r.get('plugin') for t in data.get('agent_tables', []) for r in t.get('rows', [])}
    retained = []
    for table in previous.get('agent_tables', []):
        rows = []
        for row in table.get('rows', []):
            stamp = row.get('snapshot_at', table.get('snapshot_at', previous.get('time', time.time()-age)))
            pid = row.get('plugin') or str(table.get('id', '')).split(':')[0]
            if pid in retain_ids - existing and 0 <= time.time()-stamp < plugins.MAX_STALE_SECONDS:
                rows.append({**row, 'snapshot_at': stamp})
        if not rows:
            continue
        stamp = min(r['snapshot_at'] for r in rows)
        old = plugins._stale_snapshot({'tables': [{**table, 'rows': rows}]}, time.time()-stamp)['tables'][0]
        old['snapshot_at'] = stamp
        retained.append(old)
    if retained:
        data['agent_tables'] = _merge_tables_by_title(data.get('agent_tables', []) + retained)
        ids = {c['id'] for c in data.get('columns', [])}
        data['columns'] = data.get('columns', []) + [c for c in previous.get('columns', []) if c['id'] not in ids]
        # Retained rows mean we already had a successful publish — never claim first-load loading.
        if data.get('plugin_loading') and data.get('agent_tables'):
            data['plugin_loading'] = False
        data['attention'], data['overall'] = compute_attention(data)
    return data


def _rebuild_state() -> bytes:
    global _state_cache, _state_building, _state_from_disk, _state_rebuild_failures
    with _state_lock:
        generation = _state_generation
    try:
        body = _state()
        with _state_lock:
            if generation == _state_generation:
                if _state_cache:
                    data = _retain_pending_tables(json.loads(body), json.loads(_state_cache[1]),
                                                  time.monotonic()-_state_cache[0])
                    body = json.dumps(data).encode()
                _state_cache = (time.monotonic(), body)
                _state_from_disk = False
                _state_rebuild_failures = 0
                try:
                    _write_snapshot(body)
                except OSError:
                    pass  # persistence is best effort; memory cache still works
        return body
    except Exception as exc:
        with _state_lock:
            _state_rebuild_failures += 1
        print(f"state warm-up: {type(exc).__name__}: {exc}", flush=True)
        return json.dumps(_loading_state()).encode()
    finally:
        with _state_lock:
            _state_building = False


def _cached_state(clock=time.monotonic) -> bytes:
    """Always answer immediately; all probes and state builds run in the background."""
    global _state_building, _state_cache, _state_disk_checked, _state_from_disk
    with _state_lock:
        if not _state_disk_checked:
            _state_disk_checked = True
            if _state_cache is None:
                _state_cache = _read_snapshot()
                _state_from_disk = _state_cache is not None
        cache = _state_cache
        age = max(0, clock()-cache[0]) if cache else 0
        data = json.loads(cache[1]) if cache else _loading_state()
        loading = data.get("loading") or data.get("plugin_loading")
        if not _state_building and (not cache or _state_from_disk or
                                    age >= (1 if loading else STATE_FRESH_SECONDS)):
            _state_building = True
            threading.Thread(target=_rebuild_state, daemon=True, name="agentsmon-state").start()
        # Absolute expiry only when there was never a usable in-memory snapshot.
        if cache and not _state_from_disk and age >= STATE_MAX_AGE_SECONDS and _state_rebuild_failures >= STATE_REBUILD_FAIL_LIMIT:
            data = _loading_state()
        elif cache and _state_from_disk and age >= SNAPSHOT_MAX_AGE_SECONDS:
            data = _loading_state()
        data["state_age_seconds"] = round(age, 3)
        data["stale"] = bool(_state_from_disk or age > 30)
        if _state_from_disk:
            # Disk snapshot is a prior successful build: keep its overall, lock actions, mark stale.
            # Forcing level=loading here is what made /api/state flicker after a plugin timeout.
            data["loading"] = False
            data["plugin_loading"] = False
            for table in data.get("agent_tables", []):
                table["stale"] = True
            for row in data.get("agents", []) + [r for t in data.get("agent_tables", []) for r in t.get("rows", [])]:
                row.pop("row_actions", None)
                row["actions_locked"] = True
                row["actions"] = False
            ov = data.get("overall") if isinstance(data.get("overall"), dict) else {}
            if ov.get("level") == "loading" or not ov.get("level"):
                data["overall"] = {"level": "ok", "text_cs": "Obnovuji stav…",
                                   "summary_cs": "Obnovuji stav z uloženého snímku.", "count": 0, "total": 0}
        elif (cache and age > 30 and not data.get("loading")
              and _state_rebuild_failures >= STATE_REBUILD_FAIL_LIMIT):
            # Only after N consecutive rebuild failures — not merely because a plugin is slow.
            data["overall"] = {
                "level": "warning",
                "text_cs": "Stav se nepodařilo obnovit",
                "summary_cs": "Stav se nepodařilo obnovit",
                "count": 1,
                "total": 1,
            }
        return json.dumps(data).encode()


def invalidate_state_cache() -> None:
    """Discard pre-action state, including any build already in flight; never reload it from disk."""
    global _state_cache, _state_generation, _state_disk_checked, _state_from_disk, _state_rebuild_failures
    with _state_lock:
        _state_cache = None
        _state_generation += 1
        _state_disk_checked = True
        _state_from_disk = False
        _state_rebuild_failures = 0


def _peek_cached_state(clock=time.monotonic) -> tuple[dict, float]:
    """Return ``(state_dict, age_seconds)`` from memory/disk without starting a rebuild."""
    global _state_cache, _state_disk_checked, _state_from_disk
    with _state_lock:
        if not _state_disk_checked:
            _state_disk_checked = True
            if _state_cache is None:
                _state_cache = _read_snapshot()
                _state_from_disk = _state_cache is not None
        cache = _state_cache
        age = max(0.0, clock() - cache[0]) if cache else 0.0
        data = json.loads(cache[1]) if cache else _loading_state()
        return data, age


def _iso_utc(ts) -> str | None:
    if type(ts) not in (int, float):
        return None
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_reserves(tables) -> list:
    """Flatten validated ``row.reserves`` from plugin tables (invalid items already dropped)."""
    out = []
    for table in tables or []:
        if not isinstance(table, dict):
            continue
        for row in table.get("rows") or []:
            if not isinstance(row, dict):
                continue
            items = row.get("reserves")
            if not isinstance(items, list):
                continue
            for item in items:
                try:
                    out.append(plugins.reserve_item(item))
                except ValueError:
                    continue
                if len(out) >= 50:
                    return out
    return out


def _ha_reserve(item: dict) -> dict:
    """Allowlisted reserve for HA (same contract; strings already bounded)."""
    return {k: item.get(k) for k in (
        "kind", "provider", "label", "count", "remaining_usd", "initial_usd",
        "expires_at", "actionable_by", "estimate",
    )}


def _quota_row_freshness(tables, source: str, label: str) -> tuple[bool, int | None]:
    """``(stale, age_s)`` for one quota series; ``age_s`` floored to whole minutes."""
    for table in tables or []:
        if not isinstance(table, dict):
            continue
        for row in table.get("rows") or []:
            if not isinstance(row, dict) or str(row.get("name") or "") != source:
                continue
            age = row.get("age")
            age_s = None
            if type(age) in (int, float) and not isinstance(age, bool) and age >= 0:
                age_s = int(age // 60) * 60
            for cell in (row.get("cells") or {}).values():
                for bar in (cell or {}).get("bars") or []:
                    if str(bar.get("label") or "") != label:
                        continue
                    state = str(bar.get("state") or "").upper()
                    # table["stale"] only means "served while a refresh runs"; it says nothing
                    # about the age of this row's data, so it must not flap the flag.
                    numeric_age = type(age) in (int, float) and not isinstance(age, bool)
                    if state:
                        stale = state in ("STALE", "ZASTARALÉ") or (
                            numeric_age and age > HA_QUOTA_HARD_STALE_SECONDS)
                    else:
                        stale = numeric_age and age > HA_QUOTA_STALE_AFTER_SECONDS
                    return bool(stale), age_s
            stale = bool(
                (type(age) in (int, float) and age > HA_QUOTA_STALE_AFTER_SECONDS)
            )
            return stale, age_s
    return False, None


def build_ha_summary(data: dict, age: float, *, now: float | None = None) -> dict:
    """Stable allowlisted JSON for Home Assistant REST sensors (no actions, paths, or secrets)."""
    now = time.time() if now is None else now
    ov = data.get("overall") if isinstance(data.get("overall"), dict) else {}
    level = ov.get("level") if ov.get("level") in ("ok", "warning", "critical", "loading") else "loading"
    attention = data.get("attention") if isinstance(data.get("attention"), list) else []
    critical_count = sum(1 for a in attention if isinstance(a, dict) and a.get("severity") == "critical")
    attention_count = sum(1 for a in attention if isinstance(a, dict) and a.get("severity") in ("critical", "warning"))
    if attention_count == 0 and type(ov.get("count")) is int:
        attention_count = max(0, ov["count"])
    forecasts = {}
    for f in data.get("forecasts") or []:
        if isinstance(f, dict) and f.get("source") and f.get("label"):
            forecasts[(str(f["source"]), str(f["label"]))] = f
    tables = data.get("agent_tables") or []
    quotas = []
    for item in quota.series(tables, data.get("agents") or []):
        used = item.get("used")
        if used is None:
            continue
        used_f = float(used)
        rem = None
        # Prefer remaining from the live bar when series came from a table row.
        for t in tables:
            for r in t.get("rows") or []:
                if str(r.get("name") or "") != item["source"]:
                    continue
                for cell in (r.get("cells") or {}).values():
                    for b in (cell or {}).get("bars") or []:
                        if str(b.get("label") or "") != item["label"]:
                            continue
                        if type(b.get("remaining")) in (int, float):
                            rem = float(b["remaining"])
        if rem is None:
            rem = max(0.0, 100.0 - used_f)
        fc = forecasts.get((item["source"], item["label"])) or {}
        q_stale, age_s = _quota_row_freshness(tables, item["source"], item["label"])
        entry = {
            "provider": item["source"],
            "window": item["label"],
            "used_pct": round(used_f, 2),
            "remaining_pct": round(float(rem), 2),
            "reset_at": _iso_utc(item.get("reset_at")),
            "exhausted": bool(used_f >= 100.0 or fc.get("exhausted")),
            "will_exhaust_before_reset": bool(fc.get("will_exhaust_before_reset")),
            "stale": q_stale,
        }
        if age_s is not None:
            entry["age_s"] = age_s
        quotas.append(entry)
    agents = []
    for a in data.get("agents") or []:
        if not isinstance(a, dict) or not a.get("name"):
            continue
        agents.append({
            "name": str(a["name"]),
            "model_label": str(a.get("label") or a.get("tag") or a.get("kind") or ""),
            "alive": bool(a.get("alive")),
            "waiting": bool(a.get("waiting")),
        })
    services = []
    for s in data.get("services") or []:
        if not isinstance(s, dict) or not s.get("name"):
            continue
        sla = s.get("sla")
        services.append({
            "name": str(s["name"]),
            "state": str(s.get("state") or "nodata"),
            "sla_24h": round(float(sla), 2) if type(sla) in (int, float) else None,
        })
    qd = data.get("queue") if isinstance(data.get("queue"), dict) else {}
    sm = qd.get("summary") if isinstance(qd.get("summary"), dict) else {}

    def _n(key):
        v = sm.get(key)
        return int(v) if type(v) is int else 0

    pending = _n("queued")
    review = _n("awaiting_pickup")
    gen = data.get("time")
    generated_at = _iso_utc(gen) if type(gen) in (int, float) else _iso_utc(now)
    stale = bool(data.get("stale") or data.get("loading") or age > HA_STALE_AFTER_SECONDS)
    raw_reserves = data.get("reserves")
    if not isinstance(raw_reserves, list):
        raw_reserves = collect_reserves(tables)
    reserves = []
    for item in raw_reserves:
        try:
            reserves.append(_ha_reserve(plugins.reserve_item(item)))
        except ValueError:
            continue
    return {
        "schema": HA_SUMMARY_SCHEMA,
        "overall": level,
        "attention_count": int(attention_count),
        "critical_count": int(critical_count),
        "quotas": quotas,
        "reserves": reserves,
        "agents": agents,
        "services": services,
        "queue": {
            "pending": pending,
            "running": _n("running"),
            "blocked": _n("blocked"),
            "review": review,
        },
        "generated_at": generated_at,
        "stale": stale,
    }


def ha_summary_bytes(clock=time.monotonic, now: float | None = None) -> bytes:
    """Serve the HA summary strictly from cache (never triggers ``_state`` / rebuild)."""
    data, age = _peek_cached_state(clock=clock)
    return json.dumps(build_ha_summary(data, age, now=now), ensure_ascii=False).encode()


def _state_data() -> dict:
    cfg = config.load()
    agents = _agents_state(cfg)
    for a in agents:
        a['id'] = a.get('name', '')
    extra = plugins.collect(cfg, agents)
    hidden = set(extra['hidden_sessions'])
    agents = [a for a in agents if a.get('name') not in hidden]
    for patch in extra['patches']:
        candidates=[(a['id'],a) for a in agents]
        candidates += [(t['id']+':'+a['id'],a) for t in extra['tables'] for a in t['rows']]
        for identity,a in candidates:
            if identity == patch['row_id']:
                a.setdefault('cells', {}).update(patch.get('cells', {}))
                a.update({k:v for k,v in patch.items() if k not in ('row_id','cells')})
    running = sum(1 for a in agents if a.get("alive"))
    services = _service_state(cfg, running)
    services = [s for s in services if s['name'] not in extra['hidden_services']]
    # System-wide current latency = average across every component with a health endpoint
    # (pinned daemons + services), deduped by URL — feeds a "system_latency" metric card.
    lat_by_url: dict[str, int] = {}
    for item in agents + services:
        url, lm = item.get("health_url"), item.get("latency_ms")
        if url and lm is not None:
            lat_by_url.setdefault(url, lm)
    sysavg = round(sum(lat_by_url.values()) / len(lat_by_url)) if lat_by_url else None
    for s in services:
        s["system_latency_ms"] = sysavg
        s["system_latency_n"] = len(lat_by_url)
    from .integrity import status as core_status
    agent_tables = _merge_tables_by_title(extra['tables'])
    link_quota_accounts(agent_tables, agents, extra['patches'])
    resets = upcoming_resets(agent_tables, agents)
    # Quota history + burn-rate forecast + Telegram alerts; each swallows its own errors.
    forecasts = quota.observe(agent_tables, agents)
    # UI "Dojde dřív" / attention use the same gates as Telegram (one source of thresholds).
    _alert_s = alerts.settings(cfg)
    _now = time.time()
    for _f in forecasts:
        _it = {"used": _f.get("used_pct"), "reset_at": _f.get("reset_at"), "label": _f.get("label")}
        _f["actionable"] = bool(alerts.forecast_actionable(_alert_s, _it, _f, _now))
    quota.annotate(agent_tables, agents, resets, forecasts)
    alerts.tick(cfg, agent_tables, agents, forecasts)
    for s in services:
        s["anchor"] = "sluzba-" + _anchor_slug(s.get("name"))
    for t in agent_tables:
        t.setdefault("anchor", "tabulka-" + _anchor_slug(t.get("id") or t.get("title")))
    data = {"time": int(time.time()), "agents": agents,
            "agent_tables": agent_tables,
            "resets": resets, "reserves": collect_reserves(agent_tables),
            "forecasts": forecasts,
            "columns": _merge_columns_by_title(extra['columns']),
            "plugin_errors": extra['errors'], "plugins": extra['plugins'],
            "plugin_loading": extra.get('loading', False),
            "core": core_status(), "services": services,
            "queue": workqueue.get(cfg)}
    try:
        assign_agent_work(agents, data["queue"])
    except Exception:                             # a queue quirk must never break /api/state
        for a in agents:
            a["work"] = None
    data["attention"], data["overall"] = compute_attention(data)
    return data


# ---- "Vyžaduje pozornost" + overall status (server-side, so the page only renders) ----------
ATTENTION_MAX = 6
_SEV_ORDER = {"critical": 0, "warning": 1, "info": 2}
SERVICE_LABELS_CS = {
    "Multi-Agent System Availability": "Dostupnost multiagentního systému",
    "Multi-agent system availability": "Dostupnost multiagentního systému",
    "Telegram Bridge": "Telegram most",
    "LANA Hermes Telegram Lane": "LANA Hermes · Telegram",
}
_STOPPED = ("Stopped (manual)", "Zastaveno (ručně)")


def _cz_plural(n: int, one: str, few: str, many: str) -> str:
    return one if n == 1 else few if 2 <= n <= 4 else many


def _cz_duration(sec) -> str:
    try:
        sec = max(0, int(sec))
    except (TypeError, ValueError):
        return "?"
    d, h, m = sec // 86400, sec % 86400 // 3600, sec % 3600 // 60
    return f"{d} d {h} h" if d else f"{h} h {m} min" if h else f"{max(1, m)} min"


def _bar_exhausted(b: dict) -> bool:
    state = str(b.get("state") or "").upper()
    if state in ("UNAVAILABLE", "NEDOSTUPNÉ", "N/A"):
        return False
    rem, used = b.get("remaining"), b.get("percent")
    return (state in ("VYČERPÁNO", "EXHAUSTED") or (type(rem) in (int, float) and rem <= 0)
            or (type(used) in (int, float) and used >= 100))


LOCAL_TZ = "Europe/Prague"
_CZ_DAYS = ("po", "út", "st", "čt", "pá", "so", "ne")
#: Provider window labels → Czech (the UI never shows "week"/"Included"/ISO UTC).
_CZ_LABELS = {"7d": "týden", "5h": "5 h", "Included": "v ceně", "Actions min": "Minuty Actions",
              "GCP Bonus": "Kredit GCP"}


def cz_label(label) -> str:
    """'Claude week' → 'Claude týden', '7d' → 'týden', 'Included' → 'v ceně'."""
    text = str(label or "").strip()
    if text in _CZ_LABELS:
        return _CZ_LABELS[text]
    text = re.sub(r"\bweek\b", "týden", text)
    return re.sub(r"(?<=\s)5h\b", "5 h", text)


def cz_when(ts, now: float | None = None) -> str:
    """Local (Europe/Prague) moment: today → 'dnes 10:45', tomorrow → 'zítra 07:02',
    otherwise 'pá 6. 11. 16:11' (year only when it differs). Empty string for no timestamp."""
    if type(ts) not in (int, float):
        return ""
    from zoneinfo import ZoneInfo
    tz = ZoneInfo(LOCAL_TZ)
    now = time.time() if now is None else now
    d, today = datetime.fromtimestamp(ts, tz), datetime.fromtimestamp(now, tz).date()
    hm = d.strftime("%H:%M")
    delta = (d.date() - today).days
    if delta == 0:
        return f"dnes {hm}"
    if delta == 1:
        return f"zítra {hm}"
    year = f"{d.year}" if d.year != today.year else ""
    return f"{_CZ_DAYS[d.weekday()]} {d.day}. {d.month}. {year + ' ' if year else ''}{hm}"


def _short_when(ts, now: float) -> str:
    """'10:14' for today, otherwise the full cz_when form."""
    w = cz_when(ts, now)
    return w[5:] if w.startswith("dnes ") else w


def _gh(url) -> str | None:
    return url if isinstance(url, str) and url.startswith("https://github.com/") else None


def attention_mute_key(item: dict) -> str:
    """Stable short key for mute / unmute of a 'K řešení' row."""
    raw = "|".join(str(item.get(k) or "") for k in ("severity", "text_cs", "href", "kind"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def compute_attention(data: dict, now: float | None = None) -> tuple[list, dict]:
    """Everything that needs a human, worst first: ``([{severity, text_cs, href, action}],
    {level, text_cs, count, total})``. ``count`` = critical + warning items (tab title badge);
    the list is capped at ATTENTION_MAX, ``total`` is the uncapped length. Never raises.

    Admin-muted items (``db.attention_mutes``) are dropped for the mute duration.
    """
    now = time.time() if now is None else now
    out: list[dict] = []
    mutes = {}
    try:
        mutes = db.active_mutes(now=int(now))
    except Exception:
        mutes = {}

    seen_keys: set[tuple] = set()

    def add(sev, text, href=None, action=None, **extra):
        item = {"severity": sev, "text_cs": text, "href": href, "action": action, **extra}
        # Dedup by kind + source/window (or full text): each problem appears once in „K řešení“.
        src = str(extra.get("source") or "")
        label = str(extra.get("label") or "")
        kind = str(extra.get("kind") or "")
        if not src and ": " in text:
            src = text.split(": ", 1)[0]
        key = (kind or sev, src, label or text)
        if key in seen_keys:
            return
        seen_keys.add(key)
        item["mute_key"] = attention_mute_key(item)
        if item["mute_key"] in mutes:
            return
        out.append(item)

    try:
        from . import gateway_restart
        for s in data.get("services") or []:
            name = SERVICE_LABELS_CS.get(s.get("name"), s.get("name") or "služba")
            href = "#" + (s.get("anchor") or "services")
            # Active maintenance: do not raise attention for outage of that service.
            if any(int(m.get("start_ts") or 0) <= now < int(m.get("end_ts") or 0)
                   for m in (s.get("maintenance") or [])):
                continue
            lane_action = None
            if s.get("restart_gateway") or gateway_restart.is_lane_service(s):
                lane_action = {
                    "kind": "gateway_restart", "id": "restart_gateway",
                    "name": "Hermes", "label": "Restartovat gateway", "icon": "restart",
                    "profile": s.get("gateway_profile") or gateway_restart.profile_for_name(s.get("name") or "", {}),
                    "lane": s.get("name"),
                }
            if s.get("state") == "outage":
                add("critical", f"{name}: výpadek", href, lane_action)
            elif s.get("state") == "pending":
                add("warning", f"{name}: ověřuji výpadek…", href)
            elif s.get("state") == "stale":
                age = f" (poslední data před {_cz_duration(s.get('data_age'))})" if s.get("data_age") is not None else ""
                add("warning", f"{name}: Zastaralá data{age}", href)
            bad = [r for r in s.get("rows") or [] if r.get("state") == "outage"]
            if bad and s.get("state") != "outage":
                add("warning", f"{name}: {len(bad)} {_cz_plural(len(bad), 'kontrola', 'kontroly', 'kontrol')} ve výpadku"
                    f" ({', '.join(str(r.get('name')) for r in bad[:3])})", href)
        rows = [(a, "#agenti") for a in data.get("agents") or []]
        rows += [(r, "#" + (t.get("anchor") or "plugin-tables")) for t in data.get("agent_tables") or []
                 if t.get("kind") != "quota" for r in t.get("rows") or []]
        for a, href in rows:
            name = a.get("name") or a.get("id") or "agent"
            if a.get("status") in _STOPPED:
                add("info", f"Agent {name}: zastaven ručně", href)
            elif a.get("state") == "pending":
                add("warning", f"Agent {name}: ověřuji výpadek…", href)
            elif not a.get("alive"):
                add("critical", f"Agent {name}: neběží", href)
            elif a.get("needs_login"):
                add("warning", f"Agent {name}: čeká na přihlášení", href)
            elif a.get("waiting"):
                add("warning", f"{name} čeká na vstup", href)
        for t in data.get("agent_tables") or []:
            if t.get("kind") != "quota":
                continue
            for r in t.get("rows") or []:
                exh = [b for c in (r.get("cells") or {}).values() for b in (c or {}).get("bars") or []
                       if _bar_exhausted(b)]
                if not exh:
                    continue
                labels = ", ".join(dict.fromkeys(cz_label(b.get("label") or "okno") for b in exh))
                resets = [b.get("reset_at") for b in exh if type(b.get("reset_at")) is int and b["reset_at"] > now]
                when = [str(b.get("reset_label")) for b in exh if b.get("reset_label") and b.get("reset_label") != "—"]
                text = f"{r.get('name') or r.get('id')}: vyčerpáno {labels}"
                if resets:
                    text += f" – obnova {cz_when(min(resets), now)}"
                elif when:                      # no timestamp, only a period ("měsíc")
                    text += f" ({when[0]})"
                act = next((x for x in r.get("row_actions") or [] if x.get("id") == "redeem_reset"), None)
                action = ({"kind": "row_action", "table": t.get("id"), "row": r.get("id"),
                           "name": r.get("name") or r.get("id"), "id": act.get("id"),
                           "label": act.get("label") or "Uplatnit reset", "icon": act.get("icon") or "reset",
                           "confirm": act.get("confirm") or ""} if act else None)
                add("warning", text, "#" + r["anchor"] if r.get("anchor") else "#plugin-tables", action,
                    reset_at=min(resets) if resets else None, kind="exhausted",
                    source=str(r.get("name") or r.get("id") or ""),
                    label=",".join(dict.fromkeys(str(b.get("label") or "") for b in exh)))
            for r in t.get("rows") or []:
                # A scoped sub-limit (Fable inside the Claude week) only matters at its own cap.
                for c in (r.get("cells") or {}).values():
                    for b in (c or {}).get("bars") or []:
                        cap, used = b.get("cap"), b.get("percent")
                        if (type(cap) in (int, float) and type(used) in (int, float) and used >= cap
                                and not _bar_exhausted(b)):
                            add("warning", f"{r.get('name') or r.get('id')}: {cz_label(b.get('label'))} dosáhl stropu "
                                f"{_cz_pct(cap)}", "#" + r["anchor"] if r.get("anchor") else "#plugin-tables",
                                kind="cap", source=str(r.get("name") or r.get("id") or ""),
                                label=str(b.get("label") or ""))
        _forecast_attention(data, now, add)
        for p in data.get("plugin_errors") or []:
            add("warning", f"Plugin {p.get('name')}: {str(p.get('detail') or 'chyba')[:140]}", "#plugin-errors")
        qd = data.get("queue") or {}
        if qd.get("enabled") and not qd.get("loading"):
            sm, meta, items = qd.get("summary") or {}, qd.get("meta") or {}, qd.get("items") or []
            tracked = [i for i in items if i.get("tracked")]

            def nums(state):
                return ", ".join(f"#{i['issue']}" for i in tracked if i.get("state") == state and i.get("issue"))[:60]

            def one_url(state):
                hits = [i for i in tracked if i.get("state") == state]
                return _gh(hits[0].get("url")) if len(hits) == 1 else None

            n = int(sm.get("failed") or 0)
            if n:
                add("critical", f"Fronta: {n} {_cz_plural(n, 'úloha selhala', 'úlohy selhaly', 'úloh selhalo')}"
                    + (f" ({nums('failed')})" if nums("failed") else ""), one_url("failed") or "#fronta",
                    queue_tab="problem")
            n = int(sm.get("blocked") or 0)
            if n:
                add("warning", f"Fronta: {n} {_cz_plural(n, 'úloha blokována', 'úlohy blokovány', 'úloh blokováno')}"
                    + (f" ({nums('blocked')})" if nums("blocked") else ""), one_url("blocked") or "#fronta",
                    queue_tab="problem")
            red = [i for i in items if (i.get("pr") or {}).get("ci") == "failure"]
            seen = set()
            red = [i for i in red if not (i["pr"].get("number") in seen or seen.add(i["pr"].get("number")))]
            if len(red) == 1:
                pr = red[0]["pr"]
                add("warning", f"PR #{pr.get('number')}: CI selhalo – {str(pr.get('title') or red[0].get('title') or '')[:80]}",
                    _gh(pr.get("url")) or "#fronta", queue_tab="vse")
            elif red:
                add("warning", f"{len(red)} PR s chybou CI ({', '.join('#' + str(i['pr'].get('number')) for i in red[:4])})",
                    "#fronta", queue_tab="vse")
            if meta.get("stale") or meta.get("source_errors"):
                errs = meta.get("source_errors") or []
                add("warning", "Fronta práce: Zastaralá data" + (f" – {str(errs[0])[:120]}" if errs else ""), "#fronta")
            n = int(sm.get("awaiting_pickup") or 0)
            if n:
                add("info", f"Fronta: {n} {_cz_plural(n, 'položka čeká', 'položky čekají', 'položek čeká')} na převzetí",
                    "#fronta", queue_tab="aktivni")
            n = int(sm.get("mismatches") or 0)
            if n:
                add("info", f"Fronta: {n} {_cz_plural(n, 'nesoulad', 'nesoulady', 'nesouladů')} GitHub × supervisor",
                    "#fronta", queue_tab="vse")
    except Exception as exc:                      # the panel must never break /api/state
        add("warning", f"Výpočet upozornění selhal: {type(exc).__name__}", None)
    out.sort(key=lambda x: _SEV_ORDER.get(x["severity"], 9))       # stable: keeps source order
    crit = sum(1 for x in out if x["severity"] == "critical")
    warn = sum(1 for x in out if x["severity"] == "warning")
    info = sum(1 for x in out if x["severity"] == "info")
    count = crit + warn
    count_cs = str(count)
    heading = " · ".join(part for part in (
        f"{crit} {_cz_plural(crit, 'kritický problém', 'kritické', 'kritických')}" if crit else "",
        f"{warn} upozornění" if warn else "") if part) or "Vše v provozu"
    overall: dict = {"level": "critical" if crit else "warning" if warn else "ok", "text_cs": heading}
    overall.update(count=count, total=len(out), critical=crit, warning=warn, info=info, count_cs=count_cs,
                   summary_cs=_summary_sentence(out, crit, warn, info))
    # First load only: no agents/services/tables yet. After the first successful publish (retained
    # stale tables count), a slow/timeouting plugin is a warning — never global loading.
    has_content = bool(data.get("agents") or data.get("services") or data.get("agent_tables"))
    if (data.get("loading") or data.get("plugin_loading")) and not crit and not has_content:
        overall.update(level="loading", text_cs="Načítám…",
                       summary_cs="Načítám kvóty a stav pluginů – výsledek se ještě může změnit.")
    return out, overall


def _cz_pct(v) -> str:
    """One percent format everywhere: '97 %', '6,5 %'."""
    try:
        v = float(v)
    except (TypeError, ValueError):
        return "?"
    return (f"{v:.0f}" if abs(v - round(v)) < 0.05 else f"{v:.1f}".replace(".", ",")) + "\u00a0%"


def _summary_sentence(items: list, crit: int, warn: int, info: int) -> str:
    """One sentence for the header: what is wrong, worst first."""
    if not (crit or warn):
        return "Vše běží, nic nečeká na tebe." if not info else f"Vše běží; {info} {_cz_plural(info, 'informace', 'informace', 'informací')} k přečtení."
    bits = []
    for kind in ("exhausted", "forecast"):
        item = next((i for i in items if i.get("kind") == kind), None)
        if item:
            text = item["text_cs"]
            if kind == "exhausted":
                name, _, detail = text.partition(":")
                reset = detail.partition("obnova ")[2]
                bits.append(name + " vyčerpán" + (" do " + reset if reset else ""))
            else:
                bits.append(text.split(" dojde")[0] + " dojde před obnovou")
    failed = next((i for i in items if "úloha selhala" in i["text_cs"] or "úlohy selhaly" in i["text_cs"]), None)
    if failed:
        bits.append(failed["text_cs"].replace("Fronta: ", "").split(" (")[0])
    if not bits:
        bits = [i["text_cs"] for i in items if i["severity"] != "info"][:2]
    return "; ".join(bits[:3]) + "."


def _forecast_attention(data: dict, now: float, add) -> None:
    """Burn-rate forecasts that run out BEFORE the window resets are 'at risk' items:
    'Codex · agentops 5h dojde ~10:14, obnova 10:45'. Sub-limits (with their own cap) and
    windows already exhausted are skipped. Same actionability gates as Telegram alerts
    (``forecast_min_span_seconds``, ``forecast_min_elapsed_fraction``, …)."""
    from . import alerts
    s = alerts.settings(config.load())
    subs = {(str(r.get("name") or "").strip(), b.get("label"))
            for t in data.get("agent_tables") or [] for r in t.get("rows") or []
            for c in (r.get("cells") or {}).values() for b in (c or {}).get("bars") or []
            if isinstance(b, dict) and b.get("cap") is not None}
    anchors = {str(r.get("name") or "").strip(): r.get("anchor")
               for t in data.get("agent_tables") or [] for r in t.get("rows") or []}
    exhausted = {(str(r.get("name") or "").strip(), str(b.get("label") or ""))
                 for t in data.get("agent_tables") or [] for r in t.get("rows") or []
                 for c in (r.get("cells") or {}).values() for b in (c or {}).get("bars") or []
                 if isinstance(b, dict) and _bar_exhausted(b)}
    for f in data.get("forecasts") or []:
        if not isinstance(f, dict) or not f.get("will_exhaust_before_reset") or f.get("exhausted"):
            continue
        if (f.get("source"), f.get("label")) in subs:
            continue
        if (str(f.get("source") or "").strip(), str(f.get("label") or "")) in exhausted:
            continue
        ex, rs = f.get("exhaust_at"), f.get("reset_at")
        if type(ex) not in (int, float) or ex <= now:
            continue
        it = {"used": f.get("used_pct"), "reset_at": f.get("reset_at"), "label": f.get("label")}
        if not alerts.forecast_actionable(s, it, f, now):
            continue
        text = f"{f.get('source')} {cz_label(f.get('label'))} dojde ~{_short_when(ex, now)}"
        if type(rs) in (int, float):
            text += f", obnova {_short_when(rs, now)}"
        anchor = anchors.get(str(f.get("source") or "").strip())
        add("warning", text, "#" + anchor if anchor else "#kvoty", kind="forecast",
            exhaust_at=int(ex), reset_at=int(rs) if type(rs) in (int, float) else None,
            source=str(f.get("source") or ""), label=str(f.get("label") or ""))


# ---- "pracuje na #N": which queue item each agent is working on (deterministic, never guessed) ----
#: Queue states that can belong to an agent, best first. Done/failed items are history, not work.
WORK_STATES = ("running", "awaiting_pickup", "blocked", "queued")
#: worker/lane token (lowercase alnum, suffix-stripped) → agent ``kind`` for kinds that run once.
WORKER_KINDS = {"cursor": "cursor", "claude": "claude-code", "claudecode": "claude-code",
                "codex": "codex", "antigravity": "antigravity", "agy": "antigravity",
                "gemini": "antigravity"}
_WORKER_SUFFIXES = ("json", "cli", "agent", "worker", "lane")


def _norm_token(value) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def _worker_key(worker) -> str:
    n = _norm_token(worker)
    for suf in _WORKER_SUFFIXES:
        if n.endswith(suf) and len(n) > len(suf):
            n = n[: -len(suf)]
    return n


def _agents_for_worker(worker, agents: list) -> list:
    """Agents a ``worker:`` label / supervisor lane refers to: exact agent name first
    (``worker:lana`` → LANA), then the agent kind (``cursor_json`` → the Cursor agent)."""
    raw, key = _norm_token(worker), _worker_key(worker)
    if not key:
        return []
    named = [a for a in agents if _norm_token(a.get("name")) in (raw, key)]
    if named:
        return named
    kind = WORKER_KINDS.get(key)
    return [a for a in agents if kind and str(a.get("kind") or "").lower() == kind]


def _agents_for_profile(profile, agents: list) -> list:
    """``profile:lana`` without a worker = the Hermes profile daemon itself (``LANA (Hermes)``)."""
    p = _norm_token(profile)
    return [a for a in agents if p and a.get("kind") == "daemon"
            and _norm_token(a.get("name")) == p + "hermes"]


def assign_agent_work(agents: list, queue: dict | None) -> None:
    """Set ``agent["work"] = {issue, kind, url, title, state, state_label_cs}`` or ``None``.

    An item maps to an agent through its explicit worker (label ``worker:`` or the supervisor
    lane); only items without any worker fall back to ``profile:``. Anything that maps to zero or
    several agents is skipped, and an agent with several items in its best state gets ``None`` —
    the dashboard never guesses."""
    for a in agents:
        a["work"] = None
    qd = queue or {}
    if not qd.get("enabled"):
        return
    picked: dict[int, tuple] = {}
    for it in qd.get("items") or []:
        if not isinstance(it, dict) or it.get("state") not in WORK_STATES or not it.get("tracked"):
            continue
        task = it.get("task") or {}
        workers = [w for w in (it.get("worker"), task.get("lane")) if w]
        targets: list = []
        for w in workers:
            targets = _agents_for_worker(w, agents)
            if targets:
                break
        if not workers and it.get("profile"):
            targets = _agents_for_profile(it.get("profile"), agents)
        if len(targets) != 1:
            continue
        picked.setdefault(id(targets[0]), (targets[0], []))[1].append(it)
    for agent, items in picked.values():
        best = min(WORK_STATES.index(i["state"]) for i in items)
        top = [i for i in items if WORK_STATES.index(i["state"]) == best]
        if len(top) != 1:
            continue
        i = top[0]
        num = i.get("issue") or (i.get("pr") or {}).get("number")
        agent["work"] = {"issue": num if isinstance(num, int) else None, "kind": i.get("kind"),
                         "url": _gh(i.get("url")), "title": str(i.get("title") or "")[:160],
                         "state": i.get("state"), "state_label_cs": i.get("state_label_cs")}


def upcoming_resets(tables: list, agents: list, now: float | None = None, limit: int = 24) -> list:
    """Every quota window with a known future reset, soonest first — one entry per window.

    Provider tables are the source of truth (one row per account); agent rows only repeat the
    same windows as compact gauges, so they are used solely for windows no table carries.
    A window counts as exhausted when nothing remains — that is the reset worth waiting for.
    """
    now = time.time() if now is None else now
    out, seen = [], set()
    sources = [(r, True) for t in tables or [] for r in t.get("rows", [])] + [(a, False) for a in agents or []]
    for row, primary in sources:
        for cell in (row.get("cells") or {}).values():
            for b in (cell or {}).get("bars") or []:
                ts = b.get("reset_at")
                if type(ts) is not int or ts <= now:
                    continue
                key = (round(float(b.get("percent") or 0), 1), ts // 60)
                if key in seen and not primary:
                    continue
                name = (row.get("name") or "").strip()
                ident = (name, b.get("label"), ts // 60)
                if ident in seen:
                    continue
                seen.add(ident); seen.add(key)
                rem = b.get("remaining")
                used = b.get("percent")
                state = str(b.get("state") or "").upper()
                out.append({
                    "source": name, "label": b.get("label") or "", "reset_at": ts,
                    "reset_label": b.get("reset_label") or "", "percent": used, "remaining": rem,
                    "state": state,
                    "exhausted": state == "VYČERPÁNO" or (type(rem) in (int, float) and rem <= 0)
                                 or (type(used) in (int, float) and used >= 100),
                })
    out.sort(key=lambda e: (e["reset_at"], e["source"], e["label"]))
    return out[:limit]


def _bar_signature(cells) -> set:
    """Identify quota windows across rows: (reset minute, rounded used %) — or the bar title when
    a window has no reset (credits). Plugin patches copy the provider row's windows onto agent
    rows (sometimes relabelled, e.g. "Claude 5h" → "5h"), so labels alone do not match."""
    sig = set()
    for cell in (cells or {}).values():
        for b in (cell or {}).get("bars") or []:
            ts = b.get("reset_at")
            if type(ts) is int and ts > 0:
                try:
                    sig.add(("r", ts // 60, round(float(b.get("percent") or 0))))
                except (TypeError, ValueError):
                    continue
            elif b.get("title"):
                sig.add(("t", str(b["title"])))
    return sig


def _anchor_slug(text: str) -> str:
    ascii_ = unicodedata.normalize("NFKD", str(text or "")).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", ascii_.lower()).strip("-") or "ucet"


def link_quota_accounts(tables: list, agents: list, patches: list) -> None:
    """Mark quota tables (``kind: "quota"``) and link each agent to the provider row (account)
    whose windows a plugin patch copied onto it — so the UI shows one account chip per agent and
    the windows once, in the account card. Adds ``anchor`` + ``used_by`` to provider rows and
    ``quota_account`` to agents; the plugin API and the copied ``cells`` stay untouched.
    An agent without patches falls back to a unique exact name match (agent "Cursor" ↔ row
    labelled "Cursor")."""
    rows, anchors = [], set()
    for t in tables or []:
        quota_rows = [r for r in t.get("rows") or [] if _bar_signature(r.get("cells"))]
        if not quota_rows:
            continue
        t["kind"] = "quota"
        for r in t.get("rows") or []:
            base = "kvota-" + _anchor_slug(r.get("id") or r.get("name"))
            anchor, n = base, 2
            while anchor in anchors:
                anchor, n = f"{base}-{n}", n + 1
            anchors.add(anchor)
            r["anchor"], r["used_by"] = anchor, []
        rows += [(t, r, _bar_signature(r.get("cells"))) for r in quota_rows]
    if not rows:
        return
    for a in agents or []:
        applied = [p for p in patches or [] if p.get("row_id") == a.get("id") and p.get("cells")]
        sig = set().union(*(_bar_signature(p["cells"]) for p in applied)) if applied else set()
        best, score, via = None, 0, "patch"
        for t, r, rsig in rows:
            n = len(sig & rsig)
            if n > score:
                best, score = (t, r), n
        if best is None and not applied:
            name = (a.get("name") or "").strip().casefold()
            hits = [(t, r) for t, r, _ in rows
                    if name and name in ((r.get("label") or "").strip().casefold(),
                                         (r.get("name") or "").split("·")[0].strip().casefold())]
            if len(hits) == 1:
                best, via = hits[0], "name"
        if best:
            t, r = best
            r["used_by"].append(a.get("name") or a.get("id") or "")
            a["quota_account"] = {"table": t.get("id"), "row": r.get("id"), "name": r.get("name") or "",
                                  "anchor": r["anchor"], "via": via, "shared_with": r["used_by"]}


def _merge_columns_by_title(columns: list) -> list:
    """Collapse plugin columns that share a display title (e.g. two plugins both emit 5h)."""
    out, index = [], {}
    for col in columns or []:
        title = col.get("title") or col.get("id")
        if title in index:
            prev = out[index[title]]
            aliases = list(prev.get("aliases") or [prev["id"]])
            if col["id"] not in aliases:
                aliases.append(col["id"])
            prev["aliases"] = aliases
        else:
            index[title] = len(out)
            item = dict(col)
            item["aliases"] = [col["id"]]
            out.append(item)
    return out


def _merge_tables_by_title(tables: list) -> list:
    """One Provider-quotas section even when Codex + Cursor plugins both contribute."""
    out, index = [], {}
    for table in tables or []:
        title = table.get("title") or table.get("id")
        if title in index:
            prev = out[index[title]]
            prev["rows"] = list(prev.get("rows") or []) + list(table.get("rows") or [])
            notes = [n for n in (prev.get("note"), table.get("note")) if n]
            if notes:
                prev["note"] = " ".join(dict.fromkeys(notes))
            prev["up"] = bool(prev.get("up", True) and table.get("up", True))
            if table.get("error"):
                prev["error"] = ((prev.get("error") or "") + " " + table["error"]).strip()
        else:
            index[title] = len(out)
            out.append(dict(table))
    return out


def _quota_loop(stop: threading.Event, interval: int = 60) -> None:
    """Build the state in the background so quota history and alerts keep running with no browser
    open. The state builder is cheap (plugins are cached and refreshed off-thread)."""
    while not stop.is_set():
        _cached_state()
        if stop.wait(interval):
            return


def _warm_plugins(tries: int = 10, pause: float = 2.0) -> bool:
    """Build the state once at startup (starts the off-thread plugin refresh) and wait until it lands."""
    for _ in range(tries):
        try:
            data = json.loads(_rebuild_state())
            if not data.get("plugin_loading"):
                return True
        except Exception as exc:              # warm-up is best effort
            print(f"plugin warm-up: {type(exc).__name__}: {exc}", flush=True)
            return False
        time.sleep(pause)
    return False


def _probe_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            probe.probe_once(config.load())
        except Exception:
            pass
        stop.wait(int(config.load().get("probe", {}).get("interval_seconds", 60)))


_STATIC_ROOT = Path(__file__).parent / "static"
_STATIC_ASSETS = {"/static/dashboard.css": ((_STATIC_ROOT / "dashboard.css").read_bytes(),
                                              "text/css; charset=utf-8")}
_STATIC_ASSETS.update({"/static/logos/" + p.name: (p.read_bytes(), "image/svg+xml")
                       for p in (_STATIC_ROOT / "logos").glob("*.svg")})


@lru_cache(maxsize=32)
def _encoded_resource(body, compressed):
    return (gzip.compress(body, mtime=0) if compressed else body,
            'W/"' + hashlib.sha256(body).hexdigest() + '"')


def _loopback(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


def require_auth_or_die(host: str, cfg: dict) -> None:
    """Require login off-loopback unless an administrator opts into a private LAN bind.

    The LAN exception requires a specific RFC1918 IPv4 address and an actual boolean;
    administrators must restrict incoming clients with the host firewall.
    Use ``agentsmon setup`` to review bind/auth options.
    """
    auth = cfg.get("dashboard", {}).get("auth") or {}
    if _loopback(host) or (auth.get("user") and auth.get("pwhash")):
        return
    if cfg.get("dashboard", {}).get("allow_unauthenticated_lan") is True:
        try:
            address = ipaddress.IPv4Address(host)
            if any(address in ipaddress.IPv4Network(network) for network in
                   ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
                return
        except ipaddress.AddressValueError:
            pass
    raise SystemExit(
        f"refusing to listen on {host} without dashboard.auth (user + pwhash) in the config — "
        "the page can stop and restart agents. Bind 127.0.0.1 or set the password via `agentsmon setup`."
    )


def serve(host: str, port: int) -> None:
    # Bring an older config up to the current schema on startup (e.g. fold per-daemon availability
    # cards into the synthetic Multi-Agent System card). The dashboard restarts on every update,
    # so this self-heals existing installs without needing a special migration step.
    try:
        from . import wizard
        cfg0 = config.load()
        if wizard.migrate_config(cfg0):
            config.save(cfg0)
    except Exception:
        pass
    cfg = config.load()
    server = make_server(host, port, cfg)
    print(f"Agents Monitoring dashboard → http://{host}:{port}  (Ctrl-C to stop)")
    if cfg.get("services"):
        threading.Thread(target=_probe_loop, args=(threading.Event(),), daemon=True).start()
    quota.start()
    alerts.start()
    workqueue.start(cfg)      # GitHub/supervisor work queue: background cache, no-op when disabled
    threading.Thread(target=_quota_loop, args=(threading.Event(), BACKGROUND_REFRESH_SECONDS), daemon=True,
                     name="agentsmon-quota").start()

    write_pidfile()
    server.serve_forever()


def _metrics_token(dcfg: dict) -> str:
    tok = dcfg.get("metrics_token")
    if not tok and dcfg.get("metrics_token_file"):
        try:
            tok = Path(os.path.expanduser(str(dcfg["metrics_token_file"]))).read_text(encoding="utf-8")
        except OSError:
            tok = None
    return tok.strip() if isinstance(tok, str) else ""


_MSG_421 = ("421 Misdirected Request – neznámá adresa v hlavičce Host. Dashboard otevřete přes jeho "
            "IP adresu nebo název stroje (případně ji doplňte do dashboard.allowed_hosts).\n").encode("utf-8")
_POST_REJECT_MSG = {
    "x-agentsmon": "Chybí hlavička X-Agentsmon (požadavek z cizí stránky?).",
    "sec-fetch-site": "Požadavek z cizí stránky byl odmítnut (Sec-Fetch-Site).",
    "origin": "Požadavek z cizího původu byl odmítnut (Origin).",
}


def make_server(host: str, port: int, cfg: dict):
    """Same handler for production and isolated HTTP acceptance tests."""
    import sys
    from urllib.parse import urlsplit, parse_qs
    dcfg = cfg.get("dashboard", {}) or {}
    auth_mode = check_auth_mode(host, dcfg)
    ts_mode = auth_mode == "tailscale"
    if not ts_mode:
        require_auth_or_die(host, cfg)
    elif not _login_set(dcfg.get("admins")):
        print("VAROVÁNÍ: dashboard.auth_mode=tailscale bez dashboard.admins – nikdo nemůže spouštět akce.",
              file=sys.stderr)
    step_up = dcfg.get("step_up", ts_mode) is True
    confirms = ConfirmTokens(dcfg.get("confirm_ttl_seconds", 120))
    poll = dcfg.get("poll_seconds", 15)
    page = PAGE.replace("POLL", str(poll)).encode()
    auth = (dcfg.get("auth") or {}) if not ts_mode else {}
    auth_user, auth_hash = auth.get("user"), auth.get("pwhash")
    if auth_user and is_legacy_hash(auth_hash):
        print("VAROVÁNÍ: dashboard.auth.pwhash je starý nesolený SHA-256 – nastavte heslo znovu přes "
              "`agentsmon setup` (uloží se jako scrypt).", file=sys.stderr)
    metrics_token = _metrics_token(dcfg)
    limiter = _RateLimiter(dcfg.get("post_rate_per_min", 10))

    class Handler(BaseHTTPRequestHandler):
        timeout = 15                      # slowloris: a stalled client frees its thread after 15 s
        server_version = "AgentsMonitoring"
        sys_version = ""

        def log_message(self, *a):
            pass

        def end_headers(self):
            for k, v in SECURITY_HEADERS:
                self.send_header(k, v)
            path = urlsplit(getattr(self, "path", "") or "").path
            # The page embeds the role/identity and the action JS, so a cached copy (e.g. a phone
            # tab left open on the old LAN address) must never be reused.
            if (path.startswith("/api/") and not getattr(self, "_cache_revalidate", False)) or path in ("/metrics", "/", "/index.html"):
                self.send_header("Cache-Control", "no-store")
            super().end_headers()

        def _reply(self, status, body: bytes, ctype="application/json", extra=()):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for k, v in extra:
                self.send_header(k, v)
            if status != 304:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _resource(self, body, ctype, cache=None):
            accepts = self.headers.get("Accept-Encoding", "")
            compressed = any(part.split(";", 1)[0].strip().lower() == "gzip"
                             and not re.search(r";\s*q=0(?:\.0*)?(?:\s|$)", part)
                             for part in accepts.split(","))
            body, etag = _encoded_resource(body, compressed)
            extra = [("Vary", "Accept-Encoding")]
            if compressed:
                extra.append(("Content-Encoding", "gzip"))
            if cache:
                self._cache_revalidate = True
                extra.extend((("Cache-Control", cache), ("ETag", etag)))
                tags = self.headers.get("If-None-Match", "").split(",")
                if any(t.strip().removeprefix("W/") in ("*", etag[2:]) for t in tags):
                    return self._reply(304, b"", ctype, extra)
            return self._reply(200, body, ctype, extra)

        def _denied(self):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Agents Monitoring"')
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _host_ok(self, audited=False) -> bool:
            hosts = self.headers.get_all("Host") or []
            if len(hosts) == 1 and _host_allowed(hosts[0], self.server.agentsmon_allowed_hosts):
                return True
            if audited:
                self._audit(421, "rejected", "host")
            self._reply(421, _MSG_421, "text/plain; charset=utf-8")
            return False

        def _audit(self, status, result, reason=None, params=None, message=None):
            p = params if isinstance(params, dict) else {}
            entry = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "client_ip": self.client_address[0] if self.client_address else None,
                "user": getattr(self, "_audit_user", None),
                "role": (getattr(self, "_ident", None) or {}).get("role"),
                "source": (getattr(self, "_ident", None) or {}).get("source"),
                "user_agent": _clip(self.headers.get("User-Agent"), 200),
                "route": _clip(urlsplit(self.path).path, 200),
            }
            for k in ("name", "table", "row", "action"):
                v = p.get(k)
                entry[k] = _clip(v, 240) if isinstance(v, str) else None
            if p.get("confirmed"):
                entry["confirmed"] = True
            entry.update({"status": status, "result": result})
            if reason:
                entry["reason"] = reason
            if reason == "host":
                entry["host"] = _clip(self.headers.get("Host"), 200)
            if message is not None:
                entry["message"] = _clip(message, 300)
            audit(entry)

        def _post_fail(self, status, reason, message, params=None, extra=()):
            self._audit(status, "rejected", reason, params, message)
            body = json.dumps({"ok": False, "error": reason, "message": message}, ensure_ascii=False).encode()
            self._reply(status, body, "application/json", extra)

        def _identify(self) -> bool:
            """Set ``self._ident``; on refusal reply 403 (Czech) and return False."""
            if not ts_mode:
                basic = _basic_credentials(self.headers.get("Authorization")) if auth_user else None
                self._ident = {"role": "admin", "user": basic[0] if basic else None, "name": "",
                               "source": "basic" if auth_user else "open", "reason": None}
                return True
            self._ident = tailscale_identity(self.headers, self.client_address[0], dcfg)
            self._audit_user = _clip(self._ident["user"], 254)
            if self._ident["role"]:
                return True
            login = self._ident["user"]
            msg = (f"Účet {login} nemá přístup k Monitorování agentů. Požádejte správce o doplnění do "
                   "dashboard.viewers." if login else
                   "Přístup jen pro přihlášené uživatele tailnetu (Tailscale Serve, bez tagovaného zařízení).")
            self._audit(403, "rejected", self._ident["reason"])
            if urlsplit(self.path).path.startswith("/api/") or self.command == "POST":
                body = json.dumps({"ok": False, "error": "forbidden", "message": msg}, ensure_ascii=False).encode()
                self._reply(403, body)
            else:
                import html as _html
                body = ('<!doctype html><html lang="cs"><meta charset="utf-8"><title>Přístup odepřen</title>'
                        '<body style="font-family:sans-serif;margin:2em"><h1>Přístup odepřen</h1><p>'
                        + _html.escape(msg) + '</p></body></html>').encode()
                self._reply(403, body, "text/html; charset=utf-8")
            return False

        def _page(self) -> bytes:
            import html as _html
            ident = self._ident
            role = ident["role"]
            if ident["source"] == "tailscale":
                who = f"{ident['user']} · {ROLE_CS[role]}"
            elif ident["source"] == "loopback":
                who = f"místní přístup · {ROLE_CS[role]}"
            elif ident["source"] == "basic" and ident["user"]:
                who = f"{ident['user']} · {ROLE_CS[role]}"
            else:
                who = ""
            return (page.replace(b"__AGENTSMON_ROLE__", role.encode())
                        .replace(b"__AGENTSMON_WHO__", _html.escape(_clip(who, 300)).encode()))

        def _ha_forbidden(self):
            msg = "Tento uzel smí jen read-only souhrn /api/ha/summary (role ha-readonly)."
            self._audit(403, "rejected", "ha-readonly")
            self._reply(403, json.dumps({"ok": False, "error": "forbidden", "message": msg},
                                        ensure_ascii=False).encode())

        def do_GET(self):
            self._audit_user = None
            if not self._host_ok():
                return
            if not self._identify():
                return
            path = urlsplit(self.path).path
            if self._ident["role"] == "ha-readonly" and path != HA_SUMMARY_PATH:
                return self._ha_forbidden()
            is_metrics = self.path == "/metrics" or self.path.startswith("/metrics?")
            bearer = False
            if is_metrics and metrics_token:
                bearer = _bearer_ok(self.headers.get("Authorization"), metrics_token)
                if not bearer and not _loopback_peer(self.client_address[0]):
                    return self._reply(401, "Chybí platný token pro /metrics.\n".encode("utf-8"),
                                       "text/plain; charset=utf-8",
                                       (("WWW-Authenticate", 'Bearer realm="agentsmon-metrics"'),))
            if not bearer and auth_user and auth_hash and not _auth_ok(self.headers.get("Authorization"),
                                                                       auth_user, auth_hash):
                return self._denied()
            if path == HA_SUMMARY_PATH:
                if not ha_readonly_nodes(dcfg):
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                return self._resource(ha_summary_bytes(), "application/json", "private, no-cache")
            if self.path == "/api/whoami":
                i = self._ident
                body = json.dumps({"user": i["user"], "name": i["name"] or None, "role": i["role"],
                                   "role_cs": ROLE_CS.get(i["role"]), "source": i["source"],
                                   "auth_mode": auth_mode}, ensure_ascii=False).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
            elif self.path.startswith("/api/state"):
                return self._resource(_cached_state(), "application/json", "private, no-cache")
            elif is_metrics:
                body = metrics.render(json.loads(_cached_state())).encode()
                self.send_response(200)
                self.send_header("Content-Type", metrics.CONTENT_TYPE)
            elif self.path == "/" or self.path.startswith("/index"):
                return self._resource(self._page(), "text/html; charset=utf-8")
            elif path in _STATIC_ASSETS:
                body, ctype = _STATIC_ASSETS[path]
                return self._resource(body, ctype, "public, no-cache")
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self._audit_user = None
            if not self._host_ok(audited=True):
                return
            if not self._identify():
                return
            if self._ident["role"] == "ha-readonly":
                return self._ha_forbidden()
            if not limiter.allow(self._ident["user"] or self.client_address[0]):
                return self._post_fail(429, "rate-limit", "Příliš mnoho akcí za sebou – zkuste to za chvíli.",
                                       extra=(("Retry-After", "10"),))
            if auth_user and auth_hash:
                if not _auth_ok(self.headers.get("Authorization"), auth_user, auth_hash):
                    self._audit(401, "rejected", "auth")
                    return self._denied()
                self._audit_user = _clip((_basic_credentials(self.headers.get("Authorization")) or ("",))[0], 120)
            parsed = urlsplit(self.path)
            if parsed.path != "/api/agent/action":
                self._audit(404, "rejected", "not-found")
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            reason = _post_rejection(self.headers, self.server.agentsmon_allowed_hosts)
            if reason:
                return self._post_fail(403, reason, _POST_REJECT_MSG[reason])
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return self._post_fail(415, "content-type", "Požadavek musí být application/json.")
            try: length = int(self.headers.get("Content-Length", 0) or 0)
            except ValueError: length = -1
            if not 0 <= length <= 16384:
                return self._post_fail(413, "length", "Neplatná délka požadavku.")
            raw = self.rfile.read(length) if length else b""
            try:
                params = json.loads(raw or b"{}")
            except ValueError:
                params = None
            if not isinstance(params, dict):
                return self._post_fail(400, "json", "Neplatné JSON tělo požadavku.")
            qs = parse_qs(parsed.query)
            name = params.get("name") or (qs.get("name", [None])[0])
            act = params.get("action") or (qs.get("action", [None])[0])
            table, row = params.get('table'), params.get('row')
            profile = params.get("profile")
            logged = {"name": name, "table": table, "row": row, "action": act}
            if self._ident["role"] != "admin":
                return self._post_fail(403, "role", "Akce smí spouštět jen správce (vaše role: "
                                       + ROLE_CS.get(self._ident["role"], "?") + ").", logged)
            if table is not None and not all(isinstance(x,str) and 0<len(x)<=240 for x in (table,row,act)):
                return self._post_fail(400, "params", "Neplatné parametry akce.", logged)
            from . import gateway_restart as gw
            if act == "restart_gateway":
                name = name if isinstance(name, str) and name else "Hermes"
                logged["name"] = name
            gw_profile = gw.normalize_profile(profile or gw.profile_for_name(name or "", cfg))
            if act == "restart_gateway":
                logged["profile"] = gw_profile
            # Gateway restart always needs step-up (even when dashboard.step_up is off).
            want_step = needs_step_up(act, table, dcfg) and (
                table is not None or isinstance(name, str) or act == "restart_gateway")
            if want_step and (step_up or act == "restart_gateway"):
                if act == "restart_gateway":
                    target = ("Hermes", gw_profile)
                else:
                    target = (table, row) if table is not None else (name,)
                user = self._ident["user"] or ""
                presented = self.headers.get("X-Agentsmon-Confirm")
                if not presented:
                    if act == "restart_gateway":
                        wait = gw.cooldown_remaining()
                        if wait > 0:
                            mins = max(1, (wait + 59) // 60)
                            msg = f"Další restart gateway až za {mins} min."
                            gw.log_action({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                           "user": user, "action": act, "profile": gw_profile,
                                           "precheck": None, "result": "rate-limit", "message": msg})
                            return self._post_fail(429, "gateway-cooldown", msg, logged,
                                                   extra=(("Retry-After", str(wait)),))
                        pre = gw.precheck(gw_profile)
                        summary = gw.confirm_summary(pre, cfg)
                        gw.log_action({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                       "user": user, "action": act, "profile": gw_profile,
                                       "precheck": pre.get("status"), "result": "confirm-required",
                                       "message": pre.get("message_cs")})
                    else:
                        summary = step_up_summary(act, name, table, row)
                    tok = confirms.issue(user, act, target)
                    self._audit(428, "confirm-required", None, logged, summary)
                    return self._reply(428, json.dumps({
                        "ok": False, "error": "confirm-required", "confirm_token": tok,
                        "expires_in": int(confirms.ttl), "summary": summary,
                        "message": "Akce vyžaduje potvrzení.",
                        **({"precheck": {"status": pre.get("status"), "helps": pre.get("helps"),
                                         "message_cs": pre.get("message_cs")}}
                           if act == "restart_gateway" else {})}, ensure_ascii=False).encode())
                why = confirms.redeem(presented.strip(), user, act, target)
                if why:
                    return self._post_fail(403, "confirm-" + why, "Potvrzení je neplatné nebo vypršelo – "
                                           "spusťte akci znovu.", logged)
                logged["confirmed"] = True
            if table is not None:
                ok, msg = plugins.manager(config.load()).action(table,row,act)
                body = json.dumps({'ok':ok,'message':msg}).encode()
                status = 200 if ok else 409
            elif act == "mute_attention":
                user = self._ident["user"] or ""
                mute_key = params.get("mute_key")
                try:
                    hours = float(params.get("hours") or 4)
                except (TypeError, ValueError):
                    hours = 4.0
                if not isinstance(mute_key, str) or not 8 <= len(mute_key) <= 64:
                    return self._post_fail(400, "params", "Neplatný klíč ztlumení.", logged)
                try:
                    row = db.mute_attention(mute_key, hours, user=user,
                                            text_cs=str(params.get("name") or "")[:240])
                    ok, msg = True, f"Ztlumeno na {row['hours']:g} h"
                except Exception as exc:
                    ok, msg = False, str(exc)
                gw.log_action({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                               "user": user, "action": act, "mute_key": mute_key,
                               "hours": hours, "result": "ok" if ok else "error",
                               "message": _clip(msg, 240)})
                body = json.dumps({"ok": ok, "message": msg}, ensure_ascii=False).encode()
                status = 200 if ok else 500
            elif act == "restart_gateway":
                user = self._ident["user"] or ""
                wait = gw.cooldown_remaining()
                if wait > 0:
                    mins = max(1, (wait + 59) // 60)
                    msg = f"Další restart gateway až za {mins} min."
                    gw.log_action({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                   "user": user, "action": act, "profile": gw_profile,
                                   "precheck": None, "result": "rate-limit", "message": msg})
                    return self._post_fail(429, "gateway-cooldown", msg, logged,
                                           extra=(("Retry-After", str(wait)),))
                pre = gw.precheck(gw_profile)
                try:
                    ok, msg = gw.perform(cfg)
                except Exception as exc:
                    ok, msg = False, str(exc)
                if ok:
                    gw.mark_restart()
                lane = gw.lane_service_name(cfg)
                gw.log_action({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                               "user": user, "action": act, "profile": gw_profile,
                               "precheck": pre.get("status"),
                               "result": "ok" if ok else "error", "message": _clip(msg, 240)})
                body = json.dumps({"ok": ok, "message": msg, "lane": lane,
                                   "precheck": {"status": pre.get("status"), "helps": pre.get("helps"),
                                                "message_cs": pre.get("message_cs")}},
                                  ensure_ascii=False).encode()
                status = 200 if ok else 500
            elif not isinstance(name,str) or not name or act not in ("restart", "stop"):
                self._audit(400, "rejected", "params", logged)
                body = json.dumps({"ok": False, "error": "need name + action (restart|stop|restart_gateway|mute_attention)"}).encode()
                status = 400
                ok = None
            else:
                try:
                    ok, msg = _agent_action(name, act)
                except Exception as exc:                      # never 500 the dashboard on a bad action
                    ok, msg = False, str(exc)
                body = json.dumps({"ok": ok, "message": msg}).encode()
                status = 200 if ok else 500
            if ok is not None:
                self._audit(status, "ok" if ok else "error", None, logged, msg)
                invalidate_state_cache()          # the next poll shows the action's effect
            self._reply(status, body, "application/json")

    server = ThreadingHTTPServer((host, port), Handler)
    server.agentsmon_allowed_hosts = allowed_hosts(host, server.server_port, cfg)
    server.agentsmon_confirms = confirms
    return server


def pidfile_path():
    return config.state_dir() / "dashboard.pid"


def write_pidfile() -> None:
    """Record our PID so the installer can stop exactly this process. It used to
    ``pkill -f "agentsmon dashboard"``, which also killed any shell whose command line merely
    mentioned that string — including the script that was running the install (2026-09-04)."""
    try:
        pidfile_path().write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        pass
