"""
MTN MoMo Collection (Request-to-Pay) for TechConnect
====================================================
Automated payment of technician subscription plans and of the 24-hour client "technician access" pass.

Design rules (this is real money):
  * Every secret comes from environment variables.  Nothing is hard-coded and secrets are never logged or shown.
  * The SERVER decides the amount (plan price / access price).  The browser can only choose a plan.
  * Entitlements are granted ONLY after this server has itself asked MTN for the payment status and MTN said
    SUCCESSFUL, with the expected amount and currency.  A callback is only a hint to go and check.
  * A grant is claimed atomically (conditional UPDATE), so polling + callbacks + reconcile can race freely and
    still produce exactly one grant.
  * A request we gave up on ("expired") is still honoured if MTN reports it SUCCESSFUL later.
  * Double clicks / refreshes never create a second charge while one attempt is pending (partial UNIQUE indexes).

Environment variables
  MOMO_ENV                 sandbox (default) | production
  MOMO_PRIMARY_KEY         Ocp-Apim-Subscription-Key of the Collection product
  MOMO_API_USER            API user (UUID)
  MOMO_API_KEY             API key for that user
  MOMO_CALLBACK_URL        public https base URL of this site, e.g. https://techconnect-v2.onrender.com
  MOMO_TARGET_ENVIRONMENT  X-Target-Environment.  sandbox: "sandbox" (default).  production: the value MTN gave you
  MOMO_BASE_URL            sandbox: https://sandbox.momodeveloper.mtn.com (default).  production: MTN's URL for your country
  MOMO_CURRENCY            sandbox: EUR (the sandbox only accepts EUR; default).  production: RWF (default)
  MOMO_PENDING_MINUTES     how long we wait for the customer to approve (default 5)
  MOMO_HTTP_TIMEOUT        seconds per HTTP call (default 20)

Sandbox set-up helper:  MOMO_PRIMARY_KEY=... MOMO_CALLBACK_URL=https://your-site python momo.py provision-sandbox
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import timedelta
from decimal import Decimal, InvalidOperation
from urllib.parse import quote, urlparse

import admin_portal as ap

SANDBOX_BASE_URL = "https://sandbox.momodeveloper.mtn.com"
LATE_SUCCESS_GRACE_HOURS = 24      # an 'expired' attempt is still checked this long (money may have moved)
MIN_CHECK_INTERVAL = 2             # seconds between MTN status calls for one payment (unless forced)
NOT_FOUND_GIVE_UP_SECONDS = 90     # MTN never heard of the reference -> failed
RATE_LIMIT_PER_PHONE = 3           # initiations per phone per 10 minutes
RATE_LIMIT_PER_IP = 8              # initiations per IP per 10 minutes
PURPOSES = ("subscription", "technician_access")
USER_AGENT = "TechConnect-Payments/1.0"
DEFAULT_MERCHANT_USSD = "*182*8*1*1578942#"   # Rwanda MoMoPay merchant dial string (static merchant code, NOT a per-invoice code)
GATEWAY_BLOCK_THRESHOLD = 3        # this many gateway blocks ...
GATEWAY_BLOCK_WINDOW_MIN = 10      # ... within this many minutes switch the push (API) option off
MANUAL_REVIEW_DAYS = 7

log = logging.getLogger("techconnect.momo")
if not log.handlers:
    _h = logging.StreamHandler(sys.stderr)
    _h.setFormatter(logging.Formatter("%(asctime)s [MOMO %(levelname)s] %(message)s"))
    log.addHandler(_h)
log.setLevel(logging.INFO)
log.propagate = False


# ══════════════════════════════════════════════════════════════════════════════
# 1. CONFIGURATION (environment only)
# ══════════════════════════════════════════════════════════════════════════════
def _env(name, default=""):
    return (os.environ.get(name) or default).strip()


def _int_env(name, default):
    try:
        return int(_env(name) or default)
    except ValueError:
        return default


def config():
    """Read the configuration NOW (so a redeploy with new variables, or a test, takes effect immediately)."""
    env = _env("MOMO_ENV", "sandbox").lower()
    sandbox = env != "production"
    return {
        "env": env,
        "sandbox": sandbox,
        "base_url": (_env("MOMO_BASE_URL") or (SANDBOX_BASE_URL if sandbox else "")).rstrip("/"),
        "target_environment": _env("MOMO_TARGET_ENVIRONMENT") or ("sandbox" if sandbox else ""),
        "currency": (_env("MOMO_CURRENCY") or ("EUR" if sandbox else "RWF")).upper(),
        "primary_key": _env("MOMO_PRIMARY_KEY"),
        "api_user": _env("MOMO_API_USER"),
        "api_key": _env("MOMO_API_KEY"),
        "callback_url": _env("MOMO_CALLBACK_URL").rstrip("/"),
        "pending_minutes": max(1, _int_env("MOMO_PENDING_MINUTES", 5)),
        "timeout": max(3, _int_env("MOMO_HTTP_TIMEOUT", 20)),
    }


def config_problems(cfg=None):
    """Human-readable list of what is missing / wrong ([] = ready).  Never contains a secret."""
    c = cfg or config()
    out = []
    if c["env"] not in ("sandbox", "production"):
        out.append(f"MOMO_ENV must be 'sandbox' or 'production' (it is '{c['env']}')")
    for var, key in (("MOMO_PRIMARY_KEY", "primary_key"), ("MOMO_API_USER", "api_user"), ("MOMO_API_KEY", "api_key")):
        if not c[key]:
            out.append(f"{var} is not set")
    if not c["base_url"]:
        out.append("MOMO_BASE_URL is not set (use the URL MTN gave you for production)")
    elif not c["base_url"].startswith(("https://", "http://")):
        out.append("MOMO_BASE_URL must start with https://")
    if not c["target_environment"]:
        out.append("MOMO_TARGET_ENVIRONMENT is not set (use the value MTN gave you for production)")
    if not c["sandbox"]:
        if not c["callback_url"]:
            out.append("MOMO_CALLBACK_URL is not set (required in production)")
        elif not c["callback_url"].startswith("https://"):
            out.append("MOMO_CALLBACK_URL must be an https:// URL in production")
        if c["base_url"] == SANDBOX_BASE_URL:
            out.append("MOMO_ENV is production but MOMO_BASE_URL still points at the sandbox")
    return out


def enabled():
    return not config_problems()


def mask(value, keep=4):
    """Show only the last characters of a secret, and nothing at all of a short one."""
    if not value:
        return ""
    return "*" * len(value) if len(value) <= keep * 2 else "*" * (len(value) - keep) + value[-keep:]


def public_config():
    """For the admin console: what is configured, with every secret masked."""
    c = config()
    problems = config_problems(c)
    return {"env": c["env"], "sandbox": c["sandbox"], "base_url": c["base_url"], "target_environment": c["target_environment"],
            "currency": c["currency"], "callback_url": c["callback_url"], "pending_minutes": c["pending_minutes"],
            "primary_key": mask(c["primary_key"]), "api_user": mask(c["api_user"]), "api_key": "set" if c["api_key"] else "",
            "problems": problems, "enabled": not problems, "merchant_ussd": merchant_ussd(), "manual_enabled": manual_enabled(),
            "user_agent": USER_AGENT}


# ══════════════════════════════════════════════════════════════════════════════
# 2. MTN API CLIENT (standard library only)
# ══════════════════════════════════════════════════════════════════════════════
class MomoNetworkError(Exception):
    """The request may or may not have reached MTN (timeout, DNS, connection reset...)."""


class MomoConfigError(Exception):
    """MTN rejected our credentials."""


class MomoGatewayBlocked(Exception):
    """MTN's gateway / WAF answered with an HTML page instead of JSON.  Typically HTTP 200 'Request Rejected ... Your
    support ID is: ...'.  It is NEVER a success and never parsed as one: the request was not processed by MTN's API."""

    def __init__(self, http_status, endpoint, support_id="", sample=""):
        super().__init__(f"MTN gateway returned a non-JSON page (HTTP {http_status}) for {endpoint}"
                         + (f", support ID {support_id}" if support_id else ""))
        self.http_status, self.endpoint, self.support_id, self.sample = http_status, endpoint, support_id, sample


_SUPPORT_ID_RE = re.compile(r"support\s*id\s*(?:is)?\s*[:#]?\s*(\d{8,})", re.I)


def _http(method, url, headers, body=None, timeout=20):
    """One HTTP call.  -> (status, parsed_json).  Raises MomoGatewayBlocked if the answer is not JSON (e.g. a WAF block page),
    MomoNetworkError if the request could not be completed."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    h.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status, ctype = resp.status, resp.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        status, raw, ctype = e.code, e.read().decode("utf-8", "replace"), (e.headers.get("Content-Type", "") if e.headers else "")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise MomoNetworkError(f"{e.__class__.__name__}: {e}") from None
    path = urlparse(url).path
    if not raw.strip():
        return status, {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        m_ = _SUPPORT_ID_RE.search(raw)
        raise MomoGatewayBlocked(status, path, m_.group(1) if m_ else "", re.sub(r"\s+", " ", raw)[:160]) from None
    if "html" in ctype.lower():
        raise MomoGatewayBlocked(status, path, "", "JSON body served as text/html")
    return status, parsed if isinstance(parsed, dict) else {"value": parsed}


_token_cache = {}                       # (base_url, api_user) -> {"value", "expires"}
_token_lock = threading.Lock()


def clear_token_cache():
    with _token_lock:
        _token_cache.clear()


def get_token(force=False, cfg=None):
    """OAuth token for the Collection API.  Cached; refreshed 60 s before it expires; refreshable on demand."""
    c = cfg or config()
    key = (c["base_url"], c["api_user"])
    with _token_lock:
        cached = _token_cache.get(key)
        if cached and not force and cached["expires"] - 60 > time.time():
            return cached["value"]
        basic = base64.b64encode(f"{c['api_user']}:{c['api_key']}".encode()).decode()
        status, body = _http("POST", f"{c['base_url']}/collection/token/",
                             {"Authorization": f"Basic {basic}", "Ocp-Apim-Subscription-Key": c["primary_key"], "Content-Length": "0"},
                             None, c["timeout"])
        if status != 200 or not body.get("access_token"):
            _token_cache.pop(key, None)
            raise MomoConfigError(f"MTN refused the API credentials (HTTP {status}). Check MOMO_API_USER, MOMO_API_KEY and MOMO_PRIMARY_KEY.")
        ttl = int(body.get("expires_in") or 3600)
        _token_cache[key] = {"value": body["access_token"], "expires": time.time() + ttl}
        return body["access_token"]


def _auth_headers(c, token, reference_id=None, callback_url=None):
    h = {"Authorization": f"Bearer {token}", "X-Target-Environment": c["target_environment"],
         "Ocp-Apim-Subscription-Key": c["primary_key"], "Content-Type": "application/json"}
    if reference_id:
        h["X-Reference-Id"] = reference_id
    if callback_url:
        h["X-Callback-Url"] = callback_url
    return h


def _authed(method, path, c, body=None, reference_id=None, callback_url=None):
    """Call the API with a bearer token; if MTN says 401 (token revoked / expired early) refresh once and retry."""
    token = get_token(cfg=c)
    status, parsed = _http(method, c["base_url"] + path, _auth_headers(c, token, reference_id, callback_url), body, c["timeout"])
    if status == 401:
        token = get_token(force=True, cfg=c)
        status, parsed = _http(method, c["base_url"] + path, _auth_headers(c, token, reference_id, callback_url), body, c["timeout"])
    return status, parsed


def request_to_pay(reference_id, amount, currency, msisdn, external_id, payer_message, payee_note, callback_url=None):
    """-> (status_code, body).  202 = accepted; 409 = this reference was already accepted (safe retry)."""
    c = config()
    body = {"amount": str(amount), "currency": currency, "externalId": external_id,
            "payer": {"partyIdType": "MSISDN", "partyId": msisdn},
            "payerMessage": payer_message[:150], "payeeNote": payee_note[:150]}
    return _authed("POST", "/collection/v1_0/requesttopay", c, body, reference_id, callback_url)


def get_provider_status(reference_id):
    """-> {'status': PENDING|SUCCESSFUL|FAILED|NOT_FOUND, 'reason', 'tx_id', 'amount', 'currency', 'external_id'}"""
    c = config()
    status, body = _authed("GET", f"/collection/v1_0/requesttopay/{reference_id}", c)
    if status == 404:
        return {"status": "NOT_FOUND", "reason": "", "tx_id": "", "amount": None, "currency": "", "external_id": ""}
    if status != 200:
        raise MomoNetworkError(f"status check returned HTTP {status}")
    reason = body.get("reason")
    if isinstance(reason, dict):
        reason = reason.get("code") or reason.get("message") or ""
    return {"status": str(body.get("status", "")).upper(), "reason": str(reason or ""), "tx_id": str(body.get("financialTransactionId") or ""),
            "amount": body.get("amount"), "currency": str(body.get("currency") or ""), "external_id": str(body.get("externalId") or "")}


def provision_sandbox(primary_key=None, callback_host=None):
    """Sandbox only: create an API user + API key (MTN's documented two-step set-up).  -> (api_user, api_key)"""
    pk = primary_key or _env("MOMO_PRIMARY_KEY")
    host = callback_host or urlparse(_env("MOMO_CALLBACK_URL") or "https://localhost").netloc or "localhost"
    api_user = str(uuid.uuid4())
    s, b = _http("POST", f"{SANDBOX_BASE_URL}/v1_0/apiuser", {"X-Reference-Id": api_user, "Ocp-Apim-Subscription-Key": pk, "Content-Type": "application/json"},
                 {"providerCallbackHost": host}, 20)
    if s not in (200, 201):
        raise MomoConfigError(f"could not create the sandbox API user (HTTP {s}): {b}")
    s, b = _http("POST", f"{SANDBOX_BASE_URL}/v1_0/apiuser/{api_user}/apikey", {"Ocp-Apim-Subscription-Key": pk, "Content-Length": "0"}, None, 20)
    if s not in (200, 201) or not b.get("apiKey"):
        raise MomoConfigError(f"could not create the sandbox API key (HTTP {s}): {b}")
    return api_user, b["apiKey"]


# ══════════════════════════════════════════════════════════════════════════════
# 3. DATABASE
# ══════════════════════════════════════════════════════════════════════════════
def ensure_schema(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS momo_payments (
        id                  INTEGER PRIMARY KEY AUTOINCREMENT,
        reference_id        TEXT NOT NULL UNIQUE,         -- UUID: the payment-intent id (also MTN's X-Reference-Id)
        purpose             TEXT NOT NULL,                -- subscription | technician_access
        user_id             INTEGER,                      -- the paying technician (subscriptions)
        technician_id       INTEGER,                      -- the technician whose contacts were being unlocked (access, optional)
        plan_code           TEXT,                         -- 1-month | 3-month (subscriptions)
        amount_rwf          INTEGER NOT NULL,
        currency            TEXT NOT NULL,                -- currency actually sent to MTN (RWF live, EUR in the sandbox)
        msisdn              TEXT NOT NULL,                -- payer's number, 2507XXXXXXXX
        env                 TEXT NOT NULL DEFAULT 'sandbox',
        status              TEXT NOT NULL DEFAULT 'pending',   -- pending | awaiting_review | successful | failed | expired | rejected
        provider_status     TEXT,
        reason              TEXT,
        provider_tx_id      TEXT,
        provider_state      TEXT NOT NULL DEFAULT 'creating',  -- creating | requested | unknown | rejected | submitted
        dedupe_key          TEXT,
        entitlement_applied INTEGER NOT NULL DEFAULT 0,
        entitlement_note    TEXT,
        unlock_id           INTEGER,
        ip                  TEXT,
        checks              INTEGER NOT NULL DEFAULT 0,
        last_checked_at     TEXT,
        created_at          TEXT NOT NULL,
        updated_at          TEXT NOT NULL,
        confirmed_at        TEXT,
        expires_at          TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS momo_events (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        kind        TEXT NOT NULL,            -- gateway_blocked | ...
        endpoint    TEXT,
        http_status INTEGER,
        support_id  TEXT,
        detail      TEXT,
        created_at  TEXT NOT NULL
    );
    """)
    have = {r[1] for r in conn.execute("PRAGMA table_info(momo_payments)")}
    for col, ddl in (("provider", "TEXT NOT NULL DEFAULT 'mtn_api'"),      # mtn_api | manual_ussd_txid | webhook_aggregator
                     ("txid", "TEXT"),                                     # the TxId a customer typed (manual flow)
                     ("received_amount", "INTEGER"),                       # what the admin saw in the MoMo statement
                     ("submitted_at", "TEXT"), ("reviewed_at", "TEXT"), ("review_note", "TEXT")):
        if col not in have:
            conn.execute(f"ALTER TABLE momo_payments ADD COLUMN {col} {ddl}")
    conn.executescript("""
    -- one attempt per payer+purpose AND one per phone+purpose may be pending at a time (double-click / refresh proof)
    CREATE UNIQUE INDEX IF NOT EXISTS ux_momo_pending_owner ON momo_payments(dedupe_key) WHERE status = 'pending';
    CREATE UNIQUE INDEX IF NOT EXISTS ux_momo_pending_msisdn ON momo_payments(msisdn, purpose) WHERE status = 'pending';
    -- manual flow: one open submission per payer+purpose, and a TxId can back at most one live payment, ever
    CREATE UNIQUE INDEX IF NOT EXISTS ux_momo_review_owner ON momo_payments(dedupe_key) WHERE status = 'awaiting_review';
    CREATE UNIQUE INDEX IF NOT EXISTS ux_momo_txid ON momo_payments(txid) WHERE txid IS NOT NULL AND status NOT IN ('rejected', 'failed');
    CREATE INDEX IF NOT EXISTS idx_momo_status ON momo_payments(status, created_at);
    CREATE INDEX IF NOT EXISTS idx_momo_user ON momo_payments(user_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_momo_msisdn ON momo_payments(msisdn, created_at);
    CREATE INDEX IF NOT EXISTS idx_momo_events ON momo_events(kind, created_at);
    """)
    conn.commit()


def _now():
    return ap.utcnow()


def _db(dt=None):
    return ap.to_db(dt or _now())


def get_payment(conn, reference_id):
    return conn.execute("SELECT * FROM momo_payments WHERE reference_id = ?", (reference_id,)).fetchone()


# ══════════════════════════════════════════════════════════════════════════════
# 4. PHONE NUMBERS
# ══════════════════════════════════════════════════════════════════════════════
def parse_phone(raw):
    """-> (local '07XXXXXXXX', msisdn '2507XXXXXXXX', error).  error: None | 'invalid_phone' | 'not_mtn'
    MTN Rwanda numbers start 078 / 079; Airtel (072 / 073) cannot receive an MTN MoMo prompt."""
    local = ap.normalize_phone(raw)
    if not local:
        return None, None, "invalid_phone"
    if local[:3] not in ("078", "079"):
        return local, "250" + local[1:], "not_mtn"
    return local, "250" + local[1:], None


# ══════════════════════════════════════════════════════════════════════════════
# 5. STARTING A PAYMENT (idempotent)
# ══════════════════════════════════════════════════════════════════════════════
def price_for(purpose, plan_code=None):
    if purpose == "subscription":
        plan = ap.PLANS.get(plan_code)
        return plan["price"] if plan else None
    if purpose == "technician_access":
        return ap.UNLOCK_PRICE
    return None


def _recent_count(conn, column, value, minutes=10):
    since = _db(_now() - timedelta(minutes=minutes))
    return conn.execute(f"SELECT COUNT(*) FROM momo_payments WHERE {column} = ? AND created_at >= ?", (value, since)).fetchone()[0]


def start_payment(conn, purpose, phone, *, owner_key, user_id=None, plan_code=None, technician_id=None, ip=None):
    """Create + send ONE request-to-pay.  Calling it again while that one is pending returns the same payment.
    -> {'ok': bool, 'reference_id', 'existing': bool, 'error': code|None}"""
    cfg = config()
    if config_problems(cfg):
        return {"ok": False, "error": "disabled"}
    if circuit_open(conn):                       # MTN's gateway has been rejecting us: do not keep hammering it
        return {"ok": False, "error": "gateway_blocked"}
    if purpose not in PURPOSES:
        return {"ok": False, "error": "invalid_purpose"}
    amount = price_for(purpose, plan_code)
    if amount is None:
        return {"ok": False, "error": "invalid_plan"}
    local, msisdn, err = parse_phone(phone)
    if err and cfg["sandbox"]:
        # MTN's sandbox simulates outcomes through special international test numbers (e.g. 46733123450), so in SANDBOX
        # any plausible MSISDN is accepted.  Production keeps the strict Rwanda MTN (078/079) check.
        digits = re.sub(r"\D", "", phone or "")
        if 8 <= len(digits) <= 15:
            msisdn, err = digits, None
    if err:
        return {"ok": False, "error": err}
    if purpose == "technician_access" and technician_id:
        if not conn.execute("SELECT 1 FROM technicians WHERE id = ?", (technician_id,)).fetchone():
            technician_id = None
    dedupe_key = f"{owner_key}:{purpose}"

    # Pending attempts that are already past their timeout must not block a fresh start: settle (expire) those first.
    # (Attempts that are still inside their window are left alone: a double click must not even call MTN.)
    for row in conn.execute("SELECT reference_id FROM momo_payments WHERE status = 'pending' AND expires_at <= ? "
                            "AND (dedupe_key = ? OR (msisdn = ? AND purpose = ?))", (_db(), dedupe_key, msisdn, purpose)).fetchall():
        refresh(conn, row["reference_id"], force=True)

    existing = conn.execute("SELECT reference_id FROM momo_payments WHERE status = 'pending' AND dedupe_key = ?", (dedupe_key,)).fetchone()
    if existing:
        return {"ok": True, "existing": True, "reference_id": existing["reference_id"]}
    # A payment that JUST succeeded is the answer to a repeated click on a stale form: never charge a second time.
    just_paid = conn.execute("SELECT reference_id FROM momo_payments WHERE dedupe_key = ? AND status = 'successful' AND confirmed_at >= ? "
                             "ORDER BY id DESC LIMIT 1", (dedupe_key, _db(_now() - timedelta(minutes=2)))).fetchone()
    if just_paid:
        return {"ok": True, "existing": True, "reference_id": just_paid["reference_id"]}
    if _recent_count(conn, "msisdn", msisdn) >= RATE_LIMIT_PER_PHONE or (ip and _recent_count(conn, "ip", ip) >= RATE_LIMIT_PER_IP):
        return {"ok": False, "error": "rate_limited"}

    ref = str(uuid.uuid4())
    now = _now()
    try:
        conn.execute(
            """INSERT INTO momo_payments (reference_id, purpose, user_id, technician_id, plan_code, amount_rwf, currency, msisdn, env,
                                          status, provider_state, dedupe_key, ip, created_at, updated_at, expires_at)
               VALUES (?,?,?,?,?,?,?,?,?, 'pending', 'creating', ?,?,?,?,?)""",
            (ref, purpose, user_id, technician_id, plan_code, amount, cfg["currency"], msisdn, "sandbox" if cfg["sandbox"] else "production",
             dedupe_key, ip, _db(now), _db(now), _db(now + timedelta(minutes=cfg["pending_minutes"]))))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        again = conn.execute("SELECT reference_id FROM momo_payments WHERE status = 'pending' AND dedupe_key = ?", (dedupe_key,)).fetchone()
        if again:                                                       # a double click raced us: same attempt
            return {"ok": True, "existing": True, "reference_id": again["reference_id"]}
        return {"ok": False, "error": "pending_phone"}                  # someone else has this number pending

    _initiate(conn, get_payment(conn, ref))
    return {"ok": True, "existing": False, "reference_id": ref}


def _initiate(conn, row):
    """Send the request to MTN.  Safe to call again for the same reference (MTN answers 409 for a repeat)."""
    cfg = config()
    callback = f"{cfg['callback_url']}/momo/callback/{row['reference_id']}" if cfg["callback_url"] else None
    if row["purpose"] == "subscription":
        message = f"TechConnect {ap.PLANS[row['plan_code']]['label']} subscription"
    else:
        message = "TechConnect contact access (24 hours)"
    try:
        status, body = request_to_pay(row["reference_id"], row["amount_rwf"], row["currency"], row["msisdn"],
                                      row["reference_id"], message, f"TechConnect {row['reference_id'][:8]}", callback)
    except MomoConfigError as e:
        log.error("payment %s not sent: %s", row["reference_id"], e)
        _set(conn, row["reference_id"], status="failed", provider_state="rejected", reason="AUTH_FAILED")
        return
    except MomoGatewayBlocked as e:
        _record_block(conn, e)           # MTN's gateway refused the request before its API saw it: nothing was charged
        _set(conn, row["reference_id"], status="failed", provider_state="rejected", reason="GATEWAY_BLOCKED")
        return
    except MomoNetworkError as e:
        log.warning("payment %s: could not confirm that MTN received the request (%s); will verify by status check", row["reference_id"], e)
        _set(conn, row["reference_id"], provider_state="unknown")
        return
    if status in (202, 409):
        log.info("payment %s accepted by MTN (HTTP %s)", row["reference_id"], status)
        _set(conn, row["reference_id"], provider_state="requested")
    elif status >= 500 or status == 429:
        log.warning("payment %s: MTN answered HTTP %s; will verify by status check", row["reference_id"], status)
        _set(conn, row["reference_id"], provider_state="unknown")
    else:
        code = ""
        if isinstance(body, dict):
            code = str(body.get("code") or body.get("message") or "")[:60]
        log.error("payment %s rejected by MTN: HTTP %s %s", row["reference_id"], status, code)
        _set(conn, row["reference_id"], status="failed", provider_state="rejected", reason=code or f"HTTP_{status}")


def _set(conn, reference_id, **fields):
    fields["updated_at"] = _db()
    cols = ", ".join(f"{k} = ?" for k in fields)
    conn.execute(f"UPDATE momo_payments SET {cols} WHERE reference_id = ?", (*fields.values(), reference_id))
    conn.commit()


# ══════════════════════════════════════════════════════════════════════════════
# 6. THE STATE MACHINE: asking MTN and applying the answer
# ══════════════════════════════════════════════════════════════════════════════
def _amount_matches(expected, reported):
    try:
        return Decimal(str(reported)) == Decimal(str(expected))
    except (InvalidOperation, TypeError):
        return False


def refresh(conn, reference_id, force=False):
    """Bring one payment up to date with MTN.  Safe to call from the page poll, a callback, or the reconcile job,
    from many threads at once.  -> the updated row."""
    row = get_payment(conn, reference_id)
    if not row:
        return None
    now = _now()
    if row["status"] == "successful":
        _ensure_entitlement(conn, row)                      # self-healing if a crash happened between the two steps
        return get_payment(conn, reference_id)
    if row["status"] in ("failed", "rejected", "awaiting_review"):
        return row                                           # manual submissions wait for an administrator
    if not _provider(row).supports_polling:
        return row
    if row["status"] == "expired":
        created = ap.from_db(row["created_at"])
        if not created or now - created > timedelta(hours=LATE_SUCCESS_GRACE_HOURS):
            return row                                       # beyond the grace window: stop asking

    last = ap.from_db(row["last_checked_at"])
    if not force and last and (now - last).total_seconds() < MIN_CHECK_INTERVAL:
        return row

    age = (now - (ap.from_db(row["created_at"]) or now)).total_seconds()
    if row["provider_state"] == "creating" and age > 30 and row["status"] == "pending":
        _initiate(conn, row)                                 # the first send never completed: repeat it (idempotent)
        row = get_payment(conn, reference_id)
        if row["status"] != "pending":
            return row

    try:
        result = _provider(row).check(conn, row)
    except MomoGatewayBlocked as e:                          # an HTML page is never an answer: keep waiting, record the incident
        _record_block(conn, e)
        conn.execute("UPDATE momo_payments SET last_checked_at = ?, checks = checks + 1 WHERE reference_id = ?", (_db(now), reference_id))
        conn.commit()
        return _expire_if_due(conn, get_payment(conn, reference_id), now)
    except (MomoNetworkError, MomoConfigError) as e:
        log.warning("status check for %s failed: %s", reference_id, e)
        conn.execute("UPDATE momo_payments SET last_checked_at = ?, checks = checks + 1 WHERE reference_id = ?", (_db(now), reference_id))
        conn.commit()
        return _expire_if_due(conn, get_payment(conn, reference_id), now)

    conn.execute("UPDATE momo_payments SET last_checked_at = ?, checks = checks + 1, provider_status = ? WHERE reference_id = ?",
                 (_db(now), result["status"], reference_id))
    conn.commit()
    row = get_payment(conn, reference_id)
    st = result["status"]
    if st == "SUCCESSFUL":
        ext = result["external_id"]
        wrong_amount = not _amount_matches(row["amount_rwf"], result["amount"])
        wrong_currency = bool(result["currency"]) and result["currency"] != row["currency"]
        wrong_ref = bool(ext) and ext != row["reference_id"]
        if wrong_amount or wrong_currency or wrong_ref:
            log.error("payment %s: MTN reported amount=%s %s external=%s but we expected %s %s: NOT granting",
                      reference_id, result["amount"], result["currency"], ext, row["amount_rwf"], row["currency"])
            _set(conn, reference_id, status="failed", reason="AMOUNT_MISMATCH", provider_tx_id=result["tx_id"])
        else:
            _apply_success(conn, reference_id, result["tx_id"])
    elif st == "FAILED":
        _set(conn, reference_id, status="failed", reason=(result["reason"] or "FAILED")[:80], provider_tx_id=result["tx_id"])
    elif st == "NOT_FOUND":
        if row["provider_state"] in ("unknown", "creating") and age > NOT_FOUND_GIVE_UP_SECONDS and row["status"] == "pending":
            _set(conn, reference_id, status="failed", reason="NOT_RECEIVED_BY_MTN")
        else:
            _expire_if_due(conn, row, now)
    else:                                                    # PENDING (or an unknown word: keep waiting)
        _expire_if_due(conn, row, now)
    return get_payment(conn, reference_id)


def _expire_if_due(conn, row, now):
    if row["status"] == "pending" and now >= (ap.from_db(row["expires_at"]) or now):
        log.info("payment %s expired without confirmation", row["reference_id"])
        _set(conn, row["reference_id"], status="expired", reason="NOT_APPROVED_IN_TIME")
        return get_payment(conn, row["reference_id"])
    return row


def _finalize(conn, reference_id, tx_id, from_states, extra=None):
    """Mark a payment successful and grant the entitlement EXACTLY ONCE, in one transaction.  -> True if THIS call made
    the status change (False when another worker / click already did)."""
    now = _db()
    extra = extra or {}
    sets = "status = 'successful', reason = NULL, provider_tx_id = ?, confirmed_at = COALESCE(confirmed_at, ?), updated_at = ?"
    sets += "".join(f", {k} = ?" for k in extra)
    marks = ",".join("?" * len(from_states))
    try:
        changed = conn.execute(f"UPDATE momo_payments SET {sets} WHERE reference_id = ? AND status IN ({marks})",
                               (tx_id or None, now, now, *extra.values(), reference_id, *from_states)).rowcount == 1
        claimed = conn.execute("UPDATE momo_payments SET entitlement_applied = 1 WHERE reference_id = ? AND status = 'successful' AND entitlement_applied = 0",
                               (reference_id,)).rowcount == 1
        if claimed:
            row = get_payment(conn, reference_id)
            note, unlock_id = _grant(conn, row)
            conn.execute("UPDATE momo_payments SET entitlement_note = ?, unlock_id = ? WHERE reference_id = ?", (note, unlock_id, reference_id))
            log.info("payment %s SUCCESSFUL: %s", reference_id, note)
        conn.commit()
        return changed
    except Exception:
        conn.rollback()
        log.exception("could not apply payment %s (it stays unapplied and will be retried)", reference_id)
        raise


def _apply_success(conn, reference_id, tx_id):
    return _finalize(conn, reference_id, tx_id, ("pending", "expired"))


def _ensure_entitlement(conn, row):
    if not row["entitlement_applied"]:
        _finalize(conn, row["reference_id"], row["provider_tx_id"], ("successful",))


# ══════════════════════════════════════════════════════════════════════════════
# 7. ENTITLEMENTS
# ══════════════════════════════════════════════════════════════════════════════
def _grant(conn, row):
    return _grant_subscription(conn, row) if row["purpose"] == "subscription" else _grant_access(conn, row)


def _grant_subscription(conn, row):
    """Add the plan's days.  If the technician still has time left (trial or paid) the new period is added AFTER it,
    so paying early never wastes days."""
    plan = ap.PLANS[row["plan_code"]]
    t = conn.execute("SELECT id, full_name, subscription_expires FROM technicians WHERE id = ?", (row["user_id"],)).fetchone()
    if not t:
        return "paid, but the technician account no longer exists", None
    now = _now()
    current = ap.from_db(t["subscription_expires"])
    start = current if (current and current > now) else now
    end = start + timedelta(days=plan["days"])
    conn.execute("UPDATE technicians SET subscription_plan = ?, subscription_expires = ? WHERE id = ?", (row["plan_code"], _db(end), t["id"]))
    sandbox = row["env"] != "production"
    conn.execute(
        """INSERT INTO subscription_payments (technician_id, technician_name, plan, amount, method, reference, note, period_start, period_end, granted_by)
           VALUES (?,?,?,?,?,?,?,?,?, 'momo')""",
        (t["id"], t["full_name"], row["plan_code"], 0 if sandbox else row["amount_rwf"],
         "momo_sandbox" if sandbox else ("momo_manual" if row["provider"] == "manual_ussd_txid" else "momo"),
         (row["provider_tx_id"] or row["reference_id"])[:60],
         "SANDBOX test payment (no real money)" if sandbox else ("MTN MoMo USSD, TxId verified by an administrator" if row["provider"] == "manual_ussd_txid" else "MTN MoMo (automated)"),
         _db(start), _db(end)))
    return f"{plan['label']} plan active until {ap.fmt_date(_db(end))}", None


def _grant_access(conn, row):
    """Record the 24-hour access pass in the same ledger the manual TNX flow uses (so one payment can never be used twice)."""
    local = "0" + row["msisdn"][3:]
    name = "All technicians (24h pass)"
    if row["technician_id"]:
        r = conn.execute("SELECT full_name FROM technicians WHERE id = ?", (row["technician_id"],)).fetchone()
        name = r["full_name"] if r else name
    now = _now()
    expires = now + timedelta(hours=ap.UNLOCK_HOURS)
    sandbox = row["env"] != "production"
    tnx = ap.normalize_tnx(row["provider_tx_id"])
    if not 6 <= len(tnx) <= 32:
        tnx = row["reference_id"].replace("-", "")
    for candidate in (tnx, row["reference_id"].replace("-", "")):
        try:
            cur = conn.execute(
                """INSERT INTO unlock_ledger (client_phone, tnx_code, technician_id, technician_name, amount, status, ip, created_at, expires_at)
                   VALUES (?,?,?,?,?, 'valid', ?,?,?)""",
                (local, candidate, row["technician_id"], name, 0 if sandbox else ap.UNLOCK_PRICE, row["ip"], _db(now), _db(expires)))
            return f"24-hour access granted ({'sandbox, no revenue' if sandbox else 'MoMo'})", cur.lastrowid
        except sqlite3.IntegrityError:
            continue
    return "paid, but the payment code was already recorded", None


# ══════════════════════════════════════════════════════════════════════════════
# 8. RECONCILE (callbacks can be lost; Render free instances sleep)
# ══════════════════════════════════════════════════════════════════════════════
def reconcile(conn, limit=50):
    """Ask MTN about every unfinished payment (pending, plus expired ones inside the grace window)."""
    since = _db(_now() - timedelta(hours=LATE_SUCCESS_GRACE_HOURS))
    rows = conn.execute("""SELECT reference_id FROM momo_payments
                            WHERE status = 'pending' OR (status = 'expired' AND created_at >= ?) OR (status = 'successful' AND entitlement_applied = 0)
                            ORDER BY id LIMIT ?""", (since, limit)).fetchall()
    out = {"checked": 0, "successful": 0, "failed": 0, "expired": 0}
    for r in rows:
        before = get_payment(conn, r["reference_id"])["status"]
        after = refresh(conn, r["reference_id"], force=True)["status"]
        out["checked"] += 1
        if after != before and after in ("successful", "failed", "expired"):
            out[after] += 1
    return out


# ══════════════════════════════════════════════════════════════════════════════
# 8b. GATEWAY INCIDENTS + CIRCUIT BREAKER
# ══════════════════════════════════════════════════════════════════════════════
def record_event(conn, kind, *, endpoint="", http_status=None, support_id="", detail=""):
    conn.execute("INSERT INTO momo_events (kind, endpoint, http_status, support_id, detail, created_at) VALUES (?,?,?,?,?,?)",
                 (kind, endpoint, http_status, support_id, (detail or "")[:200], _db()))
    conn.commit()


def _record_block(conn, exc):
    log.error("MTN gateway blocked %s (HTTP %s, support ID %s): %s", exc.endpoint, exc.http_status, exc.support_id or "n/a", exc.sample)
    record_event(conn, "gateway_blocked", endpoint=exc.endpoint, http_status=exc.http_status, support_id=exc.support_id, detail=exc.sample)


def recent_blocks(conn, minutes=GATEWAY_BLOCK_WINDOW_MIN):
    since = _db(_now() - timedelta(minutes=minutes))
    return conn.execute("SELECT COUNT(*) FROM momo_events WHERE kind = 'gateway_blocked' AND created_at >= ?", (since,)).fetchone()[0]


def circuit_open(conn):
    """True while MTN's gateway keeps rejecting us.  The push option is then hidden and the USSD path is offered instead."""
    return recent_blocks(conn) >= GATEWAY_BLOCK_THRESHOLD


def api_available(conn):
    return enabled() and not circuit_open(conn)


def gateway_status(conn):
    last = conn.execute("SELECT * FROM momo_events WHERE kind = 'gateway_blocked' ORDER BY id DESC LIMIT 1").fetchone()
    return {"circuit_open": circuit_open(conn), "recent_blocks": recent_blocks(conn),
            "total_blocks": conn.execute("SELECT COUNT(*) FROM momo_events WHERE kind = 'gateway_blocked'").fetchone()[0],
            "last_at": last["created_at"] if last else None, "last_support_id": last["support_id"] if last else None}


def recent_incidents(conn, limit=10):
    return conn.execute("SELECT * FROM momo_events WHERE kind = 'gateway_blocked' ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def escalation_message(conn, extra_support_ids=()):
    """A ready-to-send message for MTN MoMo Developer Support, built from what this server really recorded.  No secrets."""
    c = config()
    inc = recent_incidents(conn, 10)
    lines = [f"  - {i['created_at']} UTC  {i['endpoint']}  HTTP {i['http_status']}  Support ID: {i['support_id'] or 'n/a'}" for i in inc]
    lines += [f"  - (reported manually)  Support ID: {sid}" for sid in extra_support_ids]
    return "\n".join([
        "Subject: Sandbox API gateway returns HTTP 200 'Request Rejected' (HTML) for valid subscription key - Support IDs attached",
        "",
        "Hello MTN MoMo Developer Support,",
        "",
        "Calls to the Collection API authenticate correctly at the API management layer, but the gateway then answers with an HTML",
        "'Request Rejected' page (HTTP 200, Content-Type text/html, ~247 bytes) instead of JSON. Please look up the Support IDs below in",
        "your WAF logs and tell us which rule or violation rejected the requests, and what we must change.",
        "",
        f"Environment : {c['env']}   Host: {urlparse(c['base_url']).netloc or '(not set)'}   X-Target-Environment: {c['target_environment'] or '(not set)'}   Currency: {c['currency']}",
        "Product     : Collection (token, requesttopay, requesttopay status)",
        f"Client      : Python / Flask server (User-Agent: {USER_AGENT}) and a local curl test; both rejected",
        "",
        "What we observed (no credentials included):",
        "  1. POST /collection/token/ without Content-Length -> 411 Length Required (expected).",
        "  2. POST /collection/token/ with Content-Length: 0 and an INVALID subscription key -> 401 JSON from API Management (request reaches APIM).",
        "  3. Same request with our VALID subscription key (before and after rotating it) -> HTTP 200 text/html 'Request Rejected' + Support ID.",
        "  4. Same result from two unrelated networks (a Rwanda residential connection and a cloud host), and for requesttopay as well.",
        "",
        "Support IDs:",
        *(lines or ["  (none recorded yet)"]),
        "",
        "Questions:",
        "  a) Which WAF rule / violation do these Support IDs correspond to?",
        "  b) Does the sandbox WAF restrict server-to-server or cloud IP ranges, or need our outbound IP allow-listed?",
        "  c) We are in Rwanda: should our subscription come from momodeveloper.mtn.co.rw rather than momodeveloper.mtn.com, and which sandbox base URL applies?",
        "  d) Are any request headers required or forbidden for these endpoints?",
        "",
        "Thank you. We can provide exact UTC timestamps and our outbound IP privately.",
    ])


# ══════════════════════════════════════════════════════════════════════════════
# 8c. PAYMENT PROVIDERS (one interface, swappable adapters)
# ══════════════════════════════════════════════════════════════════════════════
class PaymentProvider:
    """What the rest of the app needs from a way of being paid.  /pay, the status page and the admin console only talk to
    this interface (through momo.py), so changing how a payment is verified never means rewriting them.

    initiate(conn, row): start collecting (push prompt, redirect, ...) -- may do nothing.
    check(conn, row)   : ask the provider for the truth -> {'status': PENDING|SUCCESSFUL|FAILED|NOT_FOUND, 'reason', 'tx_id',
                         'amount', 'currency', 'external_id'}.  Only providers with supports_polling are ever asked.
    A provider can NEVER grant an entitlement itself: the state machine does that, after verifying amount and currency."""
    name = "base"
    label = ""
    supports_push = False
    supports_polling = False
    supports_webhook = False
    needs_admin_review = False

    def is_ready(self, conn=None):
        return False

    def initiate(self, conn, row):
        raise NotImplementedError

    def check(self, conn, row):
        raise NotImplementedError


class MtnApiProvider(PaymentProvider):
    """MTN MoMo Collection API (sandbox or production): PIN prompt on the customer's phone, verified by polling MTN."""
    name = "mtn_api"
    label = "MTN MoMo API (PIN prompt)"
    supports_push = True
    supports_polling = True
    supports_webhook = True          # MTN's callback is unsigned: it only triggers a check

    def is_ready(self, conn=None):
        return enabled() and (conn is None or not circuit_open(conn))

    def initiate(self, conn, row):
        _initiate(conn, row)

    def check(self, conn, row):
        return get_provider_status(row["reference_id"])


class ManualUssdProvider(PaymentProvider):
    """The customer pays the merchant code by USSD and types the TxId; an administrator checks it against the MoMo statement."""
    name = "manual_ussd_txid"
    label = "USSD merchant code + TxId (administrator approval)"
    needs_admin_review = True

    def is_ready(self, conn=None):
        return manual_enabled()

    def initiate(self, conn, row):
        return None                   # nothing to send: the customer dials the merchant code

    def check(self, conn, row):
        return {"status": "AWAITING_REVIEW", "reason": "", "tx_id": row["txid"] or "", "amount": None, "currency": "", "external_id": ""}


class WebhookAggregatorProvider(PaymentProvider):
    """SKELETON for a licensed payment aggregator that sends SIGNED webhooks (Mulla, Flutterwave, ...).  It is fail-closed:
    not ready unless AGGREGATOR_ENABLED=1 and its settings exist, and initiate()/check() must be written for the chosen
    aggregator.  What is already here and safe to reuse: constant-time HMAC-SHA256 signature verification."""
    name = "webhook_aggregator"
    label = "Payment aggregator (signed webhooks)"
    supports_push = True
    supports_polling = True
    supports_webhook = True

    @staticmethod
    def verify_signature(secret, raw_body, signature):
        if not secret or not signature:
            return False
        expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature.strip().lower().replace("sha256=", ""))

    def is_ready(self, conn=None):
        return _env("AGGREGATOR_ENABLED") == "1" and bool(_env("AGGREGATOR_API_KEY") and _env("AGGREGATOR_WEBHOOK_SECRET") and _env("AGGREGATOR_BASE_URL"))

    def initiate(self, conn, row):
        raise NotImplementedError("Implement against your aggregator's API (create the charge, store its id).")

    def check(self, conn, row):
        raise NotImplementedError("Implement against your aggregator's status endpoint, mapping to PENDING / SUCCESSFUL / FAILED.")


PROVIDERS = {p.name: p for p in (MtnApiProvider(), ManualUssdProvider(), WebhookAggregatorProvider())}


def _provider(row):
    name = row["provider"] if "provider" in row.keys() else "mtn_api"
    return PROVIDERS.get(name) or PROVIDERS["mtn_api"]


def provider_overview(conn=None):
    return [{"name": p.name, "label": p.label, "ready": p.is_ready(conn), "push": p.supports_push, "polling": p.supports_polling,
             "webhook": p.supports_webhook, "review": p.needs_admin_review} for p in PROVIDERS.values()]


# ══════════════════════════════════════════════════════════════════════════════
# 8d. MANUAL FLOW: pay the merchant USSD code, submit the TxId, an administrator verifies it
# ══════════════════════════════════════════════════════════════════════════════
def manual_enabled():
    return _env("MOMO_MANUAL_ENABLED", "1").lower() not in ("0", "false", "no", "off")


def merchant_ussd():
    """The static MoMoPay merchant dial string.  Overridable with MOMO_MERCHANT_USSD, but only if it really looks like a
    USSD string (it is placed in a link and a script, so nothing else is ever allowed through)."""
    val = _env("MOMO_MERCHANT_USSD")
    if val and re.fullmatch(r"\*[0-9*]{2,40}#", val):
        return val
    if val:
        log.warning("MOMO_MERCHANT_USSD is not a valid USSD string; using the default")
    return DEFAULT_MERCHANT_USSD


def ussd_tel_uri(code=None):
    return "tel:" + quote(code or merchant_ussd(), safe="*")          # '#' must travel as %23


def txid_in_use(conn, tx, exclude_ref=None):
    """Where has this TxId already been used?  -> None or a short label.  A TxId can back exactly one payment, ever."""
    r = conn.execute("SELECT reference_id FROM momo_payments WHERE (txid = ? OR provider_tx_id = ?) AND status NOT IN ('rejected', 'failed')"
                     + (" AND reference_id != ?" if exclude_ref else ""), (tx, tx, exclude_ref) if exclude_ref else (tx, tx)).fetchone()
    if r:
        return "payment"
    if conn.execute("SELECT 1 FROM unlock_ledger WHERE tnx_code = ?", (tx,)).fetchone():
        return "access"
    if conn.execute("SELECT 1 FROM subscription_payments WHERE reference = ?", (tx,)).fetchone():
        return "subscription"
    return None


def start_manual(conn, purpose, payer_phone, txid, *, owner_key, user_id=None, plan_code=None, technician_id=None, ip=None):
    """Record a customer's TxId as a payment intent AWAITING REVIEW.  Nothing is unlocked here.
    -> {'ok', 'reference_id', 'error'}   errors: manual_disabled invalid_purpose invalid_plan invalid_phone not_mtn invalid_txid
                                                  rate_limited pending_api txid_used"""
    if not manual_enabled():
        return {"ok": False, "error": "manual_disabled"}
    if purpose not in PURPOSES:
        return {"ok": False, "error": "invalid_purpose"}
    amount = price_for(purpose, plan_code)
    if amount is None:
        return {"ok": False, "error": "invalid_plan"}
    local, msisdn, err = parse_phone(payer_phone)
    if err:
        return {"ok": False, "error": err}
    tx = ap.normalize_tnx(txid)
    if not 6 <= len(tx) <= 32:
        return {"ok": False, "error": "invalid_txid"}
    if ip and _recent_count(conn, "ip", ip) >= RATE_LIMIT_PER_IP:
        return {"ok": False, "error": "rate_limited"}
    api_key = f"{owner_key}:{purpose}"
    if conn.execute("SELECT 1 FROM momo_payments WHERE status = 'pending' AND dedupe_key = ?", (api_key,)).fetchone():
        return {"ok": False, "error": "pending_api"}          # a PIN prompt is still open: finish or wait for it first
    where = txid_in_use(conn, tx)
    if where:
        orig = conn.execute("SELECT id FROM unlock_ledger WHERE tnx_code = ?", (tx,)).fetchone()
        conn.execute("INSERT INTO tnx_reuse_attempts (tnx_code, client_phone, ip, original_unlock_id) VALUES (?,?,?,?)",
                     (tx, local, ip, orig["id"] if orig else None))
        conn.commit()
        log.warning("TxId %s*** submitted again (already used in %s)", tx[:3], where)
        return {"ok": False, "error": "txid_used"}
    ref, now = str(uuid.uuid4()), _now()
    try:
        # a newer submission from the same customer replaces their older open one (they may have mistyped)
        conn.execute("UPDATE momo_payments SET status = 'rejected', reason = 'SUPERSEDED', review_note = ?, reviewed_at = ?, updated_at = ? "
                     "WHERE dedupe_key = ? AND status = 'awaiting_review'",
                     ("Replaced by a newer submission from the customer", _db(now), _db(now), api_key + ":manual"))
        conn.execute(
            """INSERT INTO momo_payments (reference_id, purpose, user_id, technician_id, plan_code, amount_rwf, currency, msisdn, env, status,
                                          provider, provider_state, txid, dedupe_key, ip, created_at, updated_at, submitted_at, expires_at)
               VALUES (?,?,?,?,?,?, 'RWF', ?, 'production', 'awaiting_review', 'manual_ussd_txid', 'submitted', ?,?,?,?,?,?,?)""",
            (ref, purpose, user_id, technician_id, plan_code, amount, msisdn, tx, api_key + ":manual", ip, _db(now), _db(now), _db(now),
             _db(now + timedelta(days=MANUAL_REVIEW_DAYS))))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        return {"ok": False, "error": "txid_used"}
    log.info("manual payment %s submitted for review (%s, %s RWF)", ref, purpose, amount)
    return {"ok": True, "reference_id": ref}


def approve_manual(conn, reference_id, received_amount, note=""):
    """An administrator has seen this TxId in the MoMo statement.  Grants the entitlement exactly once.
    -> {'ok', 'error', 'already'}"""
    row = get_payment(conn, reference_id)
    if not row or row["provider"] != "manual_ussd_txid":
        return {"ok": False, "error": "not_found"}
    if row["status"] != "awaiting_review":
        return {"ok": False, "error": "not_awaiting"}
    try:
        received = int(str(received_amount).replace(",", "").strip())
    except ValueError:
        return {"ok": False, "error": "invalid_amount"}
    if received < row["amount_rwf"]:
        return {"ok": False, "error": "amount_too_low"}
    if txid_in_use(conn, row["txid"], exclude_ref=reference_id):
        return {"ok": False, "error": "txid_used"}            # used elsewhere since it was submitted
    changed = _finalize(conn, reference_id, row["txid"], ("awaiting_review",),
                        extra={"received_amount": received, "reviewed_at": _db(), "review_note": (note or "")[:200]})
    return {"ok": True, "already": not changed}


def reject_manual(conn, reference_id, reason=""):
    """The TxId could not be verified.  The TxId is released, so the customer can correct a typo and submit again."""
    now = _db()
    cur = conn.execute("UPDATE momo_payments SET status = 'rejected', reason = 'REJECTED', review_note = ?, reviewed_at = ?, updated_at = ? "
                       "WHERE reference_id = ? AND status = 'awaiting_review' AND provider = 'manual_ussd_txid'",
                       ((reason or "").strip()[:200] or "Could not be verified", now, now, reference_id))
    conn.commit()
    return {"ok": cur.rowcount == 1, "error": None if cur.rowcount == 1 else "not_awaiting"}


def awaiting_review_count(conn):
    return conn.execute("SELECT COUNT(*) FROM momo_payments WHERE status = 'awaiting_review'").fetchone()[0]


# ══════════════════════════════════════════════════════════════════════════════
# 9. READ HELPERS (profile page, admin console)
# ══════════════════════════════════════════════════════════════════════════════
def payments_for_technician(conn, tech_id, limit=8):
    return conn.execute("SELECT * FROM momo_payments WHERE user_id = ? ORDER BY id DESC LIMIT ?", (tech_id, limit)).fetchall()


def pending_for_technician(conn, tech_id):
    return conn.execute("SELECT * FROM momo_payments WHERE user_id = ? AND status IN ('pending', 'awaiting_review') ORDER BY id DESC LIMIT 1", (tech_id,)).fetchone()


def reason_key(reason):
    r = (reason or "").upper()
    if "GATEWAY_BLOCKED" in r:
        return "gateway"
    if "REJECT" in r or "DECLIN" in r or "CANCEL" in r:
        return "declined"
    if "EXPIRED" in r or "TIMEOUT" in r or "TIMED" in r or "NOT_APPROVED" in r:
        return "timeout"
    if "FUNDS" in r or "BALANCE" in r or "LIMIT" in r:
        return "funds"
    if "NOT_FOUND" in r or "NOT_ALLOWED_TARGET" in r or "PAYER_NOT" in r:
        return "notfound"
    return "generic"


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "provision-sandbox":
        try:
            user, key = provision_sandbox()
        except Exception as exc:
            print(f"Failed: {exc}")
            sys.exit(1)
        print("Sandbox API user created. Set these two variables on your server:\n")
        print(f"  MOMO_API_USER={user}")
        print(f"  MOMO_API_KEY={key}")
    else:
        for p in config_problems() or ["configuration looks complete"]:
            print(p)
