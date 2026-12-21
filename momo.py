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
from urllib.parse import urlparse

import admin_portal as ap

SANDBOX_BASE_URL = "https://sandbox.momodeveloper.mtn.com"
LATE_SUCCESS_GRACE_HOURS = 24      # an 'expired' attempt is still checked this long (money may have moved)
MIN_CHECK_INTERVAL = 2             # seconds between MTN status calls for one payment (unless forced)
NOT_FOUND_GIVE_UP_SECONDS = 90     # MTN never heard of the reference -> failed
RATE_LIMIT_PER_PHONE = 3           # initiations per phone per 10 minutes
RATE_LIMIT_PER_IP = 8              # initiations per IP per 10 minutes
PURPOSES = ("subscription", "technician_access")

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
            "problems": problems, "enabled": not problems}


# ══════════════════════════════════════════════════════════════════════════════
# 2. MTN API CLIENT (standard library only)
# ══════════════════════════════════════════════════════════════════════════════
class MomoNetworkError(Exception):
    """The request may or may not have reached MTN (timeout, DNS, connection reset...)."""


class MomoConfigError(Exception):
    """MTN rejected our credentials."""


def _http(method, url, headers, body=None, timeout=20):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"User-Agent": "TechConnect-MoMo/1.0", "Accept": "application/json", **(headers or {})}; req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise MomoNetworkError(f"{e.__class__.__name__}: {e}") from None
    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except ValueError:
        parsed = {"raw": raw[:300]}
    return status, parsed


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
        reference_id        TEXT NOT NULL UNIQUE,         -- UUID sent to MTN as X-Reference-Id (idempotency key)
        purpose             TEXT NOT NULL,                -- subscription | technician_access
        user_id             INTEGER,                      -- the paying technician (subscriptions)
        technician_id       INTEGER,                      -- the technician whose contacts were being unlocked (access, optional)
        plan_code           TEXT,                         -- 1-month | 3-month (subscriptions)
        amount_rwf          INTEGER NOT NULL,
        currency            TEXT NOT NULL,                -- currency actually sent to MTN (RWF live, EUR in the sandbox)
        msisdn              TEXT NOT NULL,                -- 2507XXXXXXXX
        env                 TEXT NOT NULL DEFAULT 'sandbox',
        status              TEXT NOT NULL DEFAULT 'pending',   -- pending | successful | failed | expired
        provider_status     TEXT,
        reason              TEXT,
        provider_tx_id      TEXT,
        provider_state      TEXT NOT NULL DEFAULT 'creating',  -- creating | requested | unknown | rejected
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
    -- one attempt per payer+purpose AND one per phone+purpose may be pending at a time (double-click / refresh proof)
    CREATE UNIQUE INDEX IF NOT EXISTS ux_momo_pending_owner ON momo_payments(dedupe_key) WHERE status = 'pending';
    CREATE UNIQUE INDEX IF NOT EXISTS ux_momo_pending_msisdn ON momo_payments(msisdn, purpose) WHERE status = 'pending';
    CREATE INDEX IF NOT EXISTS idx_momo_status ON momo_payments(status, created_at);
    CREATE INDEX IF NOT EXISTS idx_momo_user ON momo_payments(user_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_momo_msisdn ON momo_payments(msisdn, created_at);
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
        log.error("payment %s rejected by MTN: HTTP %s %s body=%r currency=%s msisdn=%s", row["reference_id"], status, code, body, row["currency"], row["msisdn"])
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
    if row["status"] == "failed":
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
        result = get_provider_status(reference_id)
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


def _apply_success(conn, reference_id, tx_id):
    """MTN confirmed.  Mark successful and grant the entitlement EXACTLY ONCE, in one transaction."""
    now = _db()
    try:
        conn.execute(
            """UPDATE momo_payments SET status = 'successful', reason = NULL, provider_tx_id = ?, confirmed_at = COALESCE(confirmed_at, ?),
                                        updated_at = ? WHERE reference_id = ? AND status IN ('pending', 'expired')""",
            (tx_id or None, now, now, reference_id))
        claimed = conn.execute("UPDATE momo_payments SET entitlement_applied = 1 WHERE reference_id = ? AND status = 'successful' AND entitlement_applied = 0",
                               (reference_id,)).rowcount == 1
        if claimed:
            row = get_payment(conn, reference_id)
            note, unlock_id = _grant(conn, row)
            conn.execute("UPDATE momo_payments SET entitlement_note = ?, unlock_id = ? WHERE reference_id = ?", (note, unlock_id, reference_id))
            log.info("payment %s SUCCESSFUL: %s", reference_id, note)
        conn.commit()
    except Exception:
        conn.rollback()
        log.exception("could not apply payment %s (it stays pending and will be retried)", reference_id)
        raise


def _ensure_entitlement(conn, row):
    if not row["entitlement_applied"]:
        _apply_success(conn, row["reference_id"], row["provider_tx_id"])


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
        (t["id"], t["full_name"], row["plan_code"], 0 if sandbox else row["amount_rwf"], "momo_sandbox" if sandbox else "momo",
         (row["provider_tx_id"] or row["reference_id"])[:60], "SANDBOX test payment (no real money)" if sandbox else "MTN MoMo (automated)",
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
# 9. READ HELPERS (profile page, admin console)
# ══════════════════════════════════════════════════════════════════════════════
def payments_for_technician(conn, tech_id, limit=8):
    return conn.execute("SELECT * FROM momo_payments WHERE user_id = ? ORDER BY id DESC LIMIT ?", (tech_id, limit)).fetchall()


def pending_for_technician(conn, tech_id):
    return conn.execute("SELECT * FROM momo_payments WHERE user_id = ? AND status = 'pending' ORDER BY id DESC LIMIT 1", (tech_id,)).fetchone()


def reason_key(reason):
    r = (reason or "").upper()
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
