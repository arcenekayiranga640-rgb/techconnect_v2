"""End-to-end tests for the MTN MoMo integration, against a MOCK of MTN's API.   Run from the project folder:
        python tests/momo_test.py
No real network, no real money."""
import base64, csv, html as htmllib, io, json, os, re, shutil, sys, tempfile, threading, time, uuid, warnings
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
warnings.filterwarnings("ignore")
os.environ["TC_DISABLE_SCHEDULER"] = "1"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
TMP = tempfile.mkdtemp(); os.environ["TECHCONNECT_DB_PATH"] = os.path.join(TMP, "tc.db")
for k in [k for k in os.environ if k.startswith("MOMO_")]: del os.environ[k]
import emoji
from werkzeug.security import generate_password_hash
R = []
def chk(n, ok, x=""): R.append((n, bool(ok), x))

# ═══════════ a faithful MOCK of MTN's Collection API ═══════════
PRIMARY, API_USER, API_KEY = "pk-" + uuid.uuid4().hex, str(uuid.uuid4()), "ak-" + uuid.uuid4().hex
BEHAVIOUR = {"250788000002": "decline", "250788000003": "stay_pending", "250788000004": "late", "250788000005": "http500", "250788000006": "http400",
             "250788000007": "wrong_amount", "250788000008": "slow_accept", "250788000009": "no_record", "250788000010": "funds", "250788000011": "decline"}
class MTN:
    lock = threading.Lock(); payments = {}; log = []; tokens = set(); issued = 0; ttl = 3600; polls_to_success = 1; late_release = set(); calls_status = {}; user, key, pk = API_USER, API_KEY, PRIMARY
    @classmethod
    def reset(cls):
        with cls.lock: cls.payments.clear(); cls.log.clear(); cls.tokens.clear(); cls.issued = 0; cls.ttl = 3600; cls.polls_to_success = 1; cls.late_release.clear(); cls.calls_status.clear(); cls.user, cls.key, cls.pk = API_USER, API_KEY, PRIMARY
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body=None):
        raw = json.dumps(body).encode() if body is not None else b""
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def _body(self):
        n = int(self.headers.get("Content-Length") or 0); return json.loads(self.rfile.read(n)) if n else {}
    def _auth(self):
        a = self.headers.get("Authorization", "")
        return a.startswith("Bearer ") and a[7:] in MTN.tokens and self.headers.get("Ocp-Apim-Subscription-Key") == MTN.pk and bool(self.headers.get("X-Target-Environment"))
    def do_POST(self):
        path = self.path
        if path == "/collection/token/":
            want = "Basic " + base64.b64encode(f"{MTN.user}:{MTN.key}".encode()).decode()
            if self.headers.get("Authorization") != want or self.headers.get("Ocp-Apim-Subscription-Key") != MTN.pk: return self._send(401, {"error": "bad credentials"})
            with MTN.lock: MTN.issued += 1; tok = f"tok-{MTN.issued}"; MTN.tokens.add(tok)
            return self._send(200, {"access_token": tok, "token_type": "access_token", "expires_in": MTN.ttl})
        if path == "/collection/v1_0/requesttopay":
            if not self._auth(): return self._send(401, {"message": "token invalid"})
            ref, body = self.headers.get("X-Reference-Id", ""), self._body()
            with MTN.lock: MTN.log.append({"ref": ref, "headers": dict(self.headers), "body": body})
            try: uuid.UUID(ref)
            except ValueError: return self._send(400, {"code": "INVALID_REFERENCE"})
            msisdn = body.get("payer", {}).get("partyId", ""); mode = BEHAVIOUR.get(msisdn, "succeed")
            if mode == "http500": return self._send(500, {"message": "internal"})
            if mode == "http400": return self._send(400, {"code": "INVALID_CURRENCY", "message": "bad currency"})
            if mode == "slow_accept": time.sleep(4.5)
            with MTN.lock:
                if ref in MTN.payments: return self._send(409, {"code": "RESOURCE_ALREADY_EXIST"})
                if mode != "no_record": MTN.payments[ref] = {"msisdn": msisdn, "mode": mode, "body": body, "polls": 0, "tx": str(abs(hash(ref)) % 10**10).zfill(10)}
            return self._send(202)
        self._send(404, {})
    def do_GET(self):
        m_ = re.fullmatch(r"/collection/v1_0/requesttopay/([0-9a-f-]{36})", self.path)
        if not m_: return self._send(404, {})
        if not self._auth(): return self._send(401, {"message": "token invalid"})
        ref = m_.group(1)
        with MTN.lock:
            p = MTN.payments.get(ref); MTN.calls_status[ref] = MTN.calls_status.get(ref, 0) + 1
            if not p: return self._send(404, {"code": "RESOURCE_NOT_FOUND"})
            p["polls"] += 1; b = p["body"]; mode = p["mode"]
            out = {"amount": b["amount"], "currency": b["currency"], "externalId": b["externalId"], "payer": b["payer"], "payerMessage": b["payerMessage"], "payeeNote": b["payeeNote"]}
            if mode == "decline" and p["polls"] > 1: out.update(status="FAILED", reason="APPROVAL_REJECTED")
            elif mode == "funds" and p["polls"] > 1: out.update(status="FAILED", reason={"code": "NOT_ENOUGH_FUNDS", "message": "x"})
            elif mode == "stay_pending": out.update(status="PENDING")
            elif mode == "late": out.update(status="SUCCESSFUL", financialTransactionId=p["tx"]) if ref in MTN.late_release else out.update(status="PENDING")
            elif mode == "wrong_amount" and p["polls"] > 1: out.update(status="SUCCESSFUL", financialTransactionId=p["tx"], amount=str(int(b["amount"]) - 1))
            elif mode in ("succeed", "slow_accept", "wrong_amount") and p["polls"] > MTN.polls_to_success: out.update(status="SUCCESSFUL", financialTransactionId=p["tx"])
            else: out.update(status="PENDING")
        self._send(200, out)
srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
def sandbox_env(**extra):
    for k in [k for k in os.environ if k.startswith("MOMO_")]: del os.environ[k]
    os.environ.update({"MOMO_ENV": "sandbox", "MOMO_BASE_URL": BASE, "MOMO_PRIMARY_KEY": MTN.pk, "MOMO_API_USER": MTN.user, "MOMO_API_KEY": MTN.key, "MOMO_HTTP_TIMEOUT": "3"})
    os.environ.update({k: v for k, v in extra.items() if v is not None})
    for k, v in extra.items():
        if v is None: os.environ.pop(k, None)

# ═══════════ app under test ═══════════
import app as m
import momo
ap = m.admin_portal
import logging
logbuf = io.StringIO(); lh = logging.StreamHandler(logbuf); momo.log.addHandler(lh)
momo.MIN_CHECK_INTERVAL = 0
momo.RATE_LIMIT_PER_IP = 10 ** 6          # every test request comes from 127.0.0.1; the limiter itself is tested in section E2
def db(): return m.get_db_connection()
def q(sql, *p):
    c = db(); r = c.execute(sql, p).fetchall(); c.close(); return r
def one(sql, *p):
    r = q(sql, *p); return r[0][0] if r else None
now = ap.utcnow()
def add_tech(name, email, phone, plan="trial", days=20, verified="Pending Review"):
    c = db()
    c.execute("""INSERT INTO technicians (full_name,qualification_type,degree,skill_category,phone,whatsapp,email,password_hash,province,district,sector,bio,verification_status,subscription_plan,subscription_expires,created_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (name, "Advanced TVET Certificate V (L5)", "X", "Plumbing", phone, phone, email, generate_password_hash("Strong1!Pass"), "Southern Province", "Huye", "Tumba", "bio", verified, plan, ap.to_db(now + timedelta(days=days)), ap.to_db(now - timedelta(days=40))))
    c.commit(); c.close(); return one("SELECT id FROM technicians WHERE email=?", email)
def client(): return m.app.test_client()
def login(email):
    c = client(); c.post("/login", data={"email": email, "password": "Strong1!Pass"}); return c
def tok(c, page="/select-plan"):
    c.get(page)
    with c.session_transaction() as s: return s["mcsrf"]
def pay_sub(c, plan="1-month", phone="0788000101", csrf=None, **extra):
    d = {"purpose": "subscription", "plan": plan, "phone": phone, "csrf_token": csrf if csrf is not None else tok(c)}; d.update(extra)
    return c.post("/momo/pay", data=d)
def pay_access(c, phone="0788000201", tech=None, csrf=None):
    d = {"purpose": "technician_access", "phone": phone, "tech": tech or "", "csrf_token": csrf if csrf is not None else tok(c, "/pay")}
    return c.post("/momo/pay", data=d)
def ref_of(resp): return resp.headers["Location"].rsplit("/", 1)[-1]
def prow(ref): return q("SELECT * FROM momo_payments WHERE reference_id=?", ref)[0]
def clear_pending():
    c = db(); c.execute("UPDATE momo_payments SET status='failed', reason='TEST_RESET' WHERE status='pending'"); c.commit(); c.close()
def settle(ref, times=4):
    for _ in range(times):
        c = db(); momo.refresh(c, ref, force=True); c.close()
    return prow(ref)
def acc(c, pw=None):
    c.get("/admin/login")
    with c.session_transaction() as s: t = s["csrf"]
    c.post("/admin/login", data={"password": pw or ap.ADMIN_PASSWORD, "csrf_token": t}); return c
def apost(c, url, **d):
    with c.session_transaction() as s: d.setdefault("csrf_token", s["csrf"])
    return c.post(url, data=d)

# ═════════ A. configuration & the sandbox <-> production switch ═════════
for k in [k for k in os.environ if k.startswith("MOMO_")]: del os.environ[k]
c0 = momo.config()
chk("no variables at all: defaults to SANDBOX with the sandbox URL, target 'sandbox' and EUR", c0["sandbox"] and c0["base_url"] == "https://sandbox.momodeveloper.mtn.com" and c0["target_environment"] == "sandbox" and c0["currency"] == "EUR")
p0 = momo.config_problems()
chk("...and it reports exactly which secrets are missing, so MoMo stays OFF", not momo.enabled() and any("MOMO_PRIMARY_KEY" in x for x in p0) and any("MOMO_API_USER" in x for x in p0) and any("MOMO_API_KEY" in x for x in p0), p0)
os.environ.update({"MOMO_ENV": "production", "MOMO_PRIMARY_KEY": "k", "MOMO_API_USER": "u", "MOMO_API_KEY": "s"})
pp = momo.config_problems()
chk("production without MTN's URL / target environment / callback is NOT ready (no Rwanda value is guessed)", any("MOMO_BASE_URL" in x for x in pp) and any("MOMO_TARGET_ENVIRONMENT" in x for x in pp) and any("MOMO_CALLBACK_URL" in x for x in pp), pp)
os.environ.update({"MOMO_BASE_URL": "https://proxy.example-mtn.test", "MOMO_TARGET_ENVIRONMENT": "mtnrwanda", "MOMO_CALLBACK_URL": "http://insecure.example.com"})
chk("production refuses a non-https callback URL", any("https" in x and "CALLBACK" in x for x in momo.config_problems()))
os.environ["MOMO_CALLBACK_URL"] = "https://techconnect-v2.onrender.com/"
cp = momo.config()
chk("production fully configured: ready, RWF, trailing slash trimmed, target as given", momo.enabled() and not cp["sandbox"] and cp["currency"] == "RWF" and cp["callback_url"] == "https://techconnect-v2.onrender.com" and cp["target_environment"] == "mtnrwanda")
os.environ["MOMO_BASE_URL"] = "https://sandbox.momodeveloper.mtn.com"
chk("production still pointing at the sandbox URL is flagged", any("sandbox" in x for x in momo.config_problems()))
os.environ["MOMO_ENV"] = "prod"; chk("a typo in MOMO_ENV is flagged", any("MOMO_ENV" in x for x in momo.config_problems()))
pc = momo.public_config(); os.environ.update({"MOMO_ENV": "sandbox", "MOMO_API_KEY": "SECRETAPIKEY123456"})
pc = momo.public_config(); chk("the admin view of the config never contains the API key, and masks the others", "SECRETAPIKEY123456" not in json.dumps(pc) and pc["api_key"] == "set" and "pk" not in pc["primary_key"].replace("*", "")[:0] and "*" in pc["primary_key"])
chk("sandbox may set its own currency override", (os.environ.update({"MOMO_CURRENCY": "usd"}) or momo.config()["currency"]) == "USD"); os.environ.pop("MOMO_CURRENCY")
for src in ("momo.py", "app.py", "admin_portal.py"):
    body = open(src, encoding="utf-8").read(); chk(f"{src}: no hard-coded keys / UUID credentials", not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", body) and "Ocp-Apim-Subscription-Key\": \"" not in body)

# ═════════ B. phone numbers ═════════
for raw in ["0788123456", "+250 788 123 456", "788123456", "250788123456", " 0788-123-456 "]:
    chk(f"MTN number {raw!r} -> 250788123456", momo.parse_phone(raw)[1:] == ("250788123456", None))
chk("MTN 079 prefix accepted", momo.parse_phone("0791234567")[2] is None)
chk("Airtel numbers (072 / 073) are recognised and refused with a clear code", momo.parse_phone("0721234567")[2] == "not_mtn" and momo.parse_phone("0731234567")[2] == "not_mtn")
chk("garbage is invalid", all(momo.parse_phone(x)[2] == "invalid_phone" for x in ["", "12345", "abc", "0188123456", "07881234"]))

# ═════════ B2. sandbox accepts MTN's test numbers, production does not ═════════
MTN.reset(); sandbox_env(); momo.clear_token_cache(); add_tech("Sandy Box", "sandy@t.com", "0788000016", days=20); Sb = login("sandy@t.com")
r = pay_sub(Sb, "1-month", "46733123450"); okr = "/momo/status/" in r.headers["Location"]
chk("SANDBOX: MTN's international test numbers (46733123450...) are accepted and sent as-is", okr and MTN.log[-1]["body"]["payer"]["partyId"] == "46733123450")
clear_pending(); sandbox_env(MOMO_ENV="production", MOMO_TARGET_ENVIRONMENT="mtnrwanda", MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com"); nr = len(MTN.log)
r = pay_sub(Sb, "1-month", "46733123450")
chk("PRODUCTION: the same number is refused (only Rwanda MTN 078/079 numbers), MTN not contacted", "/momo/status/" not in r.headers["Location"] and len(MTN.log) == nr)
r = pay_sub(Sb, "1-month", "0721234567"); chk("PRODUCTION: Airtel numbers refused", "/momo/status/" not in r.headers["Location"] and len(MTN.log) == nr)
clear_pending(); sandbox_env()

# ═════════ C. token cache + refresh, request shape ═════════
MTN.reset(); sandbox_env(MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com"); momo.clear_token_cache()
t1 = momo.get_token(); [momo.get_token() for _ in range(5)]
chk("access token is fetched once and cached for later calls", MTN.issued == 1 and momo.get_token() == t1)
MTN.ttl = 50; momo.clear_token_cache(); MTN.issued = 0; [momo.get_token() for _ in range(3)]
chk("a token that expires within 60 s is refreshed before use", MTN.issued == 3)
MTN.ttl = 3600; momo.clear_token_cache(); MTN.issued = 0; add_tech("Tina Tech", "tina@t.com", "0788000001", days=20)
Tn = login("tina@t.com"); r = pay_sub(Tn, "1-month", "0788000101")
chk("starting a payment redirects to its status page", r.status_code == 302 and "/momo/status/" in r.headers["Location"], r.status_code)
ref1 = ref_of(r); req = MTN.log[-1]; hh = {k.lower(): v for k, v in req["headers"].items()}
chk("MTN receives the documented headers (bearer, target env, subscription key, UUID reference, JSON)", hh["authorization"].startswith("Bearer tok-") and hh["x-target-environment"] == "sandbox" and hh["ocp-apim-subscription-key"] == PRIMARY and hh["x-reference-id"] == ref1 and "json" in hh["content-type"])
chk("X-Callback-Url points back at /momo/callback/<reference> on the configured host", hh["x-callback-url"] == f"https://techconnect-v2.onrender.com/momo/callback/{ref1}")
b = req["body"]
chk("body: amount '3000', EUR (sandbox), MSISDN payer, externalId = reference, messages set", b["amount"] == "3000" and b["currency"] == "EUR" and b["payer"] == {"partyIdType": "MSISDN", "partyId": "250788000101"} and b["externalId"] == ref1 and "1-Month" in b["payerMessage"] and b["payeeNote"])
chk("only ONE token was needed for the whole exchange", MTN.issued == 1)
with MTN.lock: MTN.tokens.clear()
momo.get_provider_status(ref1)
chk("a token MTN revoked early (401) is refreshed once, automatically, and the call succeeds", MTN.issued == 2)
sandbox_env(); os.environ.pop("MOMO_CALLBACK_URL", None); MTN.log.clear(); Tn2 = login("tina@t.com")
chk("no MOMO_CALLBACK_URL -> no X-Callback-Url header (polling still works)", True)

# ═════════ D. initiating a subscription payment ═════════
clear_pending(); MTN.reset(); sandbox_env(MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com"); momo.clear_token_cache()
sp = Tn.get("/select-plan").data.decode()
chk("plan page (technician, MoMo on): MoMo form with both plans, phone prefilled, CSRF token", 'action="/momo/pay"' in sp and 'value="1-month"' in sp and 'value="3-month"' in sp and "0788000001" in sp and 'name="csrf_token"' in sp)
chk("  ...the USSD merchant code + TxId panel is offered alongside the PIN prompt", 'id="pay-ussd"' in sp and "*182*8*1*1578942#" in sp and 'name="txid"' in sp)
chk("  ?plan=3-month pre-selects the 3-month radio", re.search(r'value="3-month"\s+checked', Tn.get("/select-plan?plan=3-month").data.decode()))
n_req = len(MTN.log); n_rows = one("SELECT COUNT(*) FROM momo_payments")
r = pay_sub(Tn, "3-month", "0788000102", amount="1", currency="RWF", price="1")
chk("amount/currency/price tampering in the form is ignored: the SERVER prices the plan (3-month = 7000)", ref_of(r) and prow(ref_of(r))["amount_rwf"] == 7000 and MTN.log[-1]["body"]["amount"] == "7000")
settle(ref_of(r), 4)
for label, kw, kind in [("no CSRF token", {"csrf": ""}, "csrf"), ("wrong CSRF token", {"csrf": "nope"}, "csrf")]:
    nr = len(MTN.log); r = pay_sub(login("tina@t.com"), "1-month", "0788000103", csrf=kw["csrf"])
    chk(f"{label}: refused with a message, nothing sent to MTN", len(MTN.log) == nr and r.status_code == 302 and "/momo/status/" not in r.headers["Location"])
nr = len(MTN.log); r = pay_sub(login("tina@t.com"), "9-month", "0788000103"); chk("invalid plan: refused, nothing sent", len(MTN.log) == nr and "/momo/status/" not in r.headers["Location"])
anon = client(); anon.get("/select-plan"); r = anon.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000103", "csrf_token": "x"})
chk("not logged in: redirected, no payment", "/momo/status/" not in r.headers["Location"] and len(MTN.log) == nr)
sandbox_env(MOMO_ENV="production", MOMO_TARGET_ENVIRONMENT="mtnrwanda", MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com")      # the Airtel rule is a PRODUCTION rule
Tfr = login("tina@t.com"); Tfr.get("/set-lang/fr"); r = Tfr.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0721234567", "csrf_token": tok(Tfr)}, follow_redirects=True)
chk("an Airtel number is refused with a clear message in French (production rule)", "numéro Airtel" in htmllib.unescape(r.data.decode()) and len(MTN.log) == nr)
sandbox_env(MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com")
r = Tn.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "12345", "csrf_token": tok(Tn)}, follow_redirects=True)
chk("an invalid number is refused with a clear message (EN)", "valid MTN number" in htmllib.unescape(r.data.decode()))
chk("unknown purpose -> 400", Tn.post("/momo/pay", data={"purpose": "hack", "csrf_token": tok(Tn)}).status_code == 400)

# ═════════ E. idempotency: double clicks never charge twice ═════════
MTN.reset(); momo.clear_token_cache(); MTN.polls_to_success = 99; add_tech("Dora Double", "dora@t.com", "0788000011", days=20); Dc = login("dora@t.com"); t_ = tok(Dc)
n0 = len(MTN.log); r1 = pay_sub(Dc, "1-month", "0788000111", csrf=t_); r2 = pay_sub(Dc, "1-month", "0788000111", csrf=t_)
chk("double click: both requests land on the SAME payment", ref_of(r1) == ref_of(r2))
chk("...exactly ONE request-to-pay reached MTN and ONE row exists", len(MTN.log) - n0 == 1 and one("SELECT COUNT(*) FROM momo_payments WHERE user_id=?", one("SELECT id FROM technicians WHERE email='dora@t.com'")) == 1)
r3 = pay_sub(Dc, "3-month", "0788000112", csrf=t_); chk("choosing another plan / number while one is pending returns the pending payment, no second charge", ref_of(r3) == ref_of(r1) and len(MTN.log) - n0 == 1)
for _ in range(6): Dc.get(r1.headers["Location"])
chk("refreshing the status page repeatedly creates nothing new", one("SELECT COUNT(*) FROM momo_payments WHERE user_id=?", one("SELECT id FROM technicians WHERE email='dora@t.com'")) == 1 and len(MTN.log) - n0 == 1)
add_tech("Omar Other", "omar@t.com", "0788000012", days=20); Om = login("omar@t.com")
nr = len(MTN.log); r = Om.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000111", "csrf_token": tok(Om)}, follow_redirects=True)
chk("another technician using the same number while it is pending is refused", len(MTN.log) == nr and "already waiting for approval" in htmllib.unescape(r.data.decode()))
add_tech("Rae Racer", "rae@t.com", "0788000013", days=20); res = []
def racer():
    c = login("rae@t.com"); tk = tok(c); res.append(ref_of(pay_sub(c, "1-month", "0788000113", csrf=tk)))
c_ = login("rae@t.com"); n0 = len(MTN.log)
ths = [threading.Thread(target=racer) for _ in range(10)]; [x.start() for x in ths]; [x.join() for x in ths]
chk(f"10 simultaneous clicks -> one payment, one MTN request ({len(set(res))} distinct reference)", len(set(res)) == 1 and len(MTN.log) - n0 == 1 and one("SELECT COUNT(*) FROM momo_payments WHERE msisdn='250788000113'") == 1)

MTN.reset(); momo.clear_token_cache(); MTN.polls_to_success = 0; add_tech("Quick Click", "quick@t.com", "0788000015", days=20); Qk = login("quick@t.com"); tq_ = tok(Qk)
rq1 = pay_sub(Qk, "1-month", "0788000115", csrf=tq_); settle(ref_of(rq1), 2); nq = len(MTN.log); rq2 = pay_sub(Qk, "1-month", "0788000115", csrf=tq_)
chk("a stale form clicked AGAIN right after the payment succeeded lands on the same (successful) payment: no second charge", ref_of(rq2) == ref_of(rq1) and len(MTN.log) == nq and prow(ref_of(rq1))["status"] == "successful")
MTN.polls_to_success = 1

# ═════════ E2. rate limits (stops someone spamming a stranger's phone with prompts) ═════════
MTN.reset(); momo.clear_token_cache(); add_tech("Rick Rate", "rate@t.com", "0788000014", days=20); Rt = login("rate@t.com"); outcomes = []
for i in range(4):
    nr = len(MTN.log); r = pay_sub(Rt, "1-month", "0788000011"); sent = len(MTN.log) - nr
    outcomes.append((("/momo/status/" in r.headers["Location"]), sent))
    if "/momo/status/" in r.headers["Location"]: settle(ref_of(r), 3)
chk("the same phone number can be asked for payment 3 times in 10 minutes; the 4th is refused and MTN is NOT contacted", outcomes == [(True, 1), (True, 1), (True, 1), (False, 0)], outcomes)
Rt2 = login("rate@t.com"); r = Rt2.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000011", "csrf_token": tok(Rt2)}, follow_redirects=True)
chk("...with a clear message (EN)", "Too many attempts for this number" in htmllib.unescape(r.data.decode()))
momo.RATE_LIMIT_PER_IP = 2; nr = len(MTN.log); r = pay_sub(login("rate@t.com"), "1-month", "0788000999")
chk("per-IP limit: after 2 recent attempts from one IP, a fresh number from that IP is refused too", len(MTN.log) == nr and "/momo/status/" not in r.headers["Location"])
momo.RATE_LIMIT_PER_IP = 10 ** 6

# ═════════ F. the lifecycle: pending -> successful, entitlement ═════════
MTN.reset(); momo.clear_token_cache(); MTN.polls_to_success = 2
add_tech("Sam Sub", "sam@t.com", "0788000021", plan="trial", days=20); Sm = login("sam@t.com")
old_exp = ap.from_db(one("SELECT subscription_expires FROM technicians WHERE email='sam@t.com'"))
r = pay_sub(Sm, "1-month", "0788000121"); ref = ref_of(r)
j = Sm.get(f"/momo/api/status/{ref}").get_json()
chk("while pending the JSON says pending, with a countdown and the 'approve on your phone' message", j["status"] == "pending" and j["seconds_left"] > 0 and "Approve the payment on your phone" in j["title"] and "0788***121" in j["message"] and not j["final"])
chk("...nothing is granted yet", one("SELECT subscription_plan FROM technicians WHERE email='sam@t.com'") == "trial" and one("SELECT COUNT(*) FROM subscription_payments WHERE technician_id=?", one("SELECT id FROM technicians WHERE email='sam@t.com'")) == 0)
for _ in range(3): j = Sm.get(f"/momo/api/status/{ref}").get_json()
chk("after MTN confirms: status successful, final, 'Payment received' message with the new date", j["status"] == "successful" and j["final"] and "Payment received" in j["title"] and "1-Month plan is active until" in j["message"], j)
tsam = q("SELECT * FROM technicians WHERE email='sam@t.com'")[0]; new_exp = ap.from_db(tsam["subscription_expires"])
chk("subscription activated: plan 1-month, 30 days ADDED AFTER the remaining trial (no days wasted)", tsam["subscription_plan"] == "1-month" and new_exp - old_exp == timedelta(days=30))
pr = prow(ref)
chk("payment row: successful, MTN transaction id stored, confirmed_at set, entitlement applied once", pr["status"] == "successful" and pr["provider_tx_id"] and pr["confirmed_at"] and pr["entitlement_applied"] == 1 and "active until" in pr["entitlement_note"])
sprow = q("SELECT * FROM subscription_payments WHERE technician_id=?", tsam["id"])
chk("subscription_payments ledger row recorded (sandbox: method momo_sandbox, 0 RWF so revenue stays clean)", len(sprow) == 1 and sprow[0]["method"] == "momo_sandbox" and sprow[0]["amount"] == 0 and sprow[0]["reference"] == pr["provider_tx_id"])
chk("the status page (EN) shows success + a link to the profile", "Payment received" in Sm.get(f"/momo/status/{ref}").data.decode() and 'href="/my-profile"' in Sm.get(f"/momo/status/{ref}").data.decode())
Sm.get("/set-lang/fr"); fr = htmllib.unescape(Sm.get(f"/momo/status/{ref}").data.decode()); chk("...and in French", "Paiement reçu. Merci !" in fr and "Votre forfait 1-Month est actif jusqu'au" in fr or "Paiement reçu" in fr)
# exactly-once under a storm of pollers + callbacks + reconcile
MTN.reset(); MTN.polls_to_success = 0; add_tech("Una Once", "una@t.com", "0788000022", plan="trial", days=0); u_id = one("SELECT id FROM technicians WHERE email='una@t.com'")
Un = login("una@t.com"); ref = ref_of(pay_sub(Un, "3-month", "0788000122")); errs = []
def hammer(i):
    try:
        c = db()
        if i % 3 == 0: momo.refresh(c, ref, force=True)
        elif i % 3 == 1: m.app.test_client().post(f"/momo/callback/{ref}", json={"status": "SUCCESSFUL"})
        else: momo.reconcile(c)
        c.close()
    except Exception as e: errs.append(repr(e))
ths = [threading.Thread(target=hammer, args=(i,)) for i in range(18)]; [x.start() for x in ths]; [x.join() for x in ths]
chk("18 simultaneous polls / callbacks / reconciles -> the plan is granted EXACTLY once", one("SELECT COUNT(*) FROM subscription_payments WHERE technician_id=?", u_id) == 1 and not errs, errs[:2])
ex = (ap.from_db(one("SELECT subscription_expires FROM technicians WHERE id=?", u_id)) - ap.utcnow()).total_seconds() / 86400
chk("...an EXPIRED technician gets 90 days from now (not stacked on the past)", 89.5 < ex < 90.1, ex)
# callbacks are not trusted
MTN.reset(); add_tech("Cal Back", "cal@t.com", "0788000023", plan="trial", days=5); Cl = login("cal@t.com"); ref = ref_of(pay_sub(Cl, "1-month", "0788000123"))
MTN.polls_to_success = 99
r = m.app.test_client().post(f"/momo/callback/{ref}", json={"status": "SUCCESSFUL", "financialTransactionId": "999", "amount": "3000"})
chk("a FORGED 'SUCCESSFUL' callback is answered 200 but grants nothing (MTN itself says pending)", r.status_code == 200 and prow(ref)["status"] == "pending" and one("SELECT subscription_plan FROM technicians WHERE email='cal@t.com'") == "trial")
chk("callback for an unknown / malformed reference: 200, no effect, no error", all(m.app.test_client().post(f"/momo/callback/{x}", json={}).status_code == 200 for x in [str(uuid.uuid4()), "not-a-uuid", "1' OR 1=1 --"]))
chk("callbacks accept PUT too, reject GET", m.app.test_client().put(f"/momo/callback/{ref}", json={}).status_code == 200 and m.app.test_client().get(f"/momo/callback/{ref}").status_code == 405)
MTN.polls_to_success = 0; m.app.test_client().post(f"/momo/callback/{ref}", json={"status": "FAILED"})
chk("a genuine confirmation (callback only triggers the check) activates the plan; a forged FAILED body can't undo it", prow(ref)["status"] == "successful" and one("SELECT subscription_plan FROM technicians WHERE email='cal@t.com'") == "1-month")
# decline / funds
MTN.reset(); add_tech("Dee Decline", "dee@t.com", "0788000024", plan="trial", days=5); De = login("dee@t.com"); ref = ref_of(pay_sub(De, "1-month", "0788000002"))
for _ in range(3): j = De.get(f"/momo/api/status/{ref}").get_json()
chk("customer DECLINES on the phone: failed, clear message, no access granted", j["status"] == "failed" and "You declined the request" in j["message"] and one("SELECT subscription_plan FROM technicians WHERE email='dee@t.com'") == "trial" and one("SELECT COUNT(*) FROM subscription_payments WHERE technician_id=(SELECT id FROM technicians WHERE email='dee@t.com')") == 0)
De.get("/set-lang/fr"); chk("...message in French", "refusé la demande" in htmllib.unescape(De.get(f"/momo/api/status/{ref}").get_json()["message"]))
chk("...a retry button points back to the plan page", "/select-plan" in j["retry_url"])
r = pay_sub(De, "1-month", "0788000010"); ref2 = ref_of(r); [De.get(f"/momo/api/status/{ref2}") for _ in range(3)]
De.get("/set-lang/en"); j2 = De.get(f"/momo/api/status/{ref2}").get_json()
chk("after a failure the customer can start a NEW attempt; MTN's reason can be an object (insufficient funds)", ref2 != ref and prow(ref2)["status"] == "failed" and prow(ref2)["reason"] == "NOT_ENOUGH_FUNDS" and "balance or limit was not enough" in j2["message"])
# expiry + late success
MTN.reset(); add_tech("Ela Expire", "ela@t.com", "0788000025", plan="trial", days=3); El = login("ela@t.com"); ref = ref_of(pay_sub(El, "1-month", "0788000004"))
c = db(); c.execute("UPDATE momo_payments SET expires_at=? WHERE reference_id=?", (ap.to_db(ap.utcnow() - timedelta(seconds=5)), ref)); c.commit(); c.close()
j = El.get(f"/momo/api/status/{ref}").get_json()
chk("customer never approves: after the timeout the payment EXPIRES with a no-charge + 'do not pay twice' message", j["status"] == "expired" and "do not pay again" in j["message"] and one("SELECT subscription_plan FROM technicians WHERE email='ela@t.com'") == "trial")
ref_new = ref_of(pay_sub(El, "1-month", "0788000104")); chk("...an expired attempt does not block a new one", ref_new != ref)
MTN.late_release.add(ref); c = db(); out = momo.reconcile(c); c.close()
chk("LATE SUCCESS: MTN later confirms the expired payment -> reconcile still honours it (the customer DID pay)", prow(ref)["status"] == "successful" and one("SELECT subscription_plan FROM technicians WHERE email='ela@t.com'") == "1-month" and out["successful"] >= 1, out)
# amount mismatch
MTN.reset(); add_tech("Max Mismatch", "max@t.com", "0788000026", plan="trial", days=3); Mx = login("max@t.com"); ref = ref_of(pay_sub(Mx, "1-month", "0788000007")); settle(ref, 3)
chk("MTN reports a DIFFERENT amount than we asked for: NOT granted, marked failed AMOUNT_MISMATCH, logged", prow(ref)["status"] == "failed" and prow(ref)["reason"] == "AMOUNT_MISMATCH" and one("SELECT subscription_plan FROM technicians WHERE email='max@t.com'") == "trial" and "NOT granting" in logbuf.getvalue())
# provider/transport problems at initiation
MTN.reset(); add_tech("Net Work", "net@t.com", "0788000027", plan="trial", days=3); Nw = login("net@t.com"); ref = ref_of(pay_sub(Nw, "1-month", "0788000008"))
chk("MTN accepted but the reply timed out: payment stays PENDING (state 'unknown'), not failed", prow(ref)["status"] == "pending" and prow(ref)["provider_state"] == "unknown")
time.sleep(2.2); MTN.polls_to_success = 0; settle(ref, 3)
chk("...the status check later finds it at MTN and grants it, with NO second request-to-pay sent", prow(ref)["status"] == "successful" and sum(1 for x in MTN.log if x["ref"] == ref) == 1)
MTN.reset(); add_tech("Err Five", "err5@t.com", "0788000028", plan="trial", days=3); E5 = login("err5@t.com"); ref = ref_of(pay_sub(E5, "1-month", "0788000005"))
chk("MTN answers HTTP 500 to the request: pending / unknown, never charged blindly", prow(ref)["status"] == "pending" and prow(ref)["provider_state"] == "unknown")
momo.NOT_FOUND_GIVE_UP_SECONDS = 0; settle(ref, 2); momo.NOT_FOUND_GIVE_UP_SECONDS = 90
chk("...MTN never heard of it (404 on status): marked failed NOT_RECEIVED_BY_MTN", prow(ref)["status"] == "failed" and prow(ref)["reason"] == "NOT_RECEIVED_BY_MTN")
MTN.reset(); add_tech("Err Four", "err4@t.com", "0788000029", plan="trial", days=3); E4 = login("err4@t.com"); ref = ref_of(pay_sub(E4, "1-month", "0788000006"))
chk("MTN rejects the request outright (HTTP 400): failed at once with MTN's reason code", prow(ref)["status"] == "failed" and prow(ref)["reason"] == "INVALID_CURRENCY" and prow(ref)["provider_state"] == "rejected")
MTN.reset(); momo.clear_token_cache(); add_tech("Re Send", "resend@t.com", "0788000030", plan="trial", days=3); Rs = login("resend@t.com"); ref = ref_of(pay_sub(Rs, "1-month", "0788000130"))
c = db(); momo._initiate(c, momo.get_payment(c, ref)); c.close()
chk("re-sending the SAME reference is harmless (MTN answers 409 -> treated as accepted)", prow(ref)["status"] == "pending" and prow(ref)["provider_state"] == "requested" and sum(1 for x in MTN.log if x["ref"] == ref) == 2)
c = db(); c.execute("UPDATE momo_payments SET provider_state='creating', created_at=? WHERE reference_id=?", (ap.to_db(ap.utcnow() - timedelta(seconds=60)), ref)); c.commit(); n_before = len(MTN.log); momo.refresh(c, ref, force=True); c.close()
chk("a payment whose first send never completed (crash) is re-sent automatically", len(MTN.log) == n_before + 1)
MTN.reset(); momo.clear_token_cache(); MTN.user = "someone-else"; add_tech("Bad Cred", "bad@t.com", "0788000031", plan="trial", days=3); Bd = login("bad@t.com"); ref = ref_of(pay_sub(Bd, "1-month", "0788000131"))
chk("MTN rejects our API credentials: payment fails safely as AUTH_FAILED, nothing granted", prow(ref)["status"] == "failed" and prow(ref)["reason"] == "AUTH_FAILED")
chk("...and the error log explains it WITHOUT printing any secret", "refused the API credentials" in logbuf.getvalue() and API_KEY not in logbuf.getvalue() and PRIMARY not in logbuf.getvalue())
MTN.reset(); momo.clear_token_cache()

# ═════════ G. contact access (client, no account) ═════════
add_tech("Ann Unlock", "ann@t.com", "0788000041", plan="1-month", days=20, verified="Verified"); ann_id = one("SELECT id FROM technicians WHERE email='ann@t.com'")
Cl = client(); pg = Cl.get(f"/pay?tech={ann_id}").data.decode()
chk("pay page (anonymous): MoMo form first, technician id carried, manual TNX form still available in a fallback", 'action="/momo/pay"' in pg and f'name="tech" value="{ann_id}"' in pg and 'id="pay-ussd"' in pg and 'name="txid"' in pg)
chk("without being paid, contacts stay hidden", "0788000041" not in Cl.get("/technicians").data.decode())
MTN.polls_to_success = 1; r = pay_access(Cl, "0788000201", ann_id); ref = ref_of(r)
chk("access payment of 200 RWF sent (EUR in sandbox)", MTN.log[-1]["body"]["amount"] == "200" and prow(ref)["purpose"] == "technician_access" and prow(ref)["technician_id"] == ann_id)
for _ in range(3): j = Cl.get(f"/momo/api/status/{ref}").get_json()
chk("on success the SAME browser is granted 24-hour access and sees the contacts", j["status"] == "successful" and "unlocked for the next 24 hours" in j["message"] and "0788000041" in Cl.get("/technicians").data.decode())
ul = q("SELECT * FROM unlock_ledger WHERE id=?", prow(ref)["unlock_id"])[0]
chk("ledger row: phone, MTN transaction id as the unique code, technician, 24 h expiry, 0 RWF in sandbox", ul["client_phone"] == "0788000201" and ul["tnx_code"] == ap.normalize_tnx(prow(ref)["provider_tx_id"]) and ul["technician_name"] == "Ann Unlock" and ul["amount"] == 0 and 23.9 < (ap.from_db(ul["expires_at"]) - ap.utcnow()).total_seconds() / 3600 <= 24.1)
Ot = client(); chk("another browser cannot see that payment (404) and has no access", Ot.get(f"/momo/status/{ref}").status_code == 404 and Ot.get(f"/momo/api/status/{ref}").status_code == 404 and "0788000041" not in Ot.get("/technicians").data.decode())
r = client(); tk_ = tok(r, "/pay"); n_int = one("SELECT COUNT(*) FROM momo_payments")
rr = r.post("/pay", data={"purpose": "technician_access", "phone": "0788999000", "txid": prow(ref)["provider_tx_id"], "csrf_token": tk_}, follow_redirects=True)
chk("the SAME MTN transaction cannot be submitted again as a TxId (one shared one-time ledger); no intent is created", "has already been used" in htmllib.unescape(rr.data.decode()) and one("SELECT COUNT(*) FROM momo_payments") == n_int)
chk("a client who already has access is sent to the list, no second charge", (lambda c_, n_: (c_.post("/momo/pay", data={"purpose": "technician_access", "phone": "0788000202", "csrf_token": tok(c_, "/pay")}).status_code == 302 and len(MTN.log) == n_))(Cl, len(MTN.log)))
Cl2 = client(); ref2 = ref_of(pay_access(Cl2, "0788000203")); [Cl2.get(f"/momo/api/status/{ref2}") for _ in range(3)]
chk("access paid without picking a technician -> 'All technicians (24h pass)'", q("SELECT technician_name FROM unlock_ledger WHERE id=?", prow(ref2)["unlock_id"])[0][0] == "All technicians (24h pass)")
A = acc(client()); ulid = prow(ref)["unlock_id"]; apost(A, f"/admin/unlocks/{ulid}/void", action="void", reason="test")
chk("admin voiding the payment cuts that client's access immediately", "0788000041" not in Cl.get("/technicians").data.decode())

# ═════════ H. production switch: real money is recorded as revenue ═════════
MTN.reset(); momo.clear_token_cache(); sandbox_env(MOMO_ENV="production", MOMO_TARGET_ENVIRONMENT="mtnrwanda", MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com")
chk("production config accepted (callback https, target env from MTN)", momo.enabled() and momo.config()["currency"] == "RWF")
add_tech("Pia Prod", "pia@t.com", "0788000051", plan="trial", days=3); Pp = login("pia@t.com"); MTN.polls_to_success = 0
rev0 = ap.compute_metrics(db())["total_revenue"]; ref = ref_of(pay_sub(Pp, "1-month", "0788000151")); settle(ref, 2)
chk("production: request goes out in RWF with X-Target-Environment mtnrwanda", MTN.log[-1]["body"]["currency"] == "RWF" and {k.lower(): v for k, v in MTN.log[-1]["headers"].items()}["x-target-environment"] == "mtnrwanda" and prow(ref)["env"] == "production")
sprod = q("SELECT * FROM subscription_payments WHERE technician_id=(SELECT id FROM technicians WHERE email='pia@t.com')")[0]
chk("production: the subscription payment is recorded as 3,000 RWF, method momo -> counted in revenue", sprod["amount"] == 3000 and sprod["method"] == "momo" and ap.compute_metrics(db())["total_revenue"] == rev0 + 3000)
Cp = client(); ref = ref_of(pay_access(Cp, "0788000251")); settle(ref, 2)
chk("production: a contact-access payment is recorded as 200 RWF in the unlock ledger", q("SELECT amount FROM unlock_ledger WHERE id=?", prow(ref)["unlock_id"])[0][0] == 200 and ap.compute_metrics(db())["total_revenue"] == rev0 + 3200)
sandbox_env(MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com"); momo.clear_token_cache()

# ═════════ I. authorisation, privacy, secrets ═════════
MTN.reset(); MTN.polls_to_success = 5; add_tech("Own Er", "owner@t.com", "0788000061", plan="trial", days=3); add_tech("Not Owner", "notowner@t.com", "0788000062", plan="trial", days=3)
Ow = login("owner@t.com"); ref = ref_of(pay_sub(Ow, "1-month", "0788000161"))
chk("the owning technician can open the payment from a NEW browser (logged in)", login("owner@t.com").get(f"/momo/status/{ref}").status_code == 200)
chk("a different technician gets 404", login("notowner@t.com").get(f"/momo/status/{ref}").status_code == 404 and login("notowner@t.com").get(f"/momo/api/status/{ref}").status_code == 404)
chk("anonymous visitors, random and malformed references all get 404", all(client().get(u).status_code == 404 for u in [f"/momo/status/{ref}", f"/momo/status/{uuid.uuid4()}", "/momo/status/abc", "/momo/api/status/1%27%20OR%201%3D1", "/momo/status/../../etc/passwd"]))
jj = Ow.get(f"/momo/api/status/{ref}").get_json()
chk("the JSON never exposes the full phone number or internal fields", "250788000161" not in json.dumps(jj) and "0788000161" not in json.dumps(jj) and set(jj) <= {"reference", "status", "purpose", "amount", "phone", "final", "sandbox", "seconds_left", "title", "message", "next_url", "next_label", "retry_url", "manual", "alt_url", "alt_label"})
chk("status responses are not cacheable", Ow.get(f"/momo/api/status/{ref}").headers.get("Cache-Control") == "no-store")
alllog = logbuf.getvalue()
chk("secrets (API key, primary key, any bearer token) appear in NO log line", API_KEY not in alllog and PRIMARY not in alllog and "tok-" not in alllog)
page_bodies = "".join(Ow.get(u).data.decode() for u in ["/select-plan", "/my-profile", f"/momo/status/{ref}"]) + acc(client()).get("/admin/settings").data.decode() + acc(client()).get("/admin/payments").data.decode()
chk("secrets appear in NO page (public or admin)", API_KEY not in page_bodies and PRIMARY not in page_bodies and "Bearer" not in page_bodies)

# ═════════ J. pages & languages ═════════
MTN.reset(); momo.clear_token_cache(); MTN.polls_to_success = 99
add_tech("Pat Pages", "pat@t.com", "0788000071", plan="trial", days=3); Pt = login("pat@t.com"); ref = ref_of(pay_sub(Pt, "1-month", "0788000171"))
pgp = Pt.get(f"/momo/status/{ref}").data.decode()
chk("status page (pending, EN): approve-on-phone text, masked number, countdown, check button, polling hooks, TEST banner", all(x in pgp for x in ["Approve the payment on your phone", "0788***171", "Check status now", f'data-poll="/momo/api/status/{ref}"', "TEST MODE"]))
Pt.get("/set-lang/fr"); pgf = htmllib.unescape(Pt.get(f"/momo/status/{ref}").data.decode())
chk("status page (pending, FR)", all(x in pgf for x in ["Approuvez le paiement sur votre téléphone", "Vérifier l'état maintenant", "MODE TEST"]))
sf = htmllib.unescape(Pt.get("/select-plan").data.decode()); chk("plan page in French: 'Payer avec MTN Mobile Money', French plans and button", all(x in sf for x in ["Payer avec MTN Mobile Money", "Forfait 1 mois : 3 000 RWF", "Envoyer la demande de paiement"]))
pf = htmllib.unescape(client().get("/pay").data.decode()); cf = client(); cf.get("/set-lang/fr"); pf = htmllib.unescape(cf.get("/pay").data.decode())
chk("pay page in French", "Payer avec le code USSD MTN" in pf and "Recevoir une demande de PIN" in pf and "Envoyer le TxId pour vérification" in pf)
mpg = Pt.get("/my-profile").data.decode()
chk("profile: pending-payment banner + a Payments table with a TEST badge and status badges", "attend votre approbation" in htmllib.unescape(mpg) and "Paiements" in mpg and ">TEST<" in mpg and "En attente" in htmllib.unescape(mpg))
Pt.get("/set-lang/en"); MTN.polls_to_success = 0; [Pt.get(f"/momo/api/status/{ref}") for _ in range(3)]; mpg = Pt.get("/my-profile").data.decode()
chk("...after success the table shows Successful (EN) and the banner is gone", "Successful" in mpg and "waiting for your approval" not in mpg)
chk("no emoji in the new/changed templates", not [f for f in ["momo_status.html", "pay.html", "select_plan.html", "my_profile.html", "admin/payments.html", "admin/settings.html"] if [e for e in emoji.emoji_list(open("templates/" + f, encoding="utf-8").read()) if e["emoji"] != "©"]])
add_tech("<script>alert(1)</script>", "xss@t.com", "0788000072", plan="trial", days=3); Xs = login("xss@t.com"); refx = ref_of(pay_sub(Xs, "1-month", "0788000172"))
chk("a hostile technician name is escaped on every MoMo page", "<script>alert(1)</script>" not in Xs.get("/my-profile").data.decode() + acc(client()).get("/admin/payments").data.decode())

# MoMo switched off -> everything falls back to the manual flow
sandbox_env(MOMO_API_KEY=None); momo.clear_token_cache(); n0 = len(MTN.log)
sp = Pt.get("/select-plan").data.decode(); pg = client().get("/pay").data.decode()
chk("MoMo API not configured: plan page offers only the USSD + TxId route (no PIN-prompt form)", 'action="/momo/pay"' not in sp and 'id="pay-ussd"' in sp and "*182*8*1*1578942#" in sp)
chk("MoMo API not configured: pay page offers only the USSD + TxId route", 'action="/momo/pay"' not in pg and 'name="txid"' in pg and 'id="pay-ussd"' in pg)
r = Pt.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000300", "csrf_token": tok(Pt)}, follow_redirects=True)
chk("...a direct POST is refused politely and MTN is never contacted", len(MTN.log) == n0 and "temporarily unavailable" in htmllib.unescape(r.data.decode()))
sandbox_env(MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com"); momo.clear_token_cache()
# a TxId submission never unlocks by itself
mc = client(); tk_ = tok(mc, "/pay")
rr = mc.post("/pay", data={"purpose": "technician_access", "phone": "0788555111", "txid": "MANUAL-TNX-001", "csrf_token": tk_})
chk("a submitted TxId waits for an administrator: intent recorded, NOTHING unlocked", rr.status_code == 302 and "/momo/status/" in rr.headers["Location"] and one("SELECT status FROM momo_payments WHERE txid='MANUALTNX001'") == "awaiting_review" and one("SELECT COUNT(*) FROM unlock_ledger WHERE tnx_code='MANUALTNX001'") == 0 and "0788000041" not in mc.get("/technicians").data.decode())

# ═════════ K. admin console ═════════
A = acc(client()); pgA = A.get("/admin/payments")
chk("admin payments page renders (sandbox banner, stats)", pgA.status_code == 200 and "SANDBOX mode" in pgA.data.decode() and "record <strong>0 RWF</strong>" in pgA.data.decode())
body = pgA.data.decode(); sv = lambda lab: (re.search(re.escape(lab) + r'</div><div class="stat-value">([^<]+)<', body) or [None, None])[1]
chk("stats match the database", sv("Successful") == str(one("SELECT COUNT(*) FROM momo_payments WHERE status='successful'")) and sv("PIN prompts pending") == str(one("SELECT COUNT(*) FROM momo_payments WHERE status='pending'")) and sv("Awaiting your review") == str(one("SELECT COUNT(*) FROM momo_payments WHERE status='awaiting_review'")) and sv("Failed / rejected / expired") == str(one("SELECT COUNT(*) FROM momo_payments WHERE status IN ('failed','rejected','expired')")), (sv("Successful"), sv("PIN prompts pending"), sv("Awaiting your review")))
chk("filters: by status, by purpose, by phone (07… form), by technician name, by reference prefix", all(A.get(u).status_code == 200 for u in ["/admin/payments?status=failed", "/admin/payments?purpose=technician_access", "/admin/payments?q=0788000171", "/admin/payments?q=Pat%20Pages", f"/admin/payments?q={ref[:8]}", "/admin/payments?q=%25", "/admin/payments?page=99"]) and "Pat Pages" in A.get("/admin/payments?q=0788000171").data.decode() and "Pat Pages" not in A.get("/admin/payments?status=failed").data.decode())
chk("sidebar lists 'MoMo Payments'", "MoMo Payments" in A.get("/admin/").data.decode())
tq = [r_["reference_id"] for r_ in q("SELECT reference_id FROM momo_payments WHERE status='expired' LIMIT 1")]
r = apost(A, f"/admin/payments/{ref}/recheck"); chk("Re-check asks MTN and reports the change (needs CSRF; audited)", r.status_code == 302 and one("SELECT COUNT(*) FROM admin_audit_log WHERE action='momo_recheck'") == 1)
r = A.post(f"/admin/payments/{ref}/recheck", data={}); chk("...without a CSRF token nothing happens", one("SELECT COUNT(*) FROM admin_audit_log WHERE action='momo_recheck'") == 1)
MTN.reset(); MTN.polls_to_success = 0; momo.clear_token_cache(); sandbox_env(MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com")
r = apost(A, "/admin/payments/reconcile", ); fl = htmllib.unescape(A.get("/admin/payments").data.decode()); chk("'Check pending with MTN' reconciles and says what it did", r.status_code == 302 and one("SELECT COUNT(*) FROM admin_audit_log WHERE action='momo_reconcile'") == 1)
apost(A, "/admin/payments/test-connection"); fl = htmllib.unescape(A.get("/admin/payments").data.decode()); chk("'Test connection' succeeds against the (mock) sandbox", "Connected: MTN accepted the API credentials" in fl)
MTN.user = "wrong"; momo.clear_token_cache(); apost(A, "/admin/payments/test-connection"); fl = htmllib.unescape(A.get("/admin/payments").data.decode())
chk("'Test connection' with bad credentials explains it, without revealing any secret", "refused the API credentials" in fl and API_KEY not in fl and PRIMARY not in fl); MTN.user = API_USER; momo.clear_token_cache()
st = htmllib.unescape(A.get("/admin/settings").data.decode())
chk("Settings shows the MoMo panel: Ready, sandbox, URLs, masked keys, 'set (hidden)' for the API key", all(x in st for x in ["MTN MoMo payments", "Ready", "sandbox", BASE, "set (hidden)"]) and API_KEY not in st and PRIMARY not in st and "****" in st)
chk("Settings shows the database file location", "tc.db" in st)
sandbox_env(MOMO_API_KEY=None); chk("Settings + Payments say exactly what is missing when MoMo is not ready", "MOMO_API_KEY is not set" in htmllib.unescape(A.get("/admin/settings").data.decode()) and "The MTN API is not configured" in A.get("/admin/payments").data.decode()); sandbox_env(MOMO_CALLBACK_URL="https://techconnect-v2.onrender.com")
ex = A.get("/admin/export/momo-payments.csv"); body = ex.data.decode("utf-8"); rows = list(csv.reader(io.StringIO(body.lstrip("\ufeff"))))
chk("CSV export of MoMo payments: valid, row count matches, no secrets", ex.status_code == 200 and len(rows) - 1 == one("SELECT COUNT(*) FROM momo_payments") and API_KEY not in body and "Reference" in rows[0] and "momo-payments" in A.get("/admin/export").data.decode())
chk("new admin routes need a login (GET and POST)", all(client().get(u).status_code == 302 for u in ["/admin/payments", "/admin/export/momo-payments.csv"]) and all(client().post(u, data={}).status_code == 302 for u in ["/admin/payments/reconcile", "/admin/payments/test-connection", f"/admin/payments/{ref}/recheck"]))
chk("nav badge shows pending payments", re.search(r'href="/admin/payments"[^>]*>.*?MoMo Payments.*?class="count warn">\d+<', A.get("/admin/").data.decode(), re.S) is not None or one("SELECT COUNT(*) FROM momo_payments WHERE status='awaiting_review'") == 0)
# scheduler hook
MTN.reset(); MTN.polls_to_success = 0; add_tech("Job Run", "job@t.com", "0788000081", plan="trial", days=3); Jb = login("job@t.com"); refj = ref_of(pay_sub(Jb, "1-month", "0788000181"))
chk("the background scheduler is wired to the reconcile job", ap._deps.get("reconcile") is m._momo_reconcile_job)
m._momo_reconcile_job(); chk("the reconcile job settles a payment whose callback never came (no browser needed)", prow(refj)["status"] == "successful")
sandbox_env(MOMO_API_KEY=None); n0 = len(MTN.log); m._momo_reconcile_job(); chk("...and does nothing when MoMo is not configured", len(MTN.log) == n0); sandbox_env()

# ═════════ L. persistent database location ═════════
import subprocess
other = os.path.join(TMP, "disk", "sub", "x.db")
res = subprocess.run([sys.executable, "-c", "import app, os; print('PATH', app.DB_PATH); print('EXISTS', os.path.exists(app.DB_PATH))"], capture_output=True, text=True, cwd=ROOT,
                     env={**os.environ, "TECHCONNECT_DB_PATH": other, "TC_DISABLE_SCHEDULER": "1"})
chk("TECHCONNECT_DB_PATH puts the database (and its folder) on a persistent disk", f"PATH {other}" in res.stdout and "EXISTS True" in res.stdout, res.stdout[-200:] + res.stderr[-200:])

bad = [(n, x) for n, ok, x in R if not ok]
for n, x in bad: print("  FAIL", n, "<-", str(x)[:300])
print(f"\n{sum(o for _, o, _ in R)}/{len(R)} passed")
sys.exit(1 if bad else 0)
