"""Tests for: WAF/HTML-page detection, the circuit breaker + USSD fallback, the provider interface, and the USSD + TxId
manual payment flow with administrator approval.   Run from the project folder:   python tests/manual_gateway_test.py"""
import base64, csv, hashlib, hmac, html as htmllib, io, json, os, re, shutil, sqlite3, sys, tempfile, threading, time, uuid, warnings
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
warnings.filterwarnings("ignore")
os.environ["TC_DISABLE_SCHEDULER"] = "1"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
TMP = tempfile.mkdtemp(); os.environ["TECHCONNECT_DB_PATH"] = os.path.join(TMP, "tc.db")
for k in [k for k in os.environ if k.startswith(("MOMO_", "AGGREGATOR_"))]: del os.environ[k]
import emoji
from werkzeug.security import generate_password_hash
R = []
def chk(n, ok, x=""): R.append((n, bool(ok), x))

# ═══════════ mock MTN gateway that can imitate the F5 'Request Rejected' page ═══════════
PRIMARY, API_USER, API_KEY = "pk-" + uuid.uuid4().hex, str(uuid.uuid4()), "ak-" + uuid.uuid4().hex
SUPPORT_IDS = ["9064619737674586136", "9064619737674948714", "9064619737874576720", "9064619737674809915"]     # the four real IDs from the incident
class MTN:
    lock = threading.Lock(); payments = {}; seen = []; tokens = set(); issued = 0; waf = None; waf_n = 0; polls_to_success = 0
    @classmethod
    def reset(cls):
        with cls.lock: cls.payments.clear(); cls.seen.clear(); cls.tokens.clear(); cls.issued = 0; cls.waf = None; cls.waf_n = 0; cls.polls_to_success = 0
WAF_PAGE = ("<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your administrator."
            "<br><br>Your support ID is: {sid}<br><br><a href='javascript:history.back();'>[Go Back]</a></body></html>")
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _raw(self, code, body, ctype):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def _json(self, code, body=None): self._raw(code, json.dumps(body) if body is not None else "", "application/json")
    def _kind(self): return "token" if "/token" in self.path else ("status" if self.command == "GET" else "pay")
    def _waf(self):
        mode, kind = MTN.waf, self._kind()
        with MTN.lock: MTN.seen.append({"kind": kind, "headers": {k.lower(): v for k, v in self.headers.items()}})
        if mode in ("all", "after_token", "status_only", "token_only") and (mode == "all" or (mode == "after_token" and kind != "token") or (mode == "status_only" and kind == "status") or (mode == "token_only" and kind == "token")):
            with MTN.lock: sid = SUPPORT_IDS[MTN.waf_n % len(SUPPORT_IDS)]; MTN.waf_n += 1
            self._raw(200, WAF_PAGE.format(sid=sid), "text/html; charset=utf-8"); return True
        if mode == "plain_ok": self._raw(200, "OK", "text/plain"); return True
        return False
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0); body = json.loads(self.rfile.read(n)) if n else {}
        if self._waf(): return
        if self.path == "/collection/token/":
            want = "Basic " + base64.b64encode(f"{API_USER}:{API_KEY}".encode()).decode()
            if self.headers.get("Authorization") != want or self.headers.get("Ocp-Apim-Subscription-Key") != PRIMARY: return self._json(401, {"error": "bad credentials"})
            with MTN.lock: MTN.issued += 1; tok = f"tok-{MTN.issued}"; MTN.tokens.add(tok)
            if MTN.waf == "json_as_html": return self._raw(200, json.dumps({"access_token": tok, "expires_in": 3600}), "text/html")
            return self._json(200, {"access_token": tok, "token_type": "access_token", "expires_in": 3600})
        if self.path == "/collection/v1_0/requesttopay":
            if self.headers.get("Authorization", "")[7:] not in MTN.tokens: return self._json(401, {})
            ref = self.headers.get("X-Reference-Id", "")
            with MTN.lock:
                if ref in MTN.payments: return self._json(409, {"code": "RESOURCE_ALREADY_EXIST"})
                MTN.payments[ref] = {"body": body, "polls": 0, "tx": str(abs(hash(ref)) % 10**10).zfill(10)}
            return self._json(202)
        self._json(404, {})
    def do_GET(self):
        if self._waf(): return
        m_ = re.fullmatch(r"/collection/v1_0/requesttopay/([0-9a-f-]{36})", self.path)
        if not m_ or self.headers.get("Authorization", "")[7:] not in MTN.tokens: return self._json(404 if not m_ else 401, {})
        with MTN.lock:
            p = MTN.payments.get(m_.group(1))
            if not p: return self._json(404, {})
            p["polls"] += 1; b = p["body"]
            out = {"amount": b["amount"], "currency": b["currency"], "externalId": b["externalId"], "payer": b["payer"]}
            out.update(status="SUCCESSFUL", financialTransactionId=p["tx"]) if p["polls"] > MTN.polls_to_success else out.update(status="PENDING")
        if MTN.waf == "json_as_html": return self._raw(200, json.dumps(out), "text/html")
        self._json(200, out)
srv = ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{srv.server_address[1]}"
def api_env(**extra):
    for k in [k for k in os.environ if k.startswith("MOMO_")]: del os.environ[k]
    os.environ.update({"MOMO_ENV": "sandbox", "MOMO_BASE_URL": BASE, "MOMO_PRIMARY_KEY": PRIMARY, "MOMO_API_USER": API_USER, "MOMO_API_KEY": API_KEY, "MOMO_HTTP_TIMEOUT": "3"})
    for k, v in extra.items():
        if v is None: os.environ.pop(k, None)
        else: os.environ[k] = v

import app as m
import momo
ap = m.admin_portal
import logging
logbuf = io.StringIO(); lh = logging.StreamHandler(logbuf); momo.log.addHandler(lh)
momo.MIN_CHECK_INTERVAL = 0; momo.RATE_LIMIT_PER_IP = 10 ** 6
def db(): return m.get_db_connection()
def q(sql, *p):
    c = db(); r = c.execute(sql, p).fetchall(); c.close(); return r
def one(sql, *p):
    r = q(sql, *p); return r[0][0] if r else None
now = ap.utcnow(); _seq = [0]
def add_tech(name, email, phone, plan="trial", days=20, verified="Verified"):
    c = db()
    c.execute("""INSERT INTO technicians (full_name,qualification_type,degree,skill_category,phone,whatsapp,email,password_hash,province,district,sector,bio,verification_status,subscription_plan,subscription_expires,created_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (name, "Advanced TVET Certificate V (L5)", "X", "Plumbing", phone, phone, email, generate_password_hash("Strong1!Pass"), "Southern Province", "Huye", "Tumba", "bio", verified, plan, ap.to_db(now + timedelta(days=days)), ap.to_db(now - timedelta(days=40))))
    c.commit(); c.close(); return one("SELECT id FROM technicians WHERE email=?", email)
def client(): return m.app.test_client()
def login(email):
    c = client(); c.post("/login", data={"email": email, "password": "Strong1!Pass"}); return c
def tok(c, page="/pay"):
    c.get(page)
    with c.session_transaction() as s: return s["mcsrf"]
def next_phone(): _seq[0] += 1; return f"07880{_seq[0]:05d}"
def next_tx(): _seq[0] += 1; return f"TX{_seq[0]:08d}"
def submit(c, purpose="technician_access", txid=None, phone=None, plan="", tech="", csrf=None, follow=False, page=None):
    d = {"purpose": purpose, "txid": txid or next_tx(), "phone": phone or next_phone(), "plan": plan, "tech": tech, "csrf_token": csrf if csrf is not None else tok(c, page or ("/select-plan" if purpose == "subscription" else "/pay"))}
    return c.post("/momo/manual", data=d, follow_redirects=follow)
def ref_of(resp): return resp.headers["Location"].rsplit("/", 1)[-1]
def prow(ref): return q("SELECT * FROM momo_payments WHERE reference_id=?", ref)[0]
def acc():
    c = client(); c.get("/admin/login")
    with c.session_transaction() as s: t = s["csrf"]
    c.post("/admin/login", data={"password": ap.ADMIN_PASSWORD, "csrf_token": t}); return c
def apost(c, url, **d):
    with c.session_transaction() as s: d.setdefault("csrf_token", s["csrf"])
    return c.post(url, data=d)
def clear_events():
    c = db(); c.execute("DELETE FROM momo_events"); c.commit(); c.close()
def clear_pending():
    c = db(); c.execute("UPDATE momo_payments SET status='failed', reason='TEST_RESET' WHERE status IN ('pending','awaiting_review')"); c.commit(); c.close()
def clear_api_pending():
    c = db(); c.execute("UPDATE momo_payments SET status='failed', reason='TEST_RESET' WHERE status='pending'"); c.commit(); c.close()
USSD = "*182*8*1*1578942#"

# ═════════ A. an HTML 'Request Rejected' page is NEVER mistaken for an answer ═════════
MTN.reset(); api_env(); momo.clear_token_cache()
MTN.waf = "all"; blocked = None
try: momo.get_token(force=True)
except momo.MomoGatewayBlocked as e: blocked = e
chk("token endpoint: HTTP 200 text/html 'Request Rejected' raises MomoGatewayBlocked (never parsed as JSON / success)", blocked is not None and blocked.http_status == 200 and blocked.endpoint == "/collection/token/")
chk("...the Support ID is extracted from the page", blocked and blocked.support_id == SUPPORT_IDS[0], blocked and blocked.support_id)
chk("...nothing was cached as a token", momo._token_cache == {})
for mode, label in (("json_as_html", "a JSON body labelled text/html"), ("plain_ok", "a plain-text 'OK' body")):
    MTN.reset(); MTN.waf = mode; momo.clear_token_cache(); err = None
    try: momo.get_token(force=True)
    except momo.MomoGatewayBlocked as e: err = e
    chk(f"an unexpected reply ({label}) is treated as a gateway problem, not as success", err is not None)
MTN.reset(); momo.clear_token_cache(); momo.get_token(force=True)
hh = MTN.seen[-1]["headers"]
chk("every request identifies itself (User-Agent TechConnect-Payments/1.0) and asks for JSON", hh.get("user-agent") == "TechConnect-Payments/1.0" and hh.get("accept") == "application/json")
chk("the bodiless token POST sends Content-Length: 0 (MTN answers 411 otherwise)", hh.get("content-length") == "0")

# ═════════ B. a blocked PIN-prompt payment: failed safely, incident recorded, USSD offered ═════════
clear_events(); MTN.reset(); momo.clear_token_cache(); add_tech("Wanda Waf", "wanda@t.com", "0788000401", plan="trial", days=5)
W = login("wanda@t.com"); W.get("/select-plan")
with W.session_transaction() as s: tk = s["mcsrf"]
MTN.waf = "all"
r = W.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000501", "csrf_token": tk})
ref = ref_of(r); row = prow(ref)
chk("WAF blocks the token call: the payment is FAILED (GATEWAY_BLOCKED), not pending, not successful", row["status"] == "failed" and row["reason"] == "GATEWAY_BLOCKED" and row["provider_state"] == "rejected")
chk("...nothing was granted", one("SELECT subscription_plan FROM technicians WHERE email='wanda@t.com'") == "trial" and one("SELECT COUNT(*) FROM subscription_payments WHERE technician_id=(SELECT id FROM technicians WHERE email='wanda@t.com')") == 0)
ev = q("SELECT * FROM momo_events")
chk("...the incident is recorded with endpoint, HTTP status and the Support ID", len(ev) == 1 and ev[0]["endpoint"] == "/collection/token/" and ev[0]["http_status"] == 200 and ev[0]["support_id"] in SUPPORT_IDS)
j = W.get(f"/momo/api/status/{ref}").get_json()
chk("the status page says the automatic prompt is unavailable and that the customer was NOT charged", j["status"] == "failed" and "temporarily unavailable" in j["message"] and "not been charged" in j["message"])
chk("...and offers 'Pay with the USSD code instead' straight to the USSD panel", j["alt_url"].endswith("/select-plan#pay-ussd") and "USSD" in j["alt_label"])
pg = W.get(f"/momo/status/{ref}").data.decode(); chk("...visible on the page as a second button", 'id="alt-link"' in pg and "#pay-ussd" in pg)
Wf = login("wanda@t.com"); Wf.get("/set-lang/fr"); jf = Wf.get(f"/momo/api/status/{ref}").get_json()
chk("...and in French", "temporairement indisponible" in jf["message"] and "code USSD" in jf["alt_label"])
MTN.reset(); MTN.waf = "after_token"; momo.clear_token_cache(); clear_pending(); clear_events()
W2 = login("wanda@t.com"); r = W2.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000502", "csrf_token": tok(W2, "/select-plan")}); ref2 = ref_of(r)
ev = q("SELECT * FROM momo_events")
chk("WAF blocks requesttopay (token fine): failed GATEWAY_BLOCKED; the endpoint recorded is requesttopay", prow(ref2)["reason"] == "GATEWAY_BLOCKED" and ev and ev[0]["endpoint"] == "/collection/v1_0/requesttopay")

# ═════════ C. a status check that gets an HTML page keeps waiting (never fails, never succeeds) ═════════
MTN.reset(); momo.clear_token_cache(); clear_pending(); clear_events(); MTN.polls_to_success = 0
add_tech("Stu Status", "stu@t.com", "0788000402", plan="trial", days=5); St = login("stu@t.com")
r = St.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000503", "csrf_token": tok(St, "/select-plan")}); ref = ref_of(r)
MTN.waf = "status_only"; c = db(); row = momo.refresh(c, ref, force=True); c.close()
chk("while MTN's gateway answers the STATUS check with an HTML page the payment simply stays pending", row["status"] == "pending" and one("SELECT subscription_plan FROM technicians WHERE email='stu@t.com'") == "trial")
chk("...and the block is recorded", one("SELECT COUNT(*) FROM momo_events WHERE endpoint LIKE '%requesttopay/%'") == 1)
MTN.waf = None; c = db(); row = momo.refresh(c, ref, force=True); c.close()
chk("once MTN answers properly the payment completes and the plan is granted", row["status"] == "successful" and one("SELECT subscription_plan FROM technicians WHERE email='stu@t.com'") == "1-month")

# ═════════ D. circuit breaker: three blocks switch the PIN prompt off, USSD takes over ═════════
MTN.reset(); momo.clear_token_cache(); clear_pending(); clear_events(); api_env()
C0 = client(); pg = C0.get("/pay").data.decode()
chk("healthy: /pay offers BOTH the PIN prompt and the USSD panel", 'action="/momo/pay"' in pg and 'id="pay-ussd"' in pg)
MTN.waf = "all"
for i in range(3):
    cc = client(); cc.post("/momo/pay", data={"purpose": "technician_access", "phone": f"0788000{600+i}", "tech": "", "csrf_token": tok(cc)})
c = db(); chk("after 3 gateway blocks within 10 minutes the circuit is OPEN", momo.circuit_open(c) and momo.recent_blocks(c) == 3 and not momo.api_available(c)); c.close()
nreq = len(MTN.seen); cc = client(); r = cc.post("/momo/pay", data={"purpose": "technician_access", "phone": "0788000650", "tech": "", "csrf_token": tok(cc)}, follow_redirects=True)
chk("...a new PIN-prompt request is refused up front, MTN is NOT hit again, with a clear message", len(MTN.seen) == nreq and "temporarily unavailable" in htmllib.unescape(r.data.decode()))
pg = C0.get("/pay").data.decode()
chk("...the PIN-prompt form disappears and a notice + the USSD panel remain", 'action="/momo/pay"' not in pg and 'id="pay-ussd"' in pg and "temporarily unavailable" in pg)
A = acc(); ap_ = A.get("/admin/payments").data.decode()
chk("the admin page warns that MTN's gateway is blocking, lists the Support IDs and our User-Agent", "MTN's API gateway is rejecting our requests" in ap_ and all(s in ap_ for s in SUPPORT_IDS[:3]) and "TechConnect-Payments/1.0" in ap_)
c = db(); esc = momo.escalation_message(c); c.close()
chk("the generated MTN support message contains the recorded Support IDs, the four questions and NO secrets", all(s in esc for s in SUPPORT_IDS[:3]) and "Which WAF rule" in esc and "momodeveloper.mtn.co.rw" in esc and API_KEY not in esc and PRIMARY not in esc and "Basic" not in esc)
chk("...and the same message is on the admin page, ready to copy", 'id="esc-text"' in ap_ and "Support IDs:" in htmllib.unescape(ap_))
r = apost(A, "/admin/payments/test-connection"); fl = htmllib.unescape(A.get("/admin/payments").data.decode())
chk("'Test connection' under a WAF block reports it clearly with a Support ID and says it is not a TechConnect error", "blocked the request" in fl and "not a TechConnect error" in fl and re.search(r"Support ID \d{15,}", fl))
chk("...and is audited", one("SELECT COUNT(*) FROM admin_audit_log WHERE action='momo_test_connection' AND detail LIKE '%blocked%'") == 1)
c = db(); c.execute("UPDATE momo_events SET created_at=?", (ap.to_db(ap.utcnow() - timedelta(minutes=30)),)); c.commit(); chk("blocks older than the window no longer count: the circuit closes by itself", not momo.circuit_open(c)); c.close()
MTN.waf = None; chk("and the PIN prompt comes back on /pay", 'action="/momo/pay"' in client().get("/pay").data.decode())
apost(A, "/admin/payments/test-connection"); chk("'Test connection' succeeds again once MTN answers", "Connected: MTN accepted" in htmllib.unescape(A.get("/admin/payments").data.decode()))

# ═════════ E. the provider interface ═════════
chk("three providers are registered behind one interface", set(momo.PROVIDERS) == {"mtn_api", "manual_ussd_txid", "webhook_aggregator"} and all(isinstance(p, momo.PaymentProvider) for p in momo.PROVIDERS.values()))
c = db(); ov = {p["name"]: p for p in momo.provider_overview(c)}; c.close()
chk("readiness: API ready (configured), manual USSD ready (default), aggregator NOT ready (fail-closed)", ov["mtn_api"]["ready"] and ov["manual_ussd_txid"]["ready"] and not ov["webhook_aggregator"]["ready"])
chk("capabilities are declared (push / polling / admin review)", ov["mtn_api"]["push"] and ov["mtn_api"]["polling"] and ov["manual_ussd_txid"]["review"] and not ov["manual_ussd_txid"]["polling"])
agg = momo.PROVIDERS["webhook_aggregator"]; raised = 0
for fn in (lambda: agg.initiate(None, {}), lambda: agg.check(None, {})):
    try: fn()
    except NotImplementedError: raised += 1
chk("the aggregator adapter is an honest skeleton: initiate()/check() refuse to run until implemented", raised == 2)
sig = hmac.new(b"s3cret", b'{"x":1}', hashlib.sha256).hexdigest()
chk("aggregator signature check: correct HMAC accepted (also with 'sha256=' prefix), wrong / empty / empty-secret rejected", agg.verify_signature("s3cret", b'{"x":1}', sig) and agg.verify_signature("s3cret", b'{"x":1}', "sha256=" + sig) and not agg.verify_signature("s3cret", b'{"x":2}', sig) and not agg.verify_signature("s3cret", b'{"x":1}', "") and not agg.verify_signature("", b'{"x":1}', sig))
chk("webhook endpoint is CLOSED (404) while no aggregator is configured, for every provider name", all(client().post(f"/payments/webhook/{n}", data=b"{}").status_code == 404 for n in ("webhook_aggregator", "mtn_api", "manual_ussd_txid", "x")))
os.environ.update({"AGGREGATOR_ENABLED": "1", "AGGREGATOR_API_KEY": "k", "AGGREGATOR_WEBHOOK_SECRET": "s3cret", "AGGREGATOR_BASE_URL": "https://agg.example"})
chk("webhook (configured): missing or wrong signature -> 401", client().post("/payments/webhook/webhook_aggregator", data=b'{"x":1}').status_code == 401 and client().post("/payments/webhook/webhook_aggregator", data=b'{"x":1}', headers={"X-Signature": "00"}).status_code == 401)
chk("webhook (configured): a correctly signed body for an unknown reference is accepted (200) and changes nothing", client().post("/payments/webhook/webhook_aggregator", data=b'{"x":1}', headers={"X-Signature": sig}).status_code == 200)
c = db(); c.execute("""INSERT INTO momo_payments (reference_id,purpose,amount_rwf,currency,msisdn,env,status,provider,dedupe_key,created_at,updated_at,expires_at)
                     VALUES ('11111111-1111-4111-8111-111111111111','technician_access',200,'RWF','250788000999','production','pending','webhook_aggregator','agg:1',?,?,?)""", (ap.to_db(now), ap.to_db(now), ap.to_db(now + timedelta(hours=1)))); c.commit(); c.close()
body = b'{"reference_id": "11111111-1111-4111-8111-111111111111"}'; sg = hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
chk("webhook (configured): a signed body for a real payment answers 501 until the adapter is implemented, and grants NOTHING", client().post("/payments/webhook/webhook_aggregator", data=body, headers={"X-Signature": sg}).status_code == 501 and one("SELECT status FROM momo_payments WHERE reference_id='11111111-1111-4111-8111-111111111111'") == "pending")
for k in [k for k in os.environ if k.startswith("AGGREGATOR_")]: del os.environ[k]
c = db(); c.execute("DELETE FROM momo_payments WHERE provider='webhook_aggregator'"); c.commit(); c.close()

# ═════════ F. the USSD + TxId panel ═════════
api_env(); C = client(); pg = C.get("/pay?tech=7").data.decode()
chk("/pay shows the amount, the merchant USSD code in a <code> element and a Copy button", "200 RWF" in pg and f'<code id="ussd-code" translate="no">{USSD}</code>' in pg and 'id="ussd-copy"' in pg)
chk("...a one-tap 'Dial now' link with the '#' encoded (tel:*182*8*1*1578942%23)", 'href="tel:*182*8*1*1578942%23"' in pg)
chk("...the TxId form with payer number, CSRF token, technician id and the verification notice", all(x in pg for x in ['name="txid"', 'name="phone"', 'name="csrf_token"', 'name="tech" value="7"', "Nothing is unlocked until an administrator"]))
chk("...step text uses the real amount", "enter the exact amount (<span" in pg.replace("Enter", "enter") or "exact amount" in pg)
fr = client(); fr.get("/set-lang/fr"); pf = htmllib.unescape(fr.get("/pay").data.decode())
chk("/pay in French: title, copy/dial buttons, TxId field and verification notice", all(x in pf for x in ["Payer avec le code USSD MTN", "Copier le code", "Composer maintenant", "Identifiant de transaction (TxId)", "Rien n'est débloqué tant qu'un administrateur"]))
add_tech("Pam Plan", "pam@t.com", "0788000403", plan="trial", days=5); Pm = login("pam@t.com"); sp = Pm.get("/select-plan?plan=3-month").data.decode()
chk("plan page: both plans as radios (3-month pre-selected), amount 7,000 shown and updated by the radios, USSD code present", 'value="3-month" data-amount="7000" checked' in sp and "7,000 RWF" in sp and 'id="pay-ussd"' in sp and USSD in sp)
chk("plan buttons scroll to the PIN form when the API is up", "#how-to-pay" in sp)
os.environ["MOMO_MERCHANT_USSD"] = "*182*8*1*999#"; chk("MOMO_MERCHANT_USSD overrides the merchant code", "*182*8*1*999#" in client().get("/pay").data.decode() and "tel:*182*8*1*999%23" in client().get("/pay").data.decode())
for bad in ("javascript:alert(1)", '*182#"><script>alert(1)</script>', "182*8*1*999#", "*182*8*1*999"):
    os.environ["MOMO_MERCHANT_USSD"] = bad; out = client().get("/pay").data.decode()
    chk(f"an invalid MOMO_MERCHANT_USSD ({bad[:22]!r}) is ignored: default code shown, nothing injected", USSD in out and "<script>alert(1)" not in out and "javascript:alert" not in out)
os.environ.pop("MOMO_MERCHANT_USSD")

# ═════════ G. submitting a TxId (client access) ═════════
clear_pending(); Cg = client(); n0 = one("SELECT COUNT(*) FROM unlock_ledger"); tx = next_tx(); ph = next_phone()
r = submit(Cg, txid=tx.lower(), phone=ph, tech=""); ref = ref_of(r); row = prow(ref)
chk("a valid TxId becomes a payment intent AWAITING REVIEW", r.status_code == 302 and "/momo/status/" in r.headers["Location"] and row["status"] == "awaiting_review" and row["provider"] == "manual_ussd_txid")
chk("...amount fixed by the server (200 RWF), RWF, real money, TxId normalised, payer number recorded", row["amount_rwf"] == 200 and row["currency"] == "RWF" and row["env"] == "production" and row["txid"] == tx and row["msisdn"] == "250" + ph[1:])
chk("...NOTHING is unlocked: no ledger row, no access for that browser", one("SELECT COUNT(*) FROM unlock_ledger") == n0 and row["entitlement_applied"] == 0 and "0788" not in Cg.get("/technicians").data.decode().replace(ph, ""))
j = Cg.get(f"/momo/api/status/{ref}").get_json()
chk("status JSON: 'We are verifying your payment', not final, TxId shown only as its last 4 characters", j["status"] == "awaiting_review" and not j["final"] and j["manual"] and tx[-4:] in j["message"] and tx not in j["message"] and "verifying" in j["title"])
pg = Cg.get(f"/momo/status/{ref}").data.decode(); chk("status page renders the verification state with polling hooks", "We are verifying your payment" in pg and f'data-poll="/momo/api/status/{ref}"' in pg and "Check status now" in pg)
chk("another browser cannot see this payment (404)", client().get(f"/momo/status/{ref}").status_code == 404)
Cfr = client(); Cfr.get("/set-lang/fr"); rf = submit(Cfr, page="/pay"); jf = Cfr.get(f"/momo/api/status/{ref_of(rf)}").get_json()
chk("French verification message", "Nous vérifions votre paiement" in jf["title"])
# validation
nrows = one("SELECT COUNT(*) FROM momo_payments"); outcomes = {}
cv = client()
for label, kw in (("TxId too short", {"txid": "AB12"}), ("TxId only symbols", {"txid": "-----"}), ("TxId too long", {"txid": "A" * 40}), ("invalid phone", {"phone": "12345"}), ("Airtel phone", {"phone": "0721234567"})):
    r = submit(cv, follow=True, **kw); outcomes[label] = htmllib.unescape(r.data.decode())
chk("TxId must be 6-32 letters/digits (too short / symbols / too long refused with a clear message)", all("Transaction ID" in outcomes[k] for k in ("TxId too short", "TxId only symbols", "TxId too long")))
chk("the payer number must be a valid MTN number (invalid and Airtel refused)", "valid MTN number" in outcomes["invalid phone"] and "Airtel" in outcomes["Airtel phone"])
chk("none of those created anything", one("SELECT COUNT(*) FROM momo_payments") == nrows)
for label, c_ in (("no CSRF token", ""), ("wrong CSRF token", "nope")):
    r = submit(client(), csrf=c_); chk(f"{label}: refused", "/momo/status/" not in r.headers["Location"] and one("SELECT COUNT(*) FROM momo_payments") == nrows)
chk("unknown purpose -> 400", client().post("/momo/manual", data={"purpose": "x", "csrf_token": "y"}).status_code == 400)
mo = os.environ.get("MOMO_MANUAL_ENABLED"); os.environ["MOMO_MANUAL_ENABLED"] = "0"; cd_ = client(); pgd = cd_.get("/pay").data.decode()
r = submit(cd_, follow=True); chk("MOMO_MANUAL_ENABLED=0 hides the USSD panel and refuses submissions", 'id="pay-ussd"' not in pgd and "not available right now" in htmllib.unescape(r.data.decode()))
os.environ.pop("MOMO_MANUAL_ENABLED")
# rate limit
momo.RATE_LIMIT_PER_IP = 3; cr = client(); res = [("/momo/status/" in submit(cr, follow=False).headers["Location"]) for _ in range(5)]; momo.RATE_LIMIT_PER_IP = 10 ** 6
chk("per-IP rate limit on submissions (stops queue flooding)", res.count(True) <= 3 and res.count(False) >= 2, res)

# ═════════ H. a TxId can back exactly ONE payment, ever ═════════
tx0 = next_tx(); ra = submit(client(), txid=tx0); n_ok = one("SELECT COUNT(*) FROM momo_payments WHERE txid=?", tx0)
for label, variant in (("same TxId, other customer", tx0), ("lower case + dashes", "-".join(tx0.lower()[i:i+3] for i in range(0, len(tx0), 3))), ("spaces", " ".join(tx0))):
    r = submit(client(), txid=variant, follow=True)
    chk(f"duplicate TxId refused ({label}); only one live payment holds it", "has already been used" in htmllib.unescape(r.data.decode()) and one("SELECT COUNT(*) FROM momo_payments WHERE txid=?", tx0) == n_ok == 1)
c = db(); c.execute("INSERT INTO unlock_ledger (client_phone, tnx_code, technician_name, amount, status, created_at, expires_at) VALUES ('0788123123','OLDCODE777','x',200,'valid',?,?)", (ap.to_db(now), ap.to_db(now + timedelta(hours=1)))); c.commit(); c.close()
r = submit(client(), txid="old-code-777", follow=True)
chk("a TxId already used in the access ledger is refused, and the attempt is logged", "has already been used" in htmllib.unescape(r.data.decode()) and one("SELECT COUNT(*) FROM tnx_reuse_attempts WHERE tnx_code='OLDCODE777'") == 1)
c = db(); c.execute("INSERT INTO subscription_payments (technician_id, technician_name, plan, amount, method, reference, period_start, period_end, granted_by) VALUES (1,'x','1-month',3000,'cash','SUBREF9999',?,?, 'admin')", (ap.to_db(now), ap.to_db(now))); c.commit(); c.close()
r = submit(client(), txid="subref9999", follow=True); chk("a TxId used for a subscription payment is refused too", "has already been used" in htmllib.unescape(r.data.decode()))
# superseding
Cs = client(); t1, t2 = next_tx(), next_tx(); r1 = submit(Cs, txid=t1); r2 = submit(Cs, txid=t2, csrf=tok(Cs))
chk("a newer submission from the same customer replaces their older open one (typo recovery)", prow(ref_of(r1))["status"] == "rejected" and prow(ref_of(r1))["reason"] == "SUPERSEDED" and prow(ref_of(r2))["status"] == "awaiting_review" and one("SELECT COUNT(*) FROM momo_payments WHERE status='awaiting_review' AND dedupe_key=?", prow(ref_of(r2))["dedupe_key"]) == 1)
chk("...and the replaced TxId is released for anyone to submit", "/momo/status/" in submit(client(), txid=t1).headers["Location"])

# ═════════ I. a technician pays for a plan by USSD ═════════
clear_pending(); add_tech("Tom Tech", "tom@t.com", "0788000404", plan="trial", days=10); Tm = login("tom@t.com"); old_exp = ap.from_db(one("SELECT subscription_expires FROM technicians WHERE email='tom@t.com'"))
anon = client(); r = submit(anon, purpose="subscription", plan="1-month", csrf=tok(anon, "/pay")); chk("subscription by TxId needs a logged-in technician (valid CSRF, no login -> sent to the login page)", "/login" in r.headers["Location"] and one("SELECT COUNT(*) FROM momo_payments WHERE provider='manual_ussd_txid' AND user_id IS NULL AND purpose='subscription'") == 0)
r = Tm.post("/momo/manual", data={"purpose": "subscription", "plan": "9-month", "txid": next_tx(), "phone": next_phone(), "csrf_token": tok(Tm, "/select-plan")}); chk("an invalid plan is refused", "/momo/status/" not in r.headers["Location"])
tx = next_tx(); r = Tm.post("/momo/manual", data={"purpose": "subscription", "plan": "3-month", "txid": tx, "phone": "0788000504", "amount": "1", "csrf_token": tok(Tm, "/select-plan")}); ref_sub = ref_of(r)
chk("3-month plan: amount is 7,000 whatever the form says; waiting for review; plan untouched", prow(ref_sub)["amount_rwf"] == 7000 and prow(ref_sub)["status"] == "awaiting_review" and one("SELECT subscription_plan FROM technicians WHERE email='tom@t.com'") == "trial")
mp = Tm.get("/my-profile").data.decode(); chk("profile shows 'being verified' banner and a 'Verifying' row in Payments", "being verified by an administrator" in mp and "Verifying" in mp)
tw = add_tech("Pia Pending", "pia@t.com", "0788000405", plan="trial", days=10); Pi = login("pia@t.com"); Pi.get("/select-plan"); MTN.reset(); momo.clear_token_cache(); api_env(); MTN.polls_to_success = 99
r = Pi.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000506", "csrf_token": tok(Pi, "/select-plan")}); ref_api = ref_of(r)
r = Pi.post("/momo/manual", data={"purpose": "subscription", "plan": "1-month", "txid": next_tx(), "phone": "0788000506", "csrf_token": tok(Pi, "/select-plan")}, follow_redirects=True)
chk("a TxId cannot be submitted while a PIN prompt for the same purchase is still open", "PIN prompt for this payment is still open" in htmllib.unescape(r.data.decode()) and one("SELECT COUNT(*) FROM momo_payments WHERE user_id=? AND provider='manual_ussd_txid'", tw) == 0)
clear_api_pending()

# ═════════ J. administrator approval ═════════
A = acc(); pgA = A.get("/admin/payments?status=awaiting_review").data.decode()
chk("admin: the review queue lists TxId, payer number, Approve and Reject forms", tx in pgA and "Awaiting review" in pgA and f"/admin/payments/{ref_sub}/approve" in pgA and f"/admin/payments/{ref_sub}/reject" in pgA)
chk("admin: nav badge shows how many payments await review", re.search(r'href="/admin/payments"[^>]*>.*?MoMo Payments.*?class="count warn">\d+<', A.get("/admin/").data.decode(), re.S) is not None)
r = apost(A, f"/admin/payments/{ref_sub}/approve", received_amount="6000", note="partial"); fl = htmllib.unescape(A.get("/admin/payments?status=awaiting_review").data.decode())
chk("approving with LESS than the price is refused (reject it or ask for the difference)", prow(ref_sub)["status"] == "awaiting_review" and "lower than the 7,000 RWF" in fl and one("SELECT subscription_plan FROM technicians WHERE email='tom@t.com'") == "trial")
chk("approving needs CSRF and a number", (A.post(f"/admin/payments/{ref_sub}/approve", data={"received_amount": "7000"}), prow(ref_sub)["status"])[1] == "awaiting_review" and (apost(A, f"/admin/payments/{ref_sub}/approve", received_amount="abc"), prow(ref_sub)["status"])[1] == "awaiting_review")
chk("approve/reject need an admin session", client().post(f"/admin/payments/{ref_sub}/approve", data={"received_amount": "7000"}).status_code == 302 and prow(ref_sub)["status"] == "awaiting_review")
rev0 = ap.compute_metrics(db())["total_revenue"]
apost(A, f"/admin/payments/{ref_sub}/approve", received_amount="7000", note="seen in statement"); pr = prow(ref_sub)
chk("approved: successful, TxId stored as the transaction id, amount seen + note recorded, entitlement applied once", pr["status"] == "successful" and pr["provider_tx_id"] == tx and pr["received_amount"] == 7000 and pr["review_note"] == "seen in statement" and pr["entitlement_applied"] == 1)
new_exp = ap.from_db(one("SELECT subscription_expires FROM technicians WHERE email='tom@t.com'"))
chk("the technician's plan: 3-month, 90 days added AFTER the remaining trial", one("SELECT subscription_plan FROM technicians WHERE email='tom@t.com'") == "3-month" and new_exp - old_exp == timedelta(days=90))
sp_row = q("SELECT * FROM subscription_payments WHERE technician_id=(SELECT id FROM technicians WHERE email='tom@t.com')")[0]
chk("subscription ledger: real money (7,000 RWF, method momo_manual, reference = the TxId) and counted in revenue", sp_row["amount"] == 7000 and sp_row["method"] == "momo_manual" and sp_row["reference"] == tx and ap.compute_metrics(db())["total_revenue"] == rev0 + 7000)
chk("audit log records who approved what", one("SELECT COUNT(*) FROM admin_audit_log WHERE action='momo_approve' AND target_id=?", ref_sub) == 1)
chk("the approved TxId is now locked for good", "has already been used" in htmllib.unescape(submit(client(), txid=tx, follow=True).data.decode()))
jt = Tm.get(f"/momo/api/status/{ref_sub}").get_json(); chk("the customer's status page flips to 'Payment received' with the new date", jt["status"] == "successful" and "3-Month plan is active until" in jt["message"] and jt["final"])
# access approval gives THAT browser access
Ca = client(); txa = next_tx(); ra = submit(Ca, txid=txa, phone="0788000600"); refa = ref_of(ra); add_tech("Ann Access", "ann2@t.com", "0788000777", plan="1-month", days=30)
chk("before approval the contacts stay hidden", "0788000777" not in Ca.get("/technicians").data.decode())
apost(A, f"/admin/payments/{refa}/approve", received_amount="200"); Ca.get(f"/momo/status/{refa}")
chk("after approval the paying browser gets 24-hour access (ledger row uses the TxId, 200 RWF)", "0788000777" in Ca.get("/technicians").data.decode() and one("SELECT amount FROM unlock_ledger WHERE tnx_code=?", txa) == 200)
chk("an over-payment is accepted and recorded as seen", (lambda c_: (apost(A, f"/admin/payments/{ref_of(submit(c_, txid=next_tx()))}/approve", received_amount="500"), one("SELECT received_amount FROM momo_payments WHERE status='successful' ORDER BY id DESC LIMIT 1"))[1] == 500)(client()))
# concurrency + state rules
Cc = client(); refc = ref_of(submit(Cc, txid=next_tx())); results = []
def approver():
    c = db(); results.append(momo.approve_manual(c, refc, 200, "race")); c.close()
ths = [threading.Thread(target=approver) for _ in range(12)]; [t_.start() for t_ in ths]; [t_.join() for t_ in ths]
chk("12 simultaneous approvals -> the entitlement is granted EXACTLY once", one("SELECT COUNT(*) FROM unlock_ledger WHERE id=(SELECT unlock_id FROM momo_payments WHERE reference_id=?)", refc) == 1 and sum(1 for r_ in results if r_["ok"] and not r_["already"]) == 1 and one("SELECT COUNT(*) FROM unlock_ledger WHERE tnx_code=?", prow(refc)["txid"]) == 1, [(r_["ok"], r_.get("error")) for r_ in results])
c = db(); again = momo.approve_manual(c, refc, 200); c.close(); chk("approving again is refused (no longer awaiting review)", not again["ok"] and again["error"] == "not_awaiting")

# ═════════ K. rejection ═════════
Cr = client(); txr = next_tx(); refr = ref_of(submit(Cr, txid=txr))
apost(A, f"/admin/payments/{refr}/reject", reason="TxId not found in our statement"); rr = prow(refr)
chk("rejected: status rejected, reason stored, nothing granted, audited", rr["status"] == "rejected" and "not found in our statement" in rr["review_note"] and rr["entitlement_applied"] == 0 and one("SELECT COUNT(*) FROM admin_audit_log WHERE action='momo_reject' AND target_id=?", refr) == 1)
jr = Cr.get(f"/momo/api/status/{refr}").get_json()
chk("the customer sees why, with a button to try again (back to the USSD panel)", jr["status"] == "rejected" and jr["final"] and "not found in our statement" in jr["message"] and jr["retry_url"].endswith("#pay-ussd"))
Cr.get("/set-lang/fr"); chk("...in French", "Nous n'avons pas pu vérifier" in Cr.get(f"/momo/api/status/{refr}").get_json()["title"])
c = db(); ap2 = momo.approve_manual(c, refr, 200); c.close(); chk("a rejected payment can no longer be approved", not ap2["ok"] and ap2["error"] == "not_awaiting")
chk("the TxId of a rejected payment is released: the customer can fix a typo and resubmit", "/momo/status/" in submit(client(), txid=txr).headers["Location"])
c = db(); rj = momo.reject_manual(c, refc, "late"); c.close(); chk("an already-approved payment cannot be rejected afterwards", not rj["ok"])

# ═════════ L. end to end: gateway blocked -> USSD -> approval ═════════
MTN.reset(); momo.clear_token_cache(); clear_events(); clear_pending(); api_env(); MTN.waf = "all"
add_tech("Eve End", "eve@t.com", "0788000406", plan="trial", days=3); Ev = login("eve@t.com")
r = Ev.post("/momo/pay", data={"purpose": "subscription", "plan": "1-month", "phone": "0788000507", "csrf_token": tok(Ev, "/select-plan")}); jj = Ev.get(f"/momo/api/status/{ref_of(r)}").get_json()
chk("1) PIN prompt blocked by MTN's WAF -> clear failure, customer not charged, USSD offered", jj["status"] == "failed" and "USSD" in jj["alt_label"])
txe = next_tx(); r = Ev.post("/momo/manual", data={"purpose": "subscription", "plan": "1-month", "txid": txe, "phone": "0788000507", "csrf_token": tok(Ev, "/select-plan")}); refe = ref_of(r)
chk("2) customer pays the merchant code and submits the TxId: waiting for review, plan untouched", prow(refe)["status"] == "awaiting_review" and one("SELECT subscription_plan FROM technicians WHERE email='eve@t.com'") == "trial")
apost(A, f"/admin/payments/{refe}/approve", received_amount="3000")
chk("3) administrator approves: 1-month plan active, TxId locked", one("SELECT subscription_plan FROM technicians WHERE email='eve@t.com'") == "1-month" and prow(refe)["status"] == "successful")
MTN.reset()

# ═════════ M. notifications, exports, schema migration, hygiene ═════════
sent = []; m.send_email_async = lambda to, sj, h, tx=None: sent.append((to, sj, h, tx)); m.mail_problem = lambda: None
txn = next_tx(); r = submit(client(), txid=txn, phone="0788000700"); refn = ref_of(r)
chk("the support inbox is e-mailed when a TxId needs verifying (TxId, payer number, amount, link to the review queue)", len(sent) == 1 and sent[0][0] == "techconnectsupport13@gmail.com" and txn in sent[0][3] and "0788000700" in sent[0][3] and "/admin/payments?status=awaiting_review" in sent[0][3] and "200 RWF" in sent[0][1])
m.mail_problem = lambda: "no mail"; n = len(sent); submit(client(), txid=next_tx()); chk("...and a mail problem never breaks the customer's submission", len(sent) == n)
ex = A.get("/admin/export/momo-payments.csv").data.decode("utf-8"); rows = list(csv.reader(io.StringIO(ex.lstrip("\ufeff"))))
chk("CSV export includes provider, TxId, amount seen and reviewer note; no secrets", rows[0][-4:] == ["Provider", "TxId (manual)", "Received (RWF)", "Reviewer note"] and any(r_[-4] == "manual_ussd_txid" for r_ in rows[1:]) and API_KEY not in ex)
old = sqlite3.connect(":memory:"); old.row_factory = sqlite3.Row
old.executescript("""CREATE TABLE momo_payments (id INTEGER PRIMARY KEY AUTOINCREMENT, reference_id TEXT NOT NULL UNIQUE, purpose TEXT NOT NULL, user_id INTEGER, technician_id INTEGER, plan_code TEXT,
  amount_rwf INTEGER NOT NULL, currency TEXT NOT NULL, msisdn TEXT NOT NULL, env TEXT NOT NULL DEFAULT 'sandbox', status TEXT NOT NULL DEFAULT 'pending', provider_status TEXT, reason TEXT,
  provider_tx_id TEXT, provider_state TEXT NOT NULL DEFAULT 'creating', dedupe_key TEXT, entitlement_applied INTEGER NOT NULL DEFAULT 0, entitlement_note TEXT, unlock_id INTEGER, ip TEXT,
  checks INTEGER NOT NULL DEFAULT 0, last_checked_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, confirmed_at TEXT, expires_at TEXT NOT NULL);
  CREATE UNIQUE INDEX ux_momo_pending_owner ON momo_payments(dedupe_key) WHERE status = 'pending';
  INSERT INTO momo_payments (reference_id,purpose,amount_rwf,currency,msisdn,status,created_at,updated_at,expires_at) VALUES ('old-1','subscription',3000,'EUR','250788000001','successful','t','t','t');""")
momo.ensure_schema(old); cols = {r_[1] for r_ in old.execute("PRAGMA table_info(momo_payments)")}; idx = {r_[1] for r_ in old.execute("PRAGMA index_list(momo_payments)")}
chk("migration: an existing database gains the new columns, indexes and events table without losing rows", {"provider", "txid", "received_amount", "submitted_at", "reviewed_at", "review_note"} <= cols and {"ux_momo_txid", "ux_momo_review_owner"} <= idx and old.execute("SELECT provider FROM momo_payments").fetchone()[0] == "mtn_api" and old.execute("SELECT COUNT(*) FROM momo_events").fetchone()[0] == 0)
momo.ensure_schema(old); chk("...and running the migration twice is harmless", True)
alllog = logbuf.getvalue(); pages = "".join(client().get(u).data.decode() for u in ["/pay", "/select-plan"]) + acc().get("/admin/payments").data.decode() + acc().get("/admin/settings").data.decode()
chk("no secret (API key, primary key) in any log line or page", API_KEY not in alllog and PRIMARY not in alllog and API_KEY not in pages and PRIMARY not in pages and "tok-" not in alllog)
chk("no emoji in the new/changed templates", not [f for f in ["_pay_ussd.html", "pay.html", "select_plan.html", "momo_status.html", "admin/payments.html"] if [e for e in emoji.emoji_list(open("templates/" + f, encoding="utf-8").read()) if e["emoji"] != "©"]])
add_tech("<script>alert(1)</script>", "xss@t.com", "0788000408", plan="trial", days=3); Xs = login("xss@t.com"); submit(Xs, purpose="subscription", plan="1-month", page="/select-plan")
chk("a hostile technician name is escaped in the review queue and on the profile", "<script>alert(1)</script>" not in acc().get("/admin/payments?status=awaiting_review").data.decode() + Xs.get("/my-profile").data.decode())

bad = [(n, x) for n, ok, x in R if not ok]
for n, x in bad: print("  FAIL", n, "<-", str(x)[:300])
print(f"\n{sum(o for _, o, _ in R)}/{len(R)} passed")
sys.exit(1 if bad else 0)
