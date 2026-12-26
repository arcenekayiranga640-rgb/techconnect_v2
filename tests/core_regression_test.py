"""Regression tests for the rest of TechConnect (trial rules, admin security, manual payments, visibility, reminders,
exports, password reset, policies).  Run from the project folder:   python tests/core_regression_test.py"""
import csv, glob, html as htmllib, io, os, re, shutil, sys, tempfile, threading, time, warnings
from datetime import timedelta
warnings.filterwarnings("ignore")
os.environ["TC_DISABLE_SCHEDULER"] = "1"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
TMP = tempfile.mkdtemp(); os.environ["TECHCONNECT_DB_PATH"] = os.path.join(TMP, "tc.db")
for k in [k for k in os.environ if k.startswith("MOMO_")]: del os.environ[k]
shutil.rmtree("private_uploads", ignore_errors=True)
import emoji, flask
from flask.sessions import SecureCookieSessionInterface
from werkzeug.security import generate_password_hash
import app as m
ap = m.admin_portal
R = []
def chk(n, ok, x=""): R.append((n, bool(ok), x))
def db(): return m.get_db_connection()
def q(sql, *p):
    c = db(); r = c.execute(sql, p).fetchall(); c.close(); return r
def one(sql, *p):
    r = q(sql, *p); return r[0][0] if r else None
def tech(e):
    r = q("SELECT * FROM technicians WHERE email=?", e); return r[0] if r else None
now = ap.utcnow()
def client(): return m.app.test_client()
def csrf(c):
    with c.session_transaction() as s: return s.get("csrf", "")
def admin(pw=None):
    c = client(); c.get("/admin/login"); c.post("/admin/login", data={"password": pw or ap.ADMIN_PASSWORD, "csrf_token": csrf(c)}); return c
def apost(c, url, **d):
    d.setdefault("csrf_token", csrf(c)); return c.post(url, data=d)
def add(name, email, phone, plan, days, status="Pending Review", cert=None):
    c = db()
    c.execute("""INSERT INTO technicians (full_name,qualification_type,degree,skill_category,phone,whatsapp,email,password_hash,province,district,sector,bio,verification_status,certificate_filename,subscription_plan,subscription_expires,created_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (name, "Advanced TVET Certificate V (L5)", "X", "Plumbing", phone, phone, email, generate_password_hash("OldPass#2026"), "Southern Province", "Huye", "Tumba", "bio", status, cert, plan, ap.to_db(now + timedelta(days=days)), ap.to_db(now - timedelta(days=40))))
    c.commit(); c.close(); return one("SELECT id FROM technicians WHERE email=?", email)
UA = "Mozilla/5.0 (Linux; Android 12; K) Chrome/120.0 Mobile Safari/537.36"
FP = {"fp_screen": "412x915x2.6x24", "fp_tz": "Africa/Kigali", "fp_lang": "en-US,en", "fp_platform": "Linux", "fp_cores": "8", "fp_memory": "4"}
def register(c, name, email, phone, cert, fp=FP, follow=False):
    with c.session_transaction() as s:
        s.update({"reg_full_name": name, "reg_phone": phone, "reg_whatsapp": phone, "reg_email": email, "reg_qualification_type": "Advanced TVET Certificate V (L5)", "reg_degree": "PLUMBING",
                  "reg_skill_category": "Plumbing", "reg_certificate_filename": "c.png", "reg_certificate_number": cert, "reg_province": "Southern Province", "reg_district": "Huye", "reg_sector": "Tumba", "reg_bio": "b"})
    d = {"password": "Strong1!Pass", "confirm_password": "Strong1!Pass"}; d.update(fp or {})
    return c.post("/register/step4", data=d, headers={"User-Agent": UA, "Accept-Language": "en"}, follow_redirects=follow)
def device():
    c = client(); c.get("/register"); return c

# ═════ 1. free trial: 30 days, one per technician / phone / certificate / device ═════
chk("trial constant is 30 days", ap.TRIAL_DAYS == 30 == m.TRIAL_DAYS and ap.PLAN_LABELS["trial"] == "30-Day Trial")
A1 = device(); r = register(A1, "Alice Alpha", "alice@t.com", "0788111111", "210511LSV0112025", follow=True)
ta = tech("alice@t.com"); d = (ap.from_db(ta["subscription_expires"]) - ap.utcnow()).total_seconds() / 86400
chk("new registration: trial plan for ~30 days, claim recorded, welcome message", ta["subscription_plan"] == "trial" and 29.9 < d < 30.1 and one("SELECT COUNT(*) FROM trial_claims") == 1 and "30-day free trial" in r.data.decode())
ledger = str([dict(x) for x in q("SELECT * FROM trial_claims")])
chk("the ledger holds hashes only (no raw phone, certificate or e-mail)", all(x not in ledger for x in ["0788111111", "210511LSV0112025", "alice@t.com"]))
def attempt(name, email, phone, cert, c=None, fp=FP):
    c = c or device(); r = register(c, name, email, phone, cert, fp=fp, follow=True); return c, tech(email), r
c, t, r = attempt("Phone Cheat", "pc@t.com", "+250 788 111 111", "999888777666")
chk("same phone (other format) -> trial refused, polite notice", t["trial_blocked"] == 1 and t["subscription_plan"] is None and "already been claimed" in r.data.decode() and 'class="flash info"' in r.data.decode())
chk("same certificate (other formatting) -> refused", attempt("Cert Cheat", "cc@t.com", "0788222222", "210511-lsv 0112025")[1]["trial_blocked"] == 1)
chk("same device cookie -> refused", attempt("Dev Cheat", "dc@t.com", "0788333333", "555444333222", c=A1, fp={})[1]["trial_blocked"] == 1)
chk("a genuinely new person gets a trial", attempt("Honest Bob", "bob@t.com", "0788444444", "444333222111", fp={})[1]["subscription_plan"] == "trial")
D = client(); D.post("/login", data={"email": "bob@t.com", "password": "Strong1!Pass"}); D.post("/my-profile/delete")
chk("delete the account, register again with the same phone -> still refused (ledger survives)", attempt("Bob Again", "bob2@t.com", "0788444444", "999000111222")[1]["trial_blocked"] == 1)
P = client(); lst = P.get("/technicians").data.decode()
chk("refused technicians are hidden from search; honest ones are listed", "Phone Cheat" not in lst and "Alice Alpha" in lst)
Cb = client(); Cb.post("/login", data={"email": "pc@t.com", "password": "Strong1!Pass"}); sp = Cb.get("/select-plan").data.decode()
chk("refused technician sees 'free trial already claimed', both paid prices and how to pay (EN)", all(x in sp for x in ["Free trial already claimed", "3,000 RWF", "7,000 RWF", "0794419258"]))
Cb.get("/set-lang/fr"); chk("...and in French", "Essai gratuit déjà utilisé" in Cb.get("/select-plan").data.decode())
res = []
def racer(i):
    cc = client(); register(cc, f"Racer {i}", f"racer{i}@t.com", "0788999000", f"RACE0000{i:02d}77", fp={}); res.append(i)
ths = [threading.Thread(target=racer, args=(i,)) for i in range(8)]; [x.start() for x in ths]; [x.join() for x in ths]
rows = q("SELECT subscription_plan FROM technicians WHERE email LIKE 'racer%@t.com'")
chk("8 simultaneous registrations on one phone -> exactly one trial", sum(1 for r_ in rows if r_[0] == "trial") == 1 and len(rows) == 8)
A = admin(); pc = tech("pc@t.com")
apost(A, f"/admin/technicians/{pc['id']}/subscription", action="trial", trial_days="30", trial_note="re-assigned number")
chk("admin 'Grant trial' lifts the block and the technician is visible again", tech("pc@t.com")["subscription_plan"] == "trial" and not tech("pc@t.com")["trial_blocked"] and "Phone Cheat" in P.get("/technicians").data.decode())

# ═════ 2. admin security + pages ═════
U = client(); gets = [str(r_) for r_ in m.app.url_map.iter_rules() if str(r_).startswith("/admin") and "GET" in r_.methods and "<" not in str(r_) and not str(r_).endswith(("login", "logout"))]
chk(f"all {len(gets)} admin pages redirect to login when signed out", all(U.get(g).status_code == 302 for g in gets) and "/admin/trials" in gets and "/admin/payments" in gets)
fake = flask.Flask("x"); fake.secret_key = "dev-secret-key-change-later"
forged = SecureCookieSessionInterface().get_signing_serializer(fake).dumps({"is_admin": True, "admin_seen": time.time()}); F = client()
try: F.set_cookie("session", forged)
except TypeError: F.set_cookie("localhost", "session", forged)
chk("a cookie forged with the old hard-coded secret is rejected", F.get("/admin/").status_code == 302)
ap._FAILS.clear(); L = client(); L.get("/admin/login")
codes = [L.post("/admin/login", data={"password": "bad", "csrf_token": csrf(L)}).status_code for _ in range(5)]
chk("5 wrong passwords then lockout (429) even with the right password", codes == [401] * 5 and L.post("/admin/login", data={"password": ap.ADMIN_PASSWORD, "csrf_token": csrf(L)}).status_code == 429); ap._FAILS.clear()
A = admin(); b0 = tech("alice@t.com")["verification_status"]; A.post(f"/admin/technicians/{ta['id']}/verify", data={"action": "verify"})
chk("an admin action without a CSRF token changes nothing", tech("alice@t.com")["verification_status"] == b0)
urls = ["/admin/", "/admin/revenue", "/admin/unlocks", "/admin/clients", "/admin/technicians", "/admin/technicians?status=expired", "/admin/technicians?q=%27%20OR%201%3D1", "/admin/verifications", "/admin/transactions",
        "/admin/payments", "/admin/subscriptions", "/admin/retention-alerts", "/admin/trials", "/admin/settings", "/admin/export"]
bad = [(u, A.get(u).status_code) for u in urls if A.get(u).status_code != 200]
chk(f"all {len(urls)} admin pages render with data (incl. Trials and MoMo Payments with MoMo switched off)", not bad, bad)
chk("MoMo Payments page explains MoMo is not configured; Settings lists what is missing", "The MTN API is not configured" in A.get("/admin/payments").data.decode() and "MOMO_PRIMARY_KEY is not set" in A.get("/admin/settings").data.decode())
chk("no emoji in any admin page", not [u for u in urls if [e for e in emoji.emoji_list(A.get(u).data.decode()) if e["emoji"] != "©"]])

# ═════ 3. technician subscription overrides, verification, suspension, expiry ═════
e_id = add("Eve Suspendable", "eve@t.com", "0788000005", "1-month", 30, "Verified"); d_id = add("Dan Expired", "dan@t.com", "0788000004", "1-month", -3)
apost(A, f"/admin/technicians/{d_id}/subscription", action="grant", plan="3-month", method="momo", reference="MP1", record_payment="1")
chk("grant 3-month: ~90 days + 7,000 RWF recorded", 89 <= ap.days_left(tech("dan@t.com")["subscription_expires"]) <= 90 and one("SELECT amount FROM subscription_payments WHERE technician_id=?", d_id) == 7000)
Ev = client(); Ev.post("/login", data={"email": "eve@t.com", "password": "OldPass#2026"})
apost(A, f"/admin/technicians/{e_id}/suspend", action="suspend", reason="")
chk("suspension needs a reason", tech("eve@t.com")["is_suspended"] == 0)
apost(A, f"/admin/technicians/{e_id}/suspend", action="suspend", reason="Forged certificate")
chk("suspended: hidden, signed out, cannot log in (message names the support address)", "Eve Suspendable" not in P.get("/technicians").data.decode() and Ev.get("/my-profile").status_code == 302 and "techconnectsupport13@gmail.com" in client().post("/login", data={"email": "eve@t.com", "password": "OldPass#2026"}).data.decode())
apost(A, f"/admin/technicians/{e_id}/suspend", action="unsuspend"); chk("reinstated: visible again", "Eve Suspendable" in P.get("/technicians").data.decode())
c = db(); c.execute("UPDATE technicians SET subscription_expires=? WHERE id=?", (ap.to_db(now - timedelta(days=2)), d_id)); c.commit(); c.close()
chk("an expired technician stays listed while 'hide expired' is off", "Dan Expired" in P.get("/technicians").data.decode())
apost(A, "/admin/settings", retention_enabled="1", enforce_expiry="1", site_url="https://x.org")
chk("...and is hidden when it is switched on", "Dan Expired" not in P.get("/technicians").data.decode()); apost(A, "/admin/settings", retention_enabled="1", site_url="https://x.org")

# ═════ 4. USSD + TxId payments: verified by an administrator, never unlocked by a button click ═════
add("Ann Unlock", "ann@t.com", "0788000041", "1-month", 20, "Verified")
def submit_txid(cl, txid, phone="0788123456"):
    cl.get("/pay")
    with cl.session_transaction() as s: tk_ = s["mcsrf"]
    return cl.post("/pay", data={"purpose": "technician_access", "phone": phone, "txid": txid, "tech": "", "csrf_token": tk_}, follow_redirects=True)
C1 = client(); submit_txid(C1, "mp260101-abcd"); ref = one("SELECT reference_id FROM momo_payments WHERE txid='MP260101ABCD'")
chk("a submitted TxId unlocks NOTHING by itself: it becomes a payment waiting for an administrator", one("SELECT status FROM momo_payments WHERE txid='MP260101ABCD'") == "awaiting_review" and "0788000041" not in C1.get("/technicians").data.decode() and one("SELECT COUNT(*) FROM unlock_ledger WHERE tnx_code='MP260101ABCD'") == 0)
C2 = client(); r = submit_txid(C2, "MP 260101 ABCD", "0788999999")
chk("the SAME TxId (re-formatted, other phone) is refused", "has already been used" in htmllib.unescape(r.data.decode()) and one("SELECT COUNT(*) FROM momo_payments WHERE txid='MP260101ABCD'") == 1)
apost(A, f"/admin/payments/{ref}/approve", received_amount="200", note="seen in statement")
C1.get(f"/momo/status/{ref}")
chk("after the administrator approves, that browser gets 24-hour access and the ledger records the TxId", "0788000041" in C1.get("/technicians").data.decode() and one("SELECT client_phone FROM unlock_ledger WHERE tnx_code='MP260101ABCD'") == "0788123456")
r = submit_txid(client(), "mp260101abcd", "0788999998")
chk("an approved TxId can never be submitted again", "has already been used" in htmllib.unescape(r.data.decode()))
uid = one("SELECT unlock_id FROM momo_payments WHERE reference_id=?", ref); apost(A, f"/admin/unlocks/{uid}/void", action="void", reason="not in statement")
chk("void cuts access immediately; restore brings it back", "0788000041" not in C1.get("/technicians").data.decode() and (apost(A, f"/admin/unlocks/{uid}/void", action="restore") and "0788000041" in C1.get("/technicians").data.decode()))

# ═════ 5. reminders on the 30-day schedule ═════
sent = []; ap._deps["mailer"] = lambda to, sj, h: (sent.append((to, sj, h)) or (True, None)); ap._deps["mail_ready"] = lambda: True
RT = device(); register(RT, "Reminder Rita", "rita@t.com", "0788880001", "RITA00000001X", fp={}); exp = ap.from_db(tech("rita@t.com")["subscription_expires"])
got = []
for days_after in (22, 23.1, 27.1, 29.1):
    n = len(sent); ap.run_retention_check(now=exp - timedelta(days=30 - days_after)); got.append(len([s_ for s_ in sent[n:] if s_[0] == "rita@t.com"]))
chk("a 30-day trial is reminded at day 23 (7 days left), 27 (3 days) and 29 (1 day), not before, once each", got == [0, 1, 1, 1], got)
rm = [s_ for s_ in sent if s_[0] == "rita@t.com"]
chk("reminder subjects/bodies: 7 / 3 / 1 day, plan '30-Day Trial', support address", "7 days" in rm[0][1] and "3 days" in rm[1][1] and "tomorrow" in rm[2][1] and "30-Day Trial" in rm[0][2] and "techconnectsupport13@gmail.com" in rm[0][2])
n = len(sent); ap.run_retention_check(now=exp - timedelta(days=0.9)); chk("re-running sends nothing new", len(sent) == n)

# ═════ 6. exports ═════
kinds = ["technicians", "subscriptions", "subscription-payments", "unlock-ledger", "transactions", "retention-alerts", "trial-claims", "momo-payments"]
okx = all((lambda r_: r_.status_code == 200 and r_.data.decode("utf-8").startswith("\ufeff"))(A.get(f"/admin/export/{k}.csv")) for k in kinds)
chk(f"all {len(kinds)} CSV exports download", okx)
tc = A.get("/admin/export/technicians.csv").data.decode("utf-8")
chk("technicians export: no password hashes", "pbkdf2" not in tc and "scrypt" not in tc)
chk("unknown export kind -> 404", A.get("/admin/export/passwords.csv").status_code == 404)

# ═════ 7. password reset by e-mail ═════
mails = []; m.send_email_async = lambda to, sj, h, tx=None: mails.append((to, sj, h, tx)); m.app.config["MAIL_PASSWORD"] = "x"
R1 = client(); r = R1.post("/forgot-password", data={"email": "ann@t.com"}); tk = one("SELECT reset_token FROM technicians WHERE email='ann@t.com'")
chk("reset request: code stored and e-mailed", r.status_code == 302 and tk and mails and tk in mails[-1][3])
R2 = client(); r2 = R2.post("/forgot-password", data={"email": "nobody@nowhere.com"})
chk("unknown address: identical response, nothing e-mailed", r2.status_code == 302 and r2.headers["Location"] == r.headers["Location"] and len(mails) == 1)
R1.post("/verify-reset-code", data={"code": tk}); R1.post("/reset-password", data={"password": "BrandNew#2026", "confirm_password": "BrandNew#2026"})
chk("verify + reset works and the new password logs in", client().post("/login", data={"email": "ann@t.com", "password": "BrandNew#2026"}).status_code == 302)
cb = client(); cb.post("/forgot-password", data={"email": "eve@t.com"}); t_ = one("SELECT reset_token FROM technicians WHERE email='eve@t.com'")
outs = [cb.post("/verify-reset-code", data={"code": "000000" if t_ != "000000" else "111111"}).status_code for _ in range(5)]
chk("5 wrong guesses destroy the code", outs[:4] == [200] * 4 and outs[4] == 302 and one("SELECT reset_token FROM technicians WHERE email='eve@t.com'") is None)

# ═════ 8. policies, support address, templates ═════
def page(u, lang="en"):
    c = client()
    if lang == "fr": c.get("/set-lang/fr")
    return c.get(u).data.decode()
chk("Terms + Privacy state the one-trial rule and the hashing (EN and FR)", all(x in page("/terms") for x in ["30-day (1-month) free trial", "once per technician"]) and "essai gratuit de 30 jours" in page("/terms", "fr") and "HMAC-SHA-256" in page("/privacy") and "HMAC-SHA-256" in page("/privacy", "fr"))
chk("cookie policy lists the device cookie and no longer promises 'no fingerprinting'", "tc_device" in page("/cookie-policy") and "No persistent fingerprinting" not in page("/cookie-policy"))
srcs = "".join(open(f, encoding="utf-8").read() for f in glob.glob("templates/**/*.html", recursive=True) + ["app.py", "admin_portal.py", "momo.py"])
chk("old support address and old hard-coded Gmail password are gone; no '7-day trial' wording", "support@techconnect.rw" not in srcs and "jmlyij" not in srcs and not re.search(r"7[- ]day (free )?trial", srcs, re.I))
chk("support address on the footer and policy pages", all("techconnectsupport13@gmail.com" in page(u) for u in ["/", "/terms", "/privacy", "/verification-policy", "/cookie-policy"]))
okp = True
for lang in ("en", "fr"):
    cl = client(); cl.get(f"/set-lang/{lang}"); okp &= all(cl.get(u, follow_redirects=True).status_code == 200 for u in ["/", "/technicians", "/select-plan", "/pay", "/login", "/register", "/forgot-password", "/feedback", "/terms", "/privacy", "/verification-policy", "/cookie-policy"])
chk("12 public pages return 200 in English and French", okp)
import jinja2
env = jinja2.Environment(); files = glob.glob("templates/**/*.html", recursive=True)
chk(f"all {len(files)} templates parse and none contains an emoji", all(env.parse(open(f, encoding="utf-8").read()) is not None for f in files) and not [f for f in files if [e for e in emoji.emoji_list(open(f, encoding="utf-8").read()) if e["emoji"] != "©"]])

bad = [(n, x) for n, ok, x in R if not ok]
for n, x in bad: print("  FAIL", n, "<-", str(x)[:300])
print(f"\n{sum(o for _, o, _ in R)}/{len(R)} passed")
sys.exit(1 if bad else 0)
