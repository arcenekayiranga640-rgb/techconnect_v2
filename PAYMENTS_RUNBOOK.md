# TechConnect payments: MTN-only architecture, USSD + TxId fallback, and the MTN sandbox WAF block

## 1. What a customer sees (and what is verified)
| Situation | Customer experience | What unlocks the plan / access |
|---|---|---|
| MTN API reachable | **PIN prompt** on their phone, status page updates by itself | Only after *this server* asks MTN and MTN says `SUCCESSFUL` with the expected amount |
| MTN API blocked / not configured | **USSD merchant code** `*182*8*1*1578942#` (copy button + one-tap "Dial now"), amount shown, then a **TxId** form | Only after an **administrator approves** the TxId in `/admin/payments` |
| Both | Both are shown on `/pay` and the plan page; the PIN prompt is hidden automatically while MTN's gateway is blocking us | |

Nothing is ever unlocked by submitting a form. The old "type any code and get instant access" behaviour was removed.

## 2. One source of truth, swappable providers
Every payment is one row in `momo_payments` (the payment intent), keyed by `reference_id`. The pages and the admin console only talk to `momo.py`; how a payment is *verified* sits behind one interface:

| Provider (`provider` column) | Verifies by | Status |
|---|---|---|
| `mtn_api` | PIN prompt + polling MTN (MTN's unsigned callback only triggers a check) | Built; waiting for MTN to lift the sandbox block |
| `manual_ussd_txid` | Administrator checks the TxId in the MoMo statement | **Live today** |
| `webhook_aggregator` | Signed webhooks from a payment aggregator | Fail-closed skeleton (HMAC check done; `initiate()`/`check()` to be written) |

Swapping later means writing one class; `/pay`, `/momo/status/<ref>` and `/admin/payments` do not change.
Safety rules shared by all providers: the server fixes the amount, one atomic claim grants the entitlement exactly once, a TxId backs one payment forever, and an HTML reply is never an answer.

## 3. Administrator procedure for USSD + TxId payments
1. A new submission e-mails the support inbox and adds a badge to **Admin > MoMo Payments**.
2. Open the row. It shows the **TxId**, the **number the customer paid from**, and the amount expected.
3. In your MoMo merchant statement (app / portal / SMS), find that TxId. Check three things: **the TxId exists**, **the amount is at least the price**, and **the sender number matches** the number shown.
4. **Approve** and type the amount you actually saw (the system refuses less than the price), or **Reject** with a reason the customer will read (they can correct a typo and resubmit; the TxId is released).
5. Approval grants the plan or 24-hour access once, records the TxId in the one-time ledger and the audit log, and counts the money in revenue.
Never approve from the customer's screenshot or from memory: the whole control is that *you* saw the TxId in *your* statement.

## 4. The MTN sandbox "Request Rejected" block: assessment
**What your evidence says.**
* The page is a standard F5 web-application-firewall block (HTTP 200, `text/html`, a *Support ID*). Other developers report the identical page (same 247-byte response) on the Collection `requesttopay` call (Nov 2025) and on a sandbox token call from a cloud host (Aug 2026), with no resolution posted. MTN's own community manager says this page appears when the gateway sees "unexpected values" in headers or body (for example a non-UUID `X-Reference-Id`, an invalid callback URL, or `Basic` instead of `Bearer`).
* An **invalid** key gives `401` JSON from API Management, but a **valid** key gets the WAF page. So the request passes the key check and is then rejected by a WAF in front of MTN's backend. That points to a WAF policy or sandbox-environment problem on MTN's side, not to your credentials (rotating the key changed nothing).
* The same page from a **Rwanda home connection and from Render**, and on **both** `/collection/token/` and `requesttopay`, argues against a single bad IP and against anything specific to your payload. It cannot be your currency: the token call has no currency, and sending `RWF` instead of `EUR` in the sandbox would produce a JSON error, not this page.
* **Your code already follows MTN's three published rules** (UUID v4 reference, `Bearer` on API calls with `Basic` only on `/token`, `Content-Length: 0` on the bodiless token POST, a valid or absent callback URL).

**What cannot be known from outside.** Which WAF rule fired. Only MTN can read a Support ID in their WAF log. That is why the escalation below asks for exactly that.

**Open possibilities to test (in this order).**
1. **Portal "Try it" test.** Call the token endpoint from the developer portal's own API console with the same key. JSON back = the sandbox backend is healthy and the WAF dislikes external clients; the same page = a platform problem MTN must fix.
2. **Third network.** Retry from mobile data (a different ISP) and from a VPN exit in another country. A pass from one network = IP reputation or geo rule; ask MTN to allow-list.
3. **Exact replay.** Send MTN's own Postman collection request from your laptop. If Postman passes and `curl` fails, compare headers (User-Agent, Accept) one at a time.
4. **Which portal issued your key.** Third-party documentation says Rwanda has its own portal, `momodeveloper.mtn.co.rw`, separate from `momodeveloper.mtn.com`, with its own keys and go-live path. Check which one your subscription is on and ask MTN which sandbox base URL applies to a Rwandan account.
5. **Pause between tests.** Repeated failures can themselves trigger WAF anomaly blocking, so test a few times, not dozens.

**What TechConnect now does about it (already built).** Any non-JSON reply raises a dedicated error and is recorded with its Support ID. A blocked PIN-prompt payment fails safely ("you have not been charged") and offers the USSD route. After 3 blocks in 10 minutes the PIN prompt hides itself, and it comes back by itself when MTN stops blocking. Admin > MoMo Payments shows the incidents and a ready-made message for MTN.

## 5. Message for MTN MoMo Developer Support (copy, fill the brackets)
**Subject:** Sandbox Collection API returns HTTP 200 "Request Rejected" (WAF HTML) for a valid subscription key: 4 Support IDs

Hello MTN MoMo Developer Support,

Our calls to the Collection API pass API Management authentication but are then answered by an HTML "Request Rejected" page (HTTP 200, `Content-Type: text/html`, about 247 bytes) instead of JSON. Please look up the Support IDs below in your WAF logs, tell us which rule or violation rejected them, and what we must change.

* Product: Collection (sandbox). Host: `sandbox.momodeveloper.mtn.com`. `X-Target-Environment: sandbox`. Currency: `EUR`.
* Our Python/Flask server (User-Agent `TechConnect-Payments/1.0`, hosted on Render) and a local `curl` test from a residential connection in Rwanda are both rejected.

What we observed (no credentials included):
1. `POST /collection/token/` without `Content-Length` returns `411 Length Required` (expected).
2. `POST /collection/token/` with `Content-Length: 0` and an **invalid** subscription key returns `401` JSON from API Management, so the request reaches APIM.
3. The same request with our **valid** subscription key, before and after rotating the key, returns the HTML "Request Rejected" page.

Support IDs:
| Support ID | Where from | Request |
|---|---|---|
| 9064619737674586136 | local laptop, Rwanda | `POST /collection/token/` |
| 9064619737674948714 | local laptop, Rwanda | `POST /collection/token/` with Basic `user:api_key` |
| 9064619737874576720 | Render (cloud) | `POST /collection/v1_0/requesttopay`, before key rotation |
| 9064619737674809915 | Render (cloud) | `POST /collection/v1_0/requesttopay`, after key rotation; reference `3156c308-362a-4b2f-9148-d37d876ec6f3`, currency `EUR`, payer MSISDN [from our log] |

UTC timestamps: [add]. Our outbound IPs (local / Render): [add, privately if preferred].

Questions:
1. Which WAF rule or violation do these Support IDs correspond to?
2. Does the sandbox WAF restrict server-to-server or cloud IP ranges, or require our outbound IP to be allow-listed?
3. We are in Rwanda: should our subscription come from `momodeveloper.mtn.co.rw` rather than `momodeveloper.mtn.com`, and which sandbox base URL applies?
4. Are any request headers required or forbidden for these endpoints?

Thank you. Where to send it: use the Contact / Support form in the MoMo Developer Portal you subscribed on (and the community Q&A as a second route), since I cannot confirm a direct support address.

## 6. Which architecture to use
| | (a) Direct MTN Collections API | (b) Licensed Rwandan aggregator (signed webhooks) | (c) USSD merchant code + TxId + admin approval |
|---|---|---|---|
| Customer experience | Best: PIN prompt, automatic | Good: hosted checkout or prompt, automatic | Slowest: dial, copy a TxId, wait for approval |
| Verification | Automatic (poll MTN) | Automatic (signed webhook + status API) | **Human**, from your statement |
| Today | Blocked by the WAF issue; production also needs MTN onboarding | Needs a merchant account with the aggregator | **Works now, no third party** |
| Cost / dependencies | No per-transaction fee from a middleman; you depend on MTN's gateway | Usually a per-transaction fee; you depend on the aggregator | Your staff time; scales poorly |
| Fraud / error risk | Lowest | Low | Highest (human error, a TxId belonging to someone else) |

**Recommendation.** Run **(c) now** (it is live, safe and already built) and keep (a) switched on in the background so it takes over automatically the day MTN lifts the block. Do **not** wait on MTN: in parallel open an account with one aggregator and write the `webhook_aggregator` adapter, which is the one piece of code left. Pick (b) as the long-term route if MTN's sandbox stays blocked or production onboarding is slow.
Aggregators that publicly list MTN Mobile Money for Rwanda and signed webhooks include **Mulla** and **Flutterwave**; **LMBTech** also lists MTN MoMo but its own SDK notes warn that its callback may never fire, so it would be polling-only. I could not verify licensing for any of them: before choosing, check the provider against the **National Bank of Rwanda's list of licensed payment service providers**, and read their webhook signature and retry documentation.

## 7. Verification checklist
**Apply and smoke-test (10 minutes).**
- [ ] Deploy, then open `/pay` and `/select-plan` as a technician: you see the USSD code `*182*8*1*1578942#`, a Copy button, a Dial button, the amount, and the TxId form.
- [ ] Tap **Dial now** on a phone: the dialer opens with `*182*8*1*1578942#` (the `#` must be there).
- [ ] Pay the smallest real amount (200 RWF) with your own phone, submit the TxId: the page says "We are verifying your payment", **nothing is unlocked**, and the support inbox gets an e-mail.
- [ ] In Admin > MoMo Payments, find the row, check the TxId in your MoMo statement, approve with the amount seen: the browser that paid now sees phone numbers; the TxId appears in Admin > Unlocks.
- [ ] Submit the **same TxId** again from another browser: refused ("already been used").
- [ ] Submit a made-up TxId, then **Reject** it with a reason: the customer sees the reason and can resubmit.
- [ ] Submit twice quickly: one row only.
- [ ] Switch the language to French and repeat once.
**MTN API / WAF behaviour.**
- [ ] Admin > MoMo Payments > **Test connection**: success, or a clear "MTN's gateway blocked the request ... Support ID ..." message (never a false success).
- [ ] After 3 blocks: `/pay` hides the PIN prompt and shows the notice; Admin shows the red banner and the incidents.
- [ ] Wait 10 minutes without further blocks: the PIN prompt returns by itself.
**Before real money at scale.** Put the database on a persistent disk (`TECHCONNECT_DB_PATH`); Render's free tier erases it on every restart, which would erase paid subscriptions and the audit trail. Export Admin > Export Data > MoMo payments regularly until then.

## 8. Settings (environment variables)
| Variable | Purpose |
|---|---|
| `MOMO_MERCHANT_USSD` | Merchant dial string; default `*182*8*1*1578942#`. Only `*digits*...#` is accepted, anything else is ignored |
| `MOMO_MANUAL_ENABLED` | `0` hides the USSD + TxId route (default on) |
| `MOMO_*` (API) | See `MOMO_SETUP.md`; leave unset to run on USSD + TxId alone |
| `AGGREGATOR_ENABLED`, `AGGREGATOR_API_KEY`, `AGGREGATOR_WEBHOOK_SECRET`, `AGGREGATOR_BASE_URL` | Reserved for the aggregator adapter (webhook endpoint `/payments/webhook/webhook_aggregator` stays closed until all are set) |
| `TECHCONNECT_DB_PATH` | Persistent database location |

## 9. Limits
* USSD + TxId verification is only as good as the person checking the statement, and it does not scale.
* The merchant code is **static**: any customer can pay any amount. The controls are the server-fixed price, the amount you must type from your statement, the one-use TxId, and the payer number shown beside it.
* I could not reach MTN from my environment. Everything here was tested against a mock of MTN's API (including a mock that serves the F5 "Request Rejected" page with your four Support IDs); it has not been run against MTN's live gateway.
