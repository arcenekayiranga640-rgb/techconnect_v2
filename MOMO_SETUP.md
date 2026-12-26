# TechConnect: automated MTN Mobile Money (Request-to-Pay)

Technicians pay for a **1-Month (3,000 RWF)** or **3-Month (7,000 RWF)** plan, and clients pay **200 RWF** for 24-hour contact access,
by approving a prompt on their own MTN phone. No codes to copy, and the plan or access is activated automatically.
If the MTN API is not configured (or MTN's gateway is blocking us), every page falls back to the **USSD merchant code + TxId** route, which an administrator verifies. Read `PAYMENTS_RUNBOOK.md` first: it covers that route, the provider interface, the MTN sandbox block and the message for MTN support.

## 1. How it works (and why it is safe)
1. The customer enters an MTN number and presses **Send payment request**. The server fixes the amount itself (the browser can only choose a plan), creates a payment with a unique UUID and sends `requestToPay` to MTN.
2. The customer approves with their PIN. The status page updates by itself (it polls every 3 seconds).
3. **Nothing is granted until this server asks MTN for the payment status and MTN answers `SUCCESSFUL` with the expected amount and currency.** MTN's callback is *not signed*, so it is never trusted: it only makes the server go and ask MTN directly.
4. The grant is claimed with one atomic database update, so a poll, a callback and the background job can all fire at once and still produce exactly one activation.
5. A payment that timed out on our side ("expired") is still re-checked for 24 hours, because the customer may have approved late. If MTN says it succeeded, it is honoured.
6. A background job asks MTN about unfinished payments every minute, so a lost callback or a sleeping Render instance cannot lose a payment.
7. Double clicks, refreshes and ten simultaneous requests create **one** payment and one request to MTN. A form clicked again right after success returns the successful payment instead of charging twice.

Entitlements: a subscription **adds** the plan's days after whatever time is left (trial or paid), so paying early wastes nothing. Access creates the 24-hour pass in the same one-time ledger the manual TNX flow uses, so one MTN payment can never be used twice.

## 2. Environment variables (Render > Environment)
| Variable | Value |
|---|---|
| `MOMO_ENV` | `sandbox` (default) or `production` |
| `MOMO_PRIMARY_KEY` | The *Primary key* of your **Collection** subscription (MTN MoMo Developer Portal) |
| `MOMO_API_USER` | API user (a UUID) |
| `MOMO_API_KEY` | API key of that user |
| `MOMO_CALLBACK_URL` | Your public site, e.g. `https://techconnect-v2.onrender.com` (must be `https` in production) |
| `MOMO_TARGET_ENVIRONMENT` | sandbox: `sandbox` (default). **Production: the value MTN gives you for your country** |
| `MOMO_BASE_URL` | sandbox: `https://sandbox.momodeveloper.mtn.com` (default). **Production: the URL MTN gives you for your country** |
| `MOMO_CURRENCY` | sandbox: `EUR` (the sandbox only accepts EUR; default). production: `RWF` (default) |
| `MOMO_PENDING_MINUTES` | optional, default `5`: how long we wait for approval before marking a request expired |

Production deliberately has **no default** for the base URL and target environment: use exactly what MTN issues you. Admin > MoMo Payments and Settings show what is missing; no secret is ever displayed in full or logged.

## 3. Sandbox set-up (free)
1. Create an account at the MTN MoMo Developer Portal and subscribe to the **Collection** product. Copy the **Primary key** into `MOMO_PRIMARY_KEY`.
2. Create the sandbox API user and key. On your computer, in the project folder:
   `set MOMO_PRIMARY_KEY=<primary key>` and `set MOMO_CALLBACK_URL=https://techconnect-v2.onrender.com`, then `py momo.py provision-sandbox`.
   It prints `MOMO_API_USER` and `MOMO_API_KEY`. (Linux/Mac: use `export` instead of `set`.)
3. In Render set `MOMO_ENV=sandbox`, `MOMO_PRIMARY_KEY`, `MOMO_API_USER`, `MOMO_API_KEY`, `MOMO_CALLBACK_URL`. Save (Render redeploys).
4. Open **Admin > MoMo Payments > Test connection**. You should see "Connected: MTN accepted the API credentials".

In sandbox, payments unlock access and plans so you can try everything, but they record **0 RWF**, so your revenue figures stay clean, and each row is tagged "sandbox" / "TEST".
The sandbox accepts any phone number, including MTN's special test numbers.

## 4. Sandbox testing checklist
Run each case from a real browser against your deployed site. Watch Admin > MoMo Payments.

| # | Case | How | Expected |
|---|---|---|---|
| 1 | Success (plan) | Log in as a technician, Plans, pick 1-Month, enter any normal number (e.g. `0788123456`), send | Status page "Approve the payment on your phone", then "Payment received" and a new expiry **30 days after the old one**. Admin shows *Successful / Applied*, 0 RWF in revenue |
| 2 | Success (access) | Not logged in, open `/pay`, enter a number, send | "Contacts are unlocked for the next 24 hours"; the technicians list now shows phone numbers; Admin > Unlocks has a row |
| 3 | Decline / failure | Use MTN's sandbox number that simulates a **failed or rejected** payment (listed in the portal) | "Payment not completed" with a clear reason and a **Try again** button; nothing granted |
| 4 | Pending / timeout | Use MTN's number that simulates an **ongoing / timeout** payment | Status stays pending with a countdown. After 5 minutes it becomes **Expired** ("you have not been charged... do not pay again"). Press **Check pending with MTN** in the admin: if MTN later settles it, it is honoured |
| 5 | Double click | Double-click **Send payment request**, then refresh the status page 5 times | Exactly **one** row in Admin > MoMo Payments and one request at MTN |
| 6 | Wrong plan/amount | In the browser dev tools change the plan value or add an `amount` field, send | The server ignores it: amount is always 3,000 / 7,000 / 200 |
| 7 | Rate limit | Send 4 requests for one number within 10 minutes (use a failing number so each one ends) | The 4th is refused ("Too many attempts") |
| 8 | Lost callback | Pay, close the tab at once | Within about a minute the background job activates it; open the profile: it is **Successful** |
| 9 | French | Switch to French and repeat 1 and 3 | All messages in French |
| 10 | Not configured | Remove `MOMO_API_KEY`, redeploy | Plan and pay pages show only the USSD + TxId route; Admin explains what is missing |
| 11 | Gateway blocked | If MTN's WAF returns an HTML page | Payment fails with "not charged", the USSD route is offered, 3 blocks switch the PIN prompt off for 10 minutes, Admin shows the Support IDs |

MTN publishes the sandbox test numbers in its portal. Their behaviour can change, so rely on the current list there, and expect some outcomes (for example "ongoing") to be slow in the sandbox.
The automated suite proves the same cases against a mock of MTN (see section 7).

## 5. Going live (production)
1. Complete MTN's production onboarding and KYC for your business. MTN issues your production keys and tells you **the base URL and the `X-Target-Environment` value for Rwanda**, and asks you to **register your callback host**. That approval is MTN's process; I cannot do it or predict its timing.
2. In Render set: `MOMO_ENV=production`, `MOMO_BASE_URL` and `MOMO_TARGET_ENVIRONMENT` (exactly as MTN gave them), the production `MOMO_PRIMARY_KEY`, `MOMO_API_USER`, `MOMO_API_KEY`, `MOMO_CALLBACK_URL=https://<your host>`. `MOMO_CURRENCY` defaults to `RWF`.
3. **Do section 6 first (persistent database).**
4. Test connection, then make one real 3,000 RWF payment yourself and one 200 RWF access payment. Confirm the amounts appear as revenue and that MTN shows the matching transactions.
5. Only MTN numbers (078 / 079) can receive the prompt, and the platform is now MTN-only: the Airtel / bank instructions were removed. Customers who cannot get a prompt use the USSD + TxId route.

## 6. Before real money: persistent storage (important)
Render's **free tier erases the project folder, including the SQLite database, on every restart or deploy**. With real payments that would erase paid subscriptions. Before going live:
* Use a paid Render instance with a **persistent disk** (for example mounted at `/var/data`) and set `TECHCONNECT_DB_PATH=/var/data/techconnect.db`. The app creates the folder and file there. (Admin > Settings shows the database file in use.)
* Uploaded certificates and photos also live in the project folder today and would also need the disk (or object storage).
* Also set `SECRET_KEY` and `ADMIN_PASSWORD` as environment variables.
The free tier is fine for **sandbox** testing.

## 7. What changed (file by file)
| File | Change |
|---|---|
| `momo.py` | **NEW.** Config from environment, token cache and refresh, API client (standard library only), `momo_payments` table, idempotent state machine, entitlements, reconcile, `provision-sandbox` helper |
| `app.py` | Routes `/momo/pay`, `/momo/status/<ref>`, `/momo/api/status/<ref>`, `/momo/callback/<ref>`; CSRF, session binding and rate limits; MoMo strings (EN/FR); payments on the profile; reconcile job registered; `TECHCONNECT_DB_PATH` |
| `admin_portal.py` | Admin > **MoMo Payments** (filters, re-check, reconcile, test connection), Settings status panel, CSV export, sidebar badge, scheduler ticks every minute and reconciles |
| `templates/momo_status.html` | **NEW.** Live payment status page (pending / success / declined / expired) |
| `templates/pay.html`, `select_plan.html` | MoMo form first, manual instructions kept as a collapsed fallback |
| `templates/my_profile.html` | Pending-payment banner and a Payments table |
| `templates/admin/payments.html` | **NEW.** Admin payments page |
| `templates/admin/settings.html`, `_layout.html`, `export.html` | MoMo panel, nav badge, export card |
| `tests/momo_test.py`, `tests/core_regression_test.py`, `tests/manual_gateway_test.py` | **NEW.** Automated tests (see below) |
| `PAYMENTS_RUNBOOK.md`, `templates/_pay_ussd.html` | **NEW.** Runbook; the shared USSD + TxId panel |

**Database:** nothing to run by hand. `momo_payments` is created automatically on start (`momo.ensure_schema`, called from `init_db` and the admin console). It holds: `reference_id` (UUID), `user_id`, `purpose` (`subscription` / `technician_access`), `plan_code`, `technician_id`, `amount_rwf`, `currency`, `msisdn`, `status` (`pending` / `successful` / `failed` / `expired`), `reason`, `provider_tx_id`, `entitlement_applied`, `created_at`, `updated_at`, `confirmed_at`, `expires_at`. Two partial UNIQUE indexes allow only one pending payment per payer and per phone number.

**Tests** (no network, no real money; they run against a mock of MTN's API): from the project folder, `py tests/momo_test.py` (136 checks), `py tests/manual_gateway_test.py` (111 checks) and `py tests/core_regression_test.py` (47 checks). Run them after any change.

## 8. Limits to know
* MoMo prompts work only for **MTN** numbers. Refunds are not automated (do them from the MTN portal).
* The sandbox only accepts **EUR**, so test amounts are sent as `3000 EUR` (not real).
* If MTN is unreachable when a customer pays, the payment stays "pending" and is re-checked every minute (and for 24 hours after it expires).
* I tested against a mock that follows MTN's documented API; I could not test against MTN's live service. Run the section 4 checklist in the real sandbox before trusting it.
