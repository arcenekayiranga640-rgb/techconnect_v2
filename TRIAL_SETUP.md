# TechConnect: 30-day free trial + trial-abuse protection

## What changed
* The free trial for new technicians is now **30 days** (was 7). One constant controls it everywhere: `TRIAL_DAYS` in `admin_portal.py`. Reminder emails still go out 7, 3 and 1 day before the trial ends (so now on days 23, 27 and 29).
* **One trial per technician, phone number, certificate and device**, even after an account is deleted. A refused technician can still register, but their profile stays hidden from clients until a paid plan is active (1-Month 3,000 RWF or 7,000 RWF for 3 months).
* Nothing personal is stored for this: only **HMAC-SHA-256 hashes keyed with `SECRET_KEY`** of the normalised phone number, certificate number, a device cookie (`tc_device`) and a browser fingerprint.
* The Terms, Privacy, Verification and Cookie policies, the registration page and the plan page are updated in English and French. The plan page is now state-aware (visitor / trial running with a countdown / trial refused / plan ended) and shows how to pay.
* Admin console: new **Trials** page, a **Trial** option in the subscription dialog, a fingerprint-strictness switch in Settings, and a warning if `SECRET_KEY` ever changes.

## How the rules work
| Signal | What matches | Result |
|---|---|---|
| Phone number | same number, any format (+250 / 07...) | trial refused |
| Certificate number | same number, ignoring spaces, dashes and case | trial refused |
| Device cookie | same browser profile (cookie `tc_device`, 2 years) | trial refused |
| Browser fingerprint only | same browser, screen, time zone, language | **flagged for admin review**, trial still granted |

The fingerprint alone does not refuse a trial because many people own identical budget phones. Turn on **Settings > "Also refuse a free trial on a browser-fingerprint match"** if you want it strict. Placeholder certificate values ("N/A", "123") are ignored so honest users never collide.

## To apply
1. Unzip `techconnect_trial_update.zip` over your project (replace files; `templates/admin/trials.html` is new).
2. **Set `SECRET_KEY` in Render > Environment** (a long random value, kept forever). The hashes are only comparable while the key stays the same. Generate one: `python -c "import secrets; print(secrets.token_hex(32))"`.
3. Push to GitHub. On first start the database upgrades itself: new tables, the `trial_blocked` column, and a **one-time back-fill** that records the phone and certificate hashes of every existing account, so deleting and re-registering no longer earns them a second trial.
4. Existing running 7-day trials are **not** changed. Extend any you wish from Admin > Technicians > Subscription > Extend.

## To test by hand
1. Register a new technician (phone A, certificate A). Their plan page shows "30-DAY FREE TRIAL ACTIVE" and a countdown.
2. Delete that profile (My Profile > Delete), then register again with the same phone **or** the same certificate **or** the same browser. You should see the polite "free trial already claimed" notice in the language you chose, the profile is hidden from search, and the plan page shows how to pay.
3. Admin > Trials: the refused technician appears with the reason. Click **Grant trial** to give a genuine case a trial.
4. Switch the site language to French and repeat step 2 to see the French messages.

## Limits to know
* **`SECRET_KEY` must not change.** If it does, earlier claims can no longer be matched (the admin console shows a red warning; Settings > "Accept new key" re-baselines).
* **Render's free tier erases the database on every restart**, which also erases the trial ledger. On the free tier, protection only lasts until the next restart. A persistent database fixes this.
* Phone numbers have few possible values. The hashes are safe while `SECRET_KEY` is secret; if both the database **and** the key leaked, phone numbers could be recovered by brute force.
* A determined person with a new SIM, a new phone and someone else's real certificate can still obtain a trial; this stops casual abuse, not identity fraud.
* The policies now state that the hashes are kept after account deletion. Have a lawyer confirm that this retention is acceptable under Rwanda's Law No. 058/2021.
* The remainder of the Terms/Privacy/Verification pages is still English-only for French readers (as before). Only the new clauses and changed statements are bilingual.
