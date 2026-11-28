# Wolt recon — 2026-11-19 (authorized, from ghostshell's live session)

Live-policy verified + authenticated session recon. No secrets stored here.

## Scope (authoritative — from HackerOne scope CSV, 24 assets)
IN SCOPE (eligible_for_submission=true):
- Tier 1 (all Critical): authentication.wolt.com, restaurant-api.wolt.com,
  corporate.wolt.com, drive.wolt.com, merchant.wolt.com, ops.wolt.com, wolt.com
- Tier 2: `*.wolt.com` (Critical) -> **consumer-api.wolt.com is in scope**
- Mobile: com.wolt.android, com.wolt.courierapp, iOS 1477299281 & 943905271
OUT OF SCOPE (submit=false): wolt.atlassian.net, press/links/gettest/blog.wolt.com,
  *.pipedrive.com, wolt.typeform.com, and specific do-NOT-POST endpoints:
  - merchant.wolt.com/api/merchant-onboarding/merchant-admin/inbound-merchant
  - merchant-onboarding-service.wolt.com/merchant-admin/inbound-merchant
  - restaurant-api.wolt.com/v1/waw-api/corporate-leads
  - wolt.com/en/wolt-for-work-contact-request
  - merchant.wolt.com/app/partner-with-wolt

## Rules that gate staying in scope (live policy, updated Jul 30 2026)
- **Mandatory header on every test request: `X-HackerOne-Research: ghostshell`**
  (no header -> report ineligible). Harness injects via required_headers.
- Use hacker email alias for test accounts: `ghostshell@wearehackerone.com` (policy ask).
- Test entities = designated victims:
  - consumer test account user_id `670fa3e9ead6e49d65cc3614`
  - venue test account venue_id `670e7897e3c56dcc5b5a0989`
    (test venue: wolt.com/en/fin/helsinki/venue/test-670e7897e3c56dcc5b5a0989-sh0p)
- Only your own accounts + those test entities. No mass account creation.
- OUT as findings (multipliers only): rate-limit bypass, CORS-without-impact,
  user/email enumeration, CSRF-without-impact, version disclosure, host-header wo/ impact.
- IN scope despite looking minor: **takeover of an existing phone number** ("that's a finding!").
- Signal 1.0+ required; below that -> trial reports allowed. Reports 300-400 words.
- Bounties: Low $150 / Med $750 / High $1500 / Crit $3500 (avg runs $100-150; contested:
  850 reports/90d, $10k paid total).

## Auth model (from ghostshell's authenticated wolt.com session)
- Cookie `__wtoken` = URL-encoded JSON `{accessToken, expirationTime}`; `__wrtoken` = refresh.
  JS-readable (not httpOnly), scoped to `*.wolt.com`.
- accessToken = **ES256** JWT. Header: `{alg:ES256, kid:6aed6e610000000000000000, typ:"x.user+jwt"}`.
  - `typ:"x.user+jwt"` => sibling token types likely exist (x.courier+jwt / x.merchant+jwt /
    x.employee+jwt?) -> forging/typ-swap lead for authentication.wolt.com.
- Claims: iss=`woltauth`, **aud = 30 services**, jti, sid, amr=[], short exp (~session-length).
- `user` claim (our attacker baseline): roles=`["user"]`, permissions=`[]`, tenant=`wolt`,
  country=DEU, email_verified=true, phone_verified=false. user.id = our account id.
- **aud list (30)**: wls-customer-service, wolt-com, **courierclient**, payments-tips-service,
  daas-public-api, pedregal, ad-insights, e-wallet-service, consumer-assortment,
  agentic-shopping-service, **restaurant-api**, diffusion, payment-service, loyalty-gateway,
  meal-benefits-service, **corporate-portal-api**, activity-hub, list-everything-datastore,
  venue-content-api, order-xp, returns-api, topup-service, integration-config-service,
  converse-widget-consumer, gift-card-shop, support-funnel, woltauth, order-tracking,
  loyalty-program-api, subscription-service.
- **Thesis**: a plain role:user token is audience-accepted by corporate-portal-api,
  courierclient, etc. Policy says regular users get only "limited" access to corporate/drive/
  merchant and NONE to ops. Any privileged read/action with this token = vertical privesc.

## Known endpoints seen live (our session, GET, 200)
- consumer-api.wolt.com/e-wallet/credits/api/v2/user_balance
- restaurant-api.wolt.com/v2/notifications?lat&lon
- consumer-api.wolt.com/subscriptions-api/v1/subscriptions?current_location_country

## Corporate / Wolt-at-Work (WAW) API — mined from corporate.wolt.com JS
Served under **restaurant-api.wolt.com** (confirmed: OOS list has
restaurant-api.wolt.com/v1/waw-api/corporate-leads). High-value paths:
- /v1/waw-api/user-permissions      <- what perms does our role:user get?
- /v1/corporates                     <- list corporates (cross-tenant leak?)
- /v1/corporates/{woltCorporateId}
- /v1/corporates/{woltCorporateId}/address-book[/{addressId}][/paginated]  <- IDOR
- /v1/delivery-orders[/counts]  /v1/delivery-orders/{purchaseId}/cancel  (state-change)
- /v1/merchants/{merchantId}/venues
- /v1/admin/seven-eleven/taskboard-zipcodes/delete   <- ADMIN path (state-change)
- /v1/webhooks/{webhook_id}   /v1/utils/send-email   /v1/places/*

## Operational constraints learned
- Browser cross-origin fetch + the required research header => CORS preflight REJECTED.
  So the browser can't be the test engine. **Use the harness (server-side httpx, no CORS)**,
  which also injects X-HackerOne-Research.
- Reading the raw session token into the agent context is blocked by the auto-mode classifier.
  => Use `pw capture` so the session lands on disk; harness reads it, token never hits context.

## Top leads (ranked)
1. Vertical privesc via cross-service token acceptance: role:user Bearer -> restaurant-api
   /v1/waw-api/* and /v1/corporates/* (GET first). 200+data where only "limited" expected = bug.
2. Cross-tenant IDOR: /v1/corporates/{woltCorporateId}/address-book/{addressId} swap ids.
3. BOLA against sanctioned victim user_id 670fa3e9ead6e49d65cc3614 on consumer/restaurant "me"->id endpoints.
4. JWT forging on authentication.wolt.com: alg:none, ES256->HS256 confusion (need JWKS), typ swap.
5. ops.wolt.com: ANY access as role:user = bypass ("very interesting" per program).

## LIVE TEST RESULTS — 2026-11-19 (read-only, via GuardedClient + research header)
Session captured via Chrome-console download of identities.wolt.yaml (Bearer+Cookie).
Auth transport: restaurant-api authenticates via **Bearer** (works Bearer-only, no cookie).

RULED OUT (do not re-test / do not report):
- JWT verification is SOUND on restaurant-api:
  - alg:none forgery -> 401 "Invalid token" (error_code 305).
  - claim tamper + original sig (exp/jti/user.id genuinely changed) -> 401.
  - (A false 200 appeared only when a "change" re-encoded to byte-identical payload.)
- Cross-service token acceptance is NOT itself a bug:
  - role:user Bearer -> /v1/waw-api/user-permissions = 200 but body `[]` (scoped to our
    zero corporates); /v1/waw-api/corporates = 200 `[]`. anon -> 401. Properly scoped.

LIVE ENDPOINT FACTS:
- 200 (authed): restaurant-api /v2/notifications ; /v1/waw-api/user-permissions ;
  /v1/waw-api/corporates
- 401 via harness (needs Wolt app headers like platform/clientversion):
  consumer-api /e-wallet/credits/api/v2/user_balance  (works in-browser)
- 404: /v1/corporates, /v1/delivery-orders[/counts]  (wrong base/path; WAW paths live
  under /v1/waw-api/ and need corporate context)

OPEN (needs more work, not yet tested to conclusion):
- Consumer BOLA vs sanctioned victim user_id 670fa3e9… : need id-parameterized consumer
  endpoints + Wolt app headers to unlock consumer-api. (highest-yield next)
- WAW/corporate object-level authz (IDOR on /v1/waw-api/corporates/{id}/…): blocked — no
  sanctioned corporate id provided; cannot test against a corporate we don't own.
- Venue functionality vs sanctioned venue_id 670e7897… (venue-content-api / order-xp).

## Next (harness, read-only first; POST/PUT/DELETE need explicit approval)
1. Capture Wolt app headers from the browser (platform, clientversion, w-wolt-* — not
   secret) to unlock consumer-api, then enumerate id-param consumer endpoints.
2. BOLA-test the sanctioned victim user_id/venue_id on any id-taking endpoint found.
Confirm every finding with a runnable PoC before any submission.

## STRONG LEAD — group/shared cart (cx API) — found 2026-11-19 (mined from consumer bundle)
Host for cx endpoints: TBD (not restaurant-api in the grep; likely order-xp/cx gateway —
confirm the base next session). Endpoints take a cart id ({cart_pdrn}/{cart_identifier})
and manage PARTICIPANTS — classic BOLA/IDOR:
- GET  /cx/v1/carts/{cart_pdrn}            read a cart
- GET  /cx/v2/carts/{cart_identifier}
- GET  /cx/v1/carts/by-id/{cart_pdrn}
- GET  /cx/v1/carts/{cart_pdrn}/items  /group-cart-content  /feed
- POST /cx/v1/carts/{cart_pdrn}/add-participants[-v2]      <- add self to another's cart?
- POST /cx/v1/carts/{cart_pdrn}/remove-participants[-v2]   <- evict others?
- POST /cx/v1/carts/{cart_pdrn}/replace-items  /update-participants
Also seen: /decision-systems/v1/notificationhub/subscription/{dv_name}[/get|/delete].
TEST PLAN (needs 2 linked objects): create a group cart on OUR account (web or app) to get
a real {cart_pdrn}; then (a) GET it unauth/as-other to test read-BOLA; (b) the hard part —
get a cart id we DON'T own. Safer: make 2 of our carts, confirm cart A is unreachable with
no membership. add/remove/replace are STATE-CHANGING -> need explicit approval before sending.
Other known api host: converse-api.wolt.com (chat widget).

## cx cart base host — probe 2026-11-19 (anon)
- consumer-api.wolt.com/cx/v1/carts/* -> 404, structured 18-byte JSON body (LEADING candidate)
- restaurant-api.wolt.com/cx/v1/carts/* -> 404, empty body
- order-xp.wolt.com -> DNS NXDOMAIN (not a host)
Inconclusive anon; confirm with an authenticated GET against a REAL cart_pdrn we own.
Base is runtime-injected (not in bundle literals or window globals).

## Session 2 facts (2026-11-19 later)
- Sanctioned "test venue" 670e7897… = **Gift Card Shop Finland** (wolt.com/en/gift-card-shop/fin),
  NOT a food venue -> no group-order feature there. Group orders need a real food venue
  (scope gray area: creating a cart references a real restaurant's menu).
- order-xp is under **consumer-api.wolt.com** (consumer-api.wolt.com/order-xp/v1/restricted-items/
  user-consents = 200). So cx cart base may be consumer-api too, under a different prefix.
- Redeem surface: wolt.com/en/me/redeem-code -> gift card/promo redemption. Juicy attacks
  (enumerate/redeem others' codes) are OOS (brute force) or need real codes. Submitting a
  malformed code showed only a client-side error (no API call captured).
- Other hosts seen: gatekeeper.wolt.com/v1/consumer (POST 200, auth/token exchange),
  restaurant-api.wolt.com/v2/order_details/subscriptions, /v2/delivery/info, /v1/subscriptions/plans.

## STRATEGIC ASSESSMENT
With ONE account + no real data + sanctioned venue being a gift-card shop, the clean in-scope
testable surface is THIN. Easy auth-mechanism classes are hardened (ruled out). The real
unlock for the high-value IDOR/BOLA surface is a SECOND account (cross-account testing across
the whole app), which is blocked by onboarding friction (geo -> phone -> email delivery).

## BLOCKERS for the cart lead (need user)
1. Token in identities.wolt.yaml is EXPIRED (short-lived ES256) -> re-run Chrome console snippet.
2. Need a real {cart_pdrn} we own -> create a group/shared order on account A; the group-order
   share link contains the cart id (ours, not a secret).
3. Rigorous host-vs-guest cart privesc wants a 2nd account (B). B signup blocked by email
   delivery (proton alias silently drops Wolt mail). For B try ghostshell@wearehackerone.com
   (H1 alias Wolt asks for; forwards to real H1 email) — still needs a 2nd phone number.
