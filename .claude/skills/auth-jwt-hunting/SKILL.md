---
name: auth-jwt-hunting
description: Methodology for auth/session/OTP/JWT bugs and privilege-boundary bypass (vertical privesc, account takeover, token forgery). Use when testing login/registration/reset flows, JWTs, or whether a low-priv user can reach high-priv functionality.
---

# Auth / JWT / privilege-boundary hunting

Two families: (1) **account takeover / auth bypass** (become someone else), and
(2) **privilege escalation** (a regular user reaches admin/other-role functionality).

## JWT (use `harness.authflow`)
- Grab your token; `decode_jwt` to read header/claims.
- **alg:none** → `forge_jwt_none(tok, {"role":"admin"})`; server accepts an unsigned
  token = total bypass.
- **alg confusion** (RS256→HS256): sign with the public key as HMAC secret.
- **Claim tampering** (`tamper_claims`): change `sub`/`role`/`tenant`/`user_id` and see
  if the server verifies — or if a service *downstream* trusts it (common: edge verifies,
  internal services don't).
- **`kid` injection** (path traversal / SQLi in key id), weak/guessable HMAC secret,
  missing `exp`/`aud`/`iss`, token not bound to session.
- **Cross-service reuse**: a token for service X accepted by service Y it shouldn't be.

## Privilege boundary
- When the program says a regular-user token gets "limited" access to an admin portal
  (Wolt: corporate/drive/merchant), test for **more than limited**: enumerate the admin
  API, call privileged actions with your low-priv token.
- **Employee/internal-only endpoints**: try them as a regular user (Wolt's `ops.*`
  explicitly invites this). Forced browsing to admin routes, `?admin=true`, role in body.
- **Function-level authz**: UI hides it but the API endpoint doesn't check role.
- **Interact with a role you don't have an account for** (e.g. courier APIs without a
  courier account) — replay the mobile/partner API calls with your user token.

## Flows (account takeover)
- **OTP/2FA**: no rate limit on verify (brute 6-digit), reusable/predictable codes,
  response leaks the code, OTP for account X accepted on account Y, verify-step skippable
  (`analyze_tokens` for reset-token entropy).
- **Password/email reset**: predictable/leaked token, host-header poisoning of the reset
  link, token not invalidated, changing email mid-flow.
- **Registration**: unverified-number takeover (claim an existing user's phone/email),
  response reflects another user on signup, race in account creation.
- **OAuth/OIDC**: `redirect_uri` bypass (`authflow.oauth_redirect_variants`), `state`
  missing (CSRF), leaking `code`/token via open redirect or referrer.

## Confirm & PoC
- Forging a token isn't the bug — the server **accepting** it is. Always show acceptance.
- PoC (`poc jwt-none`): send the forged token, show the privileged response.
- For privesc: show the low-priv identity performing the high-priv action, with the
  success response.

## Scope
Own accounts and provided test entities only. Don't lock out real users (OTP bombing,
reset abuse) — demonstrate with your own accounts.
