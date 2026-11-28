# Wolt subdomains — crt.sh enum + liveness, 2026-11-19 (no account needed)

All `*.wolt.com` are IN SCOPE (Tier 2 wildcard, Critical, submit=true per scope CSV).
70 unique subdomains from crt.sh; 65 new vs. consumer-app recon.

## Externally reachable + INTERESTING (next-session targets, read-only first)
- identity.wolt.com        200  "Doordash Login"      -> auth/identity portal (adjacent to authentication.wolt.com; SSO/login-bypass surface)
- capital.wolt.com         200  "Financing offer"     -> Wolt Capital (financial product; own API/auth)
- looker.wolt.com          302  -> /login             -> Looker BI (check version/known CVEs, embed/SSO bypass, open dashboards)
- retailreport.wolt.com    200  "Wolt Retail Report"  -> reporting app (data exposure? authz?)
- brand-insights.wolt.com  302  -> /login             -> insights portal
- uranium.wolt.com         404  (root)                -> app present; needs path/endpoint discovery
- get.wolt.com             301  -> wolt.com            (just a redirect; low value)
- people.wolt.com          303  -> people.doordash.team (redirects OUT to doordash.team = out of scope)

## Correctly firewalled (refuse external connect = NOT findings)
internal.wolt.com, dash-internal.wolt.com, dd-internal.wolt.com, eu-dd-internal.wolt.com,
daas-internal-api.wolt.com, merchant-access-control.wolt.com, sso.wolt.com,
corporate-psp-api.wolt.com, corporate-dossier.wolt.com, webhooks-service.wolt.com,
dev.wolt.com, offering-platform.wolt.com, personalisation-api.wolt.com
(These resolve on public DNS but don't connect externally — behind VPN/allowlist.)

## Other subdomains seen (not yet probed)
ad-server-exchange, ad-server-indexing, ambassador.k, argo-flow-testing.internal,
atlantis-*.prod.fg (sandbox/steiger/test/testing/ui), brand-insights, cal.integrations,
consumer-pricing-grpc, content-station-2, daas-ecommerce-service, delivery-settings-grpc,
designdelivered (+www), dev2.k, email.comms, identity, it, kesasyomarit, l, links.merchant,
links.woltforwork, loyalty-service-grpc, mars-grpc, master, merchant.links, mop-scheduler,
neural-search-grpc-api, neural-search-inference-server, offering-service, preferences,
prod.k, prod2.k, prometheus-main-thanos-sidecar, r-api-grpc-consumer, r-api-grpc-internal,
retailreport, testing.k, thanos-store-grpc, util
(grpc-* and *-internal likely firewalled; k.wolt.com = k8s ingress envs — dev/testing/prod.)

## Suggested order for a future Wolt session (all no-account, in-scope)
1. uranium.wolt.com — path/endpoint discovery (404 root; find the app + its API).
2. retailreport.wolt.com — it returns 200 content unauth; check what data/authz.
3. looker.wolt.com — fingerprint Looker version; check for known CVEs / open embeds.
4. identity.wolt.com & capital.wolt.com — map their auth/API; capital = financial, high impact.
5. Still-pending no-account checks from the "3 I offered": source-map mining, ES256->HS256
   alg-confusion (needs JWKS from identity/authentication.wolt.com).
Keep it gentle (0.7 rps), read-only, X-HackerOne-Research header on every request.
