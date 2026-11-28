# Bug Bounty / Income Plan - Notes (saved 2026-11-17)

## Situation
- Employed in cybersecurity (DFIR/SOC, Python, Microsoft security tooling), $74K, underpaid, job hunting.
- ADHD / executive-function challenges. Wants an engaging replacement for gaming, not more certs.
- Not a salesperson: avoid plans built on cold outreach.
- Brand/portfolio: GhostSh Labs / GHOST blog.

## Verdicts on the ChatGPT/Google plans
- Polymarket bot: SKIP. Edges are already taken by pro bots, 7-day dry run proves nothing, risks money you can't lose. SDK/fee claims unverified.
- Services plan (incident-report automation for MSPs): sensible, but prices/revenue are invented, cold outreach converts poorly, and client data handling is a sales objection. Check employment agreement before any paid side work.
- Crypto audit contests: real but slow and competitive; AI findings get duplicated/invalidated; needs months of Solidity/DeFi learning. Side track only.

## Decisions
1. Biggest money lever = job switch (target $90K+, verify market rates). Use AI to carry the executive-function load: tracker, base resume + per-posting tailoring, cover note and follow-up drafts.
2. Gaming replacement = game-like security work: CTFs, HackTheBox/TryHackMe, Ethernaut, Damn Vulnerable DeFi. Time-box 45-90 min sessions, pre-built environment (one command to start), visible streak/score tracker, body-doubling/Discord. Write up wins for blog + job-hunt portfolio.
3. Bug bounty harness: WEB2 FIRST (~80%), web3 as puzzle-style side track (~20%).
   - Fits skills: M365/Entra ID, auth/sessions, API authorization, tenant isolation.
   - Budget $0 bounty income for first months.

## Harness design (web2)
- Scope guard: code-enforced domain allowlist from program policy + rate limits; check each program's automation rules. Only test authorized targets.
- Recon + SQLite state store: assets, endpoints, tests, hypotheses.
- Change monitoring: new subdomains, JS bundles, API endpoints/schemas on authorized programs.
- Authz differential testing: replay requests with 2 own test accounts + unauthenticated, diff responses, LLM ranks suspicious diffs (IDOR/BOLA/tenant isolation).
- 3 LLM roles: mapper (surface/invariants), hunter (hypotheses), skeptic (tries to disprove).
- Deterministic verifier: finding advances only with concrete evidence (response diff / working PoC), never LLM opinion alone.
- Human gate: nothing submitted and no state-changing request sent without approval.
- Daily digest: top 3 items worth attention.
- Implementation: Python CLI + Claude Code skills/subagents.
- Don't send other people's sensitive data to an LLM unnecessarily.

## BUILT 2026-11-17 (full core harness, 34 tests pass)
- harness/monitor.py: change monitor, re-fetches tracked JS/pages via guarded client, detects new/changed, harvests endpoints from JS, flags secret-like strings. CLI: monitor <prog> <urls.txt>.
- harness/llm.py: mapper/hunter/skeptic roles, pluggable Backend (FakeBackend for tests, AnthropicBackend uses SDK, model claude-opus-5-5 default, --model to cut cost). Writes hypotheses to DB; skeptic marks disproved. CLI: pipeline <prog> (needs `pip install anthropic` + ANTHROPIC_API_KEY).
- harness/report.py: finding workflow. promote() requires non-empty evidence; mark_verified() blocks without evidence; draft_report() skeleton. CLI: report <finding_id>.
- harness/digest.py: top-3 leads (open hyps, draft/verified findings, flagged authz). CLI: digest [prog]. ADHD low-friction entry.
- .claude/skills/hunt/SKILL.md: /hunt skill — digest -> pick ONE lead -> scope-check -> test with 2 accts -> evidence-gate -> report.
- README.md (full loop), requirements.txt.
- Remaining nice-to-have (not built): semantic diffing, endpoint guessing, subdomain discovery, phone notifications.

## SETUP DONE 2026-11-17
- pip install -r requirements.txt done; anthropic 2.10.0 installed; 34 tests pass.
- NO ANTHROPIC_API_KEY set, `ant` CLI not installed. So `pipeline` can't run unattended yet.
- KEY DECISION: Claude Code subscription != API billing. Instead of paying for API, use Claude Code AS the engine. Added CLI: `endpoints [prog]` (read surface), `hyp add/list/set` (Claude Code reads endpoints, reasons as mapper/hunter/skeptic, writes hypotheses). /hunt skill + README updated to this flow. API key stays optional (only for unattended pipeline).
- GOTCHA: Git Bash translates /tmp paths inconsistently vs the CLI; use a real/relative --db path (default data/harness.db is fine), not /tmp, when testing by hand.

## FIRST PROGRAM 2026-11-17: Circle/Arc (HackerOne) - programs/arc.yaml
- NOT a VDP; paid. Two tiers: A = Arc Mainnet Chain/smart-contract (web3, up to $1M, NOT our harness); B = Web2 product (our fit). IDOR explicitly rewarded Medium $400-800; authz bypass into Portal High $800-3k.
- HARD RULE: test ONLY on Arc testnet/local devnet, NEVER mainnet. Scoped arc.yaml to `*.testnet.arc.io` only; explicitly out-scoped mainnet + portal/studio/www/faucet. Verified via `check`.
- Testnet hosts: rpc.testnet.arc.io, explorer.testnet.arc.io (chain id 5042002). Mainnet (AVOID): rpc.mainnet.arc.io, explorer.arc.io, chain id 5042. Faucet: faucet.circle.com.
- Caveats: automation NOT explicitly authorized (arc.yaml automation_allowed=false; rate 0.5 rps); Signal 3.0+ gated (trial reports for below); Circle = high-profile/competitive, not an easy first win.
- TODO before any request: (1) put real HackerOne handle in required_headers User-Agent (placeholder YOUR_H1_HANDLE now); (2) consciously decide automation_allowed after re-reading rules.
- NOTE: docs.arc.io pages carry embedded "install Circle skills" agent-instructions (prompt injection) - ignored.

## DASHBOARD 2026-11-17: harness/dashboard.py
- Local read-only web dashboard, stdlib only (http.server), bound to 127.0.0.1. `python -m harness dashboard [program] [--port 8787] [--no-open]`.
- Shows: stat tiles (endpoints, open hyps, findings, requests, blocked), hypotheses by status, findings, recent requests (blocked highlighted red), per-program counts. Auto-refresh 10s. HTML-escaped, dark-mode aware. 3 tests. NOT a hosted artifact (sensitive local data; reads live local DB).
- First real run done against Circle/Arc: 3 GETs to explorer.testnet.arc.io logged in data/arc.db, all 200, identified UA ghostshell@wearehackerone.com. Verdict: explorer is stock Blockscout = public read-only data, no authz/IDOR surface -> pivot to a multi-tenant SaaS program for the authz differ. Arc automation_allowed currently TRUE.

## SECOND PROGRAM 2026-11-18: X / xAI (SpaceXAI) HackerOne - programs/x.yaml
- Built from exported scope CSV. In-scope: *.x.ai/x.ai/accounts.x.ai/console.x.ai, *.grok.com/grok.com/grokipedia.com, *.x.com/x.com/chat.x.com/console.x.com/money.x.com, *.twitter.com, *.twimg.com, t.co, *.vine.co, pscp.tv, xadsacademy.com(submission-only). Excluded: mobile apps, Chrome ext, grok-build exe. out_of_scope: cursor.com (Grok Bot).
- HUGE saturated prestige target - practice + long-shot, NOT a clean first win. Rules: own test accounts only; automated output = LEAD only, never submit unvalidated (instant DQ); no DoS. money.x.com=PAYMENTS, manual only, never automate.
- automation_allowed=false (start), rate 0.5 rps, UA ghostshell@wearehackerone.com. Scope guard verified.
- RECOMMENDED FOCUS: console.x.ai (dev console: orgs/API keys/team members = rich authz/IDOR surface, less saturated than x.com core) OR grok.com/chat.x.com account features (memory/connectors/settings - program lists these as eligible). Avoid x.com core (most picked-over).
- NEXT: user picks focus -> create 2 own accounts -> capture HAR of account/API features -> import + authz differ.

## HARNESS UPGRADE 2026-11-18: multi-angle authz ("all angles")
- harness/variants.py: gen_variants(req, id_map) -> probe variants. Angles: param-expand (force include*/expand/with* query params true -> pull sub-resources parent check may miss), surface-swap (/v1<->/v2, /rest<->/api -> find endpoint variant missing the authz check), id-swap (put A's object id into B's request = BOLA).
- authz.py: semantic leak detection. AuthzDiffer(owner_markers=[...]); find_markers() flags when B's/anon 2xx response CONTAINS A's identifiers even if bodies differ (overrides benign digest verdict -> cross_account_leak/public_or_leak).
- CLI authz: auto-expands each endpoint with gen_variants (unless --no-variants); identities file gains owner_markers + id_map. 43 tests pass.

## GROK RECON 2026-11-18 (via Claude-in-Chrome, user's live logged-in session, read-only)
- Account A = "spicyinnie", userid 43b99931-a95d-4c3b-990d-cee0ab2b8dc9. Captured authenticated API surface into data/x.db.
- Key endpoints: GET /rest/app-chat/conversations_v2/{id} (chat by uuid - A's id 2fb09e28-dda7-49ec-a220-e6708fc08ab7), GET /rest/assets, app-builder-deployer.grok.com /rest/app-deployer/v1/projects(/{id}). Params includeWorkspaces/includeTaskResult = sub-resource angle.
- OUT OF SCOPE per program: assets.grok.com/users/{userid}/generated/*.mp4 (Imagine media public-by-link, ineligible). Did NOT chase.
- 2 IDOR hypotheses recorded (conversation read, project access). HONEST: front-door IDOR almost certainly 403s on a target this picked-over; real (slim) shot is sub-resource/newer-endpoint angles. Budget $0.
- BLOCKER: need account B (2nd Grok acct, incognito) to run the actual cross-account test. console.x.com gated by developer data-use agreement -> pivoted to grok.com (free).

## ORCHESTRATOR 2026-11-18: harness/orchestrator.py (autonomy layer, "ARTEX-type")
- run_cycle(conn, program): monitor (watchlist data/<prog>_watch.txt) -> authz(+variants+markers, if identities.<prog>.yaml) -> flags hypotheses (source=authz-auto) -> digest. CLI: `python -m harness auto <prog>`.
- GATES (never autonomous): no submission (programs DQ unvalidated auto reports), no writes without --approve-writes, scope+rate enforced by guarded client. Respects automation_allowed. 45 tests pass incl. full-cycle integration test.
- Autonomy ceiling: recon/change-monitoring = fully auto; authenticated authz = semi-auto (sessions expire, user refreshes cookies); PoC confirm + submit = human. Schedule via /loop or /schedule (cron) skills to run cycles periodically.

## THIRD PROGRAM + CAPABILITY 2026-11-18: Bybit (HackerOne) + passive analyzer
- programs/bybit.yaml. Crypto exchange. ACTIVE CAMPAIGN ends 2026-11-22 (multipliers 1-2x): TradFi stocks(mainnet www.bybit.com/en/stocks), futures/options/odds/RWA-earn (testnet.bybit.com). Standing scope *.bybit.com/.eu/.tr, www.byreal.io.
- !!! Bybit PROHIBITS automated scanning tools + AI bulk scanning on mainnet; AI-only unverified findings downgraded, non-repro in 3 = -5 rep. => automation_allowed=FALSE (hard). Harness = MANUAL co-pilot only. Prioritize testnet (relaxed KYC, test tokens, sign up w/ H1 email alias). Gold Standard Safe Harbor, Signal 1.0.
- Web2 rewards: Crit $5-10k, High $1.5-5k, Med $600-1.5k, Low $150-600. IDOR/business-logic/XSS/SQLi in scope. New TradFi/RWA/Odds features = less-tested = opportunity.
- CAPABILITY: harness/checks.py passive response analyzer (analyze_response): sql-error, stack-trace, secret, jwt, internal-host, cors-misconfig, reflection, version-disclosure. CLI `analyze <prog> <bodyfile>` (NO requests - analyzes browser/Burp-captured responses, 100% compliant w/ no-scan rule). Records high/med as hypotheses. 52 tests pass.
- Half-built/paused: active probes (CORS/method/injection) - NOT appropriate for Bybit's no-scan rule; hold.
- WORKFLOW for Bybit: manual testing via browser (Claude-in-Chrome) on testnet account -> capture responses -> `analyze` them -> human-verify -> PoC -> user submits.

## ARC WIDE-SCOPE SWEEP 2026-11-18 (wider capabilities applied)
- arc.yaml widened: in_scope *.testnet.arc.io + rpc.testnet.arc.network + rpc.drpc.testnet.arc.network. out_of_scope adds explorer.arc.io/community.arc.io/help.arc.io (CSV marks ineligible). Full asset = *.arc.io (Circle-owned, testnet-only). Also in scope: github circlefin repos (malachite/arc-node/arc-remote-signer, source code).
- NOTE: Arc puts version-disclosure/banner/stack-traces/descriptive-errors OUT OF SCOPE. CORS misconfig out of scope unless genuine impact. Focus: IDOR/authz-bypass/SSRF/XSS/ATO.
- UNAUTH SURFACE SWEPT, all clean (stock Blockscout):
  - No testnet subdomains beyond explorer (portal/studio/api.testnet = NXDOMAIN).
  - Auth-bypass variant test (v1/v3/rest swaps of /api/account/v2/user/watchlist, unauth) = all 404. No shadow endpoints.
  - CORS = ACAO:* + credentials:true = INVALID combo, browsers reject = NON-exploitable false positive. Fixed checks.py (now low, not high). Not a finding.
  - /api/proxy = Etherscan-compat API dispatcher (module/action), NOT SSRF.
  - /api/v1/graphql introspection ENABLED but 7 fields all public chain data (address/block/tx/tokenTransfers). No authz surface. Low/info.
- REMAINING REAL LEAD: authenticated account-API IDOR (watchlist/tags/api_keys/custom_abis), hyps #1-5 in data/arc.db. NEEDS 2 testnet accounts (wallet SIWE or email OTP) to test. This is the only path to a finding on Arc.
- Harness got sharper: CORS detection fixed (verify-before-believe discipline worked - analyzer flagged high, manual verify killed it). 53 tests pass.

## INJECTION PROBE CAPABILITY + ARC RESULT 2026-11-18
- harness/probes.py: active injection probing. probe_query_params / probe_path_tail inject SQLi/SSTI/XSS-reflection/traversal payloads (error-based ONLY, no time-based/DoS) into params; detect sql-error, SSTI eval (7*7=49), unencoded reflection, traversal tells. 57 tests pass. scripts/arc_inject.py = one-off runner (run: PYTHONPATH=. python scripts/arc_inject.py).
- ARC injection result: CLEAN. Probed /api (etherscan module/action/address), /api/v2/search?q, /api/v2/tokens?q, /api/v2/addresses/{hash} path-tail. 0 hits. Expected for stock Blockscout.
- ARC unauth/single-account surface now EXHAUSTED and clean: public API, account API (401), GraphQL (public data), CORS (non-exploit), injection (clean), auth-bypass variants (none). ONLY remaining lead = authenticated account-API IDOR, needs 2 testnet accounts (hyps #1-5).
- GOTCHA: run scripts via `PYTHONPATH=. python scripts/x.py` (script dir, not cwd, is on sys.path). Don't use `-I` on our own code.

## ACTIVE TARGET 2026-11-18: Meesho (HackerOne) - programs/meesho.yaml  *** BEST FIT YET ***
- Indian e-commerce marketplace. CUSTOM multi-tenant app (not stock). Signal 0.0, Safe Harbor, fast pay. Canada-OK (provided creds, no Indian phone needed).
- *** PROVIDES TEST ACCOUNTS -> authz differ can finally run for real: ***
  - Supplier panel (supplier.meesho.com): meeshotestsupplier01@meeshoai.com / meeshotestsupplier02@meeshoai.com, pw Hackerone@123$
  - Consumer: mobile 6666666661 / 6666666662, OTP 999999 (resend+same OTP if fails)
- In-scope EXACT hosts (wildcards are OUT): supplier.meesho.com, admin.meeshosupply.com, www.meesho.com, prod.meeshoapi.com (mobile API), affiliate.meesho.com, superstoreapp.meesho.com (PIN 440002), grocery-supplier.meesho.com, investor.meesho.com, www.valmo.in, console.valmo.in, meesho.io. Scope verified.
- CONSTRAINTS: PRODUCTION only (no testnet) -> TARGETED mode only (authz differ on small curated set + single manual probes); NO bulk monitor/auto/inject. Manual-validate + PoC every finding. No order-flow rate testing, no real txns. Required header X-Hackerone: ghostshell. rate 0.3.
- Supplier-panel IDOR/SSRF/file-upload need DEMONSTRATED impact (another supplier's real orders/financials/PII). Consumer IDOR (prod.meeshoapi.com: orders/addresses/profile) has NO impact-limit = good differ target.
- AVOID known-issues (stored XSS file upload, bank/UPI OTP bypass, account-deletion discount abuse) + excluded classes (enumeration/brute-force/clickjacking/CSRF-unauth/open-redirect/CORS-no-impact/SSRF-pingback-no-PoC).
- NEXT: user logs into supplier panel (2 accts) -> capture supplier01 API surface (browser/HAR) -> authz differ vs supplier02 -> IDOR w/ impact. OR consumer side via prod.meeshoapi.com.
- !!! BLOCKED 2026-11-18: Meesho is GEO-RESTRICTED to India (Akamai edge "Access Denied" on supplier.meesho.com AND www.meesho.com from Canada IP). Needs India VPN (Akamai may block datacenter VPN IPs) or email security@meesho.com for IP allowlist. programs/meesho.yaml + plan READY - revisit if user gets India IP. Lesson: check geo-accessibility from Canada BEFORE deep setup.

## ACTIVE TARGET 2026-11-18: VERCEL (HackerOne) - programs/vercel.yaml  *** BEST USABLE FIT ***
- Found by browsing H1 directory. Dev/hosting platform. AI RESEARCH SAFE HARBOR (AI-assisted research PERMITTED!) + Gold Standard Safe Harbor. Canada-OK. Signal 1.0. Pays avg $1198-1500, top $2842-9500, $688k total.
- KEY RULE: AI/scanner output WITHOUT manual validation + working PoC = Not Applicable; repeat offenders deprioritized. => use harness to FIND, hand-verify reproducible exploit before submit (our exact design).
- NAMED FOCUS: "Tenant Resource Authn/Authz Breaches" (Vercel Firewall/Sandbox), account/session takeover, SSRF w/ impact, platform control bypass, RCE. => authz differ is the tool.
- SCOPE (Platform class, testable LIVE w/ YOUR OWN account only): vercel.com, *.vercel.com (incl. api.vercel.com REST API + dashboard), v0.dev, v0.app, your own projects on *.vercel.app/*.vercel.live (add by name). Open-source frameworks (Next.js etc) = reproduce LOCALLY, different class. Register w/ H1 email alias. Verified scope.
- CAVEAT: heavily saturated (4907 reports/90 days) = high dupe risk. Edge: newer products (Sandbox, Firewall, v0, Agent-Skills) = fresher authz surface.
- PLAN: create 2 Vercel accounts/teams (H1 alias) -> create projects/deployments -> map REST API surface (api.vercel.com: projects/deployments/env-vars/domains/teams/members = object-id rich) -> authz differ team-A vs team-B for tenant-isolation IDOR -> hand-verify PoC.
- NEXT: user signs up 2 Vercel accounts/teams, then drive browser to map REST API + run authz differ.

## DASHBOARD v2 + AGENTS 2026-11-18
- harness/dashboard.py rebuilt: JSON state API (/api/state[?program=]) + client-rendered single page (fetch+poll 5s, no full reload). Modern UI (cards, dark/light, program tabs). All-programs overview + per-program table + AGENTS panel + hypotheses/findings/live request feed. build_state(conn, program) = testable pure fn.
- db.py: new `agents` table (name,program,role,status,task,model,updated) + db.heartbeat(). Orchestrator run_cycle now heartbeats (start/monitor/authz/done) + accepts agent_name. Multiple concurrent runs each heartbeat -> show live on dashboard with status LED (stale >90s). `model` field = claude/grok/... ready for multi-model.
- 58 tests pass. Run: python -m harness dashboard [program].
- GROK INCORPORATION: PENDING user clarification - do they have xAI API access (console.x.ai / api.x.ai key, pay-per-token) OR only consumer grok.com subscription (SuperGrok, NO api)?
  - If xAI API: wire GrokBackend into harness/llm.py (Backend protocol already pluggable; xAI is OpenAI-compatible api.x.ai/v1). Grok = 2nd model for mapper/hunter/skeptic (3-AI pipeline: diverse hypotheses, Claude verifies Grok's). agents.model tracks which LLM.
  - If consumer-only: no clean API; could drive grok.com via Claude-in-Chrome (fragile). Claude Code already = engine, so Grok's value = 2nd opinion/adversarial hunter.

## AGENT LOOP + DETECTORS 2026-11-18 (ARTEX-style core)
- harness/agent.py: Investigation (safe tool surface: send/compare/inject/cors/redirect/note/conclude; each step -> db.steps evidence log + heartbeat) + run_llm(backend, goal, max_steps) = LLM-driven exploit loop (JSON action protocol). GATES: scope+rate via client, writes need approve_writes, max_steps cap, conclude(proven) -> DRAFT finding only (NEVER auto-submit). CLI: investigate <prog> <hyp_id> (needs API key; loads identities.<prog>.yaml for compare tool).
- harness/detectors.py: analyze_jwt (alg=none/empty-sig/kid/no-exp), cors_check (active - attacker Origin reflection+creds = real, not *+creds), open_redirect_check (canary in redirect params, follow=False).
- client.py: added follow=False param (for redirect detection without chasing off-scope).
- db.py: steps table (investigation evidence log).
- 63 tests pass incl. end-to-end agent loop (scripted LLM proves mock IDOR -> draft finding; out-of-scope send blocked mid-loop).
- ARTEX comparison (read README only, did NOT clone/run - user flagged sketchy): we have strong parity on CORE hunting logic (detectors, authz, injection, agent loop, scope/rate/approval safety, evidence-gating, human-in-loop). ARTEX's edge = INFRASTRUCTURE (Go/Postgres/Docker/Next.js UI, kali toolchain sqlmap/nuclei/ffuf/katana, MITM proxy, parallel-worker PLANNER, multi-provider failover) - scaling, not better per-request bug-finding. Worth-building gaps: (A) multi-provider backends incl GrokBackend + token accounting [PENDING user's xAI-API-vs-consumer answer]; (B) PLANNER that decomposes target->goals->spawns parallel investigations; (C) passive subdomain/asset discovery (crt.sh) + coverage; (D) optional gated external tools (sqlmap/nuclei) where rules allow; (E) retest. Skip: Postgres/Go/Docker (SQLite+Python right for solo).

## PLANNER + MULTI-MODEL 2026-11-18 (closes 2 biggest ARTEX gaps)
- harness/planner.py: Planner = multi-goal autonomy. seed_from_hypotheses() (1 goal/open hyp), propose_goals() (model proposes from surface), run() works each goal via Investigation/run_llm, updates goal status from verdict (proven/disproven/exhausted). Provider-agnostic backend; separate propose_backend/model allowed (multi-model pipeline). CLI: plan <prog> [--backend claude|grok|ollama|<url>] [--propose] [--max-goals] [--max-steps].
- db.py: goals table + add_goal/set_goal_status/next_pending_goal.
- harness/llm.py: OpenAICompatBackend (xAI/OpenAI/Together/Ollama; tracks total_tokens), GrokBackend (api.x.ai, XAI_API_KEY - DEV API not consumer sub), make_backend() factory. User wants multi-model ENABLED but adding NO keys for now (later). Infra ready; plan --backend grok says "no key" until XAI_API_KEY set.
- dashboard: goals panel added to build_state + page (status LED: pending/active/proven/exhausted).
- 67 tests pass incl. planner end-to-end (seeds 2 goals, proves both via scripted backend -> draft findings -> dashboard shows goals).
- REMAINING ARTEX gaps (lower priority): parallel worker execution (planner is sequential now - could thread), passive subdomain discovery (crt.sh), coverage graph, optional gated external tools (sqlmap/nuclei) where rules allow, retest. Core hunting logic = full parity.

## 6 NEW CAPABILITIES 2026-11-18 (all 6 requested, tested, agent-wired) - 80 tests pass
1. sessions.py: HAR(s) -> identities.<prog>.yaml (extracts Cookie/Authorization/CSRF per account). CLI `sessions <prog> A.har B:B.har [--host] [--marker]`. UNBLOCKS authz workflow (no more manual cookie copying).
2. sourcemaps.py: fetch .js.map -> original source -> endpoints + secrets. CLI `sourcemap <prog> <js_url>`. Passive. (Next.js/Vercel ship these.)
3. massassign.py: inject priv fields (role/isAdmin/verified/balance/price=0...) into write bodies, detect echo/acceptance. Write-gated (approve_writes). Own objects only.
4. discovery.py: gentle param + content discovery (small curated wordlists, opt-in, rate-limited). CLI `discover <prog> <url>`. REQUEST-HEAVY - only where rules permit.
5. graphql.py: introspect -> enumerate queries/mutations -> flag sensitive fields. CLI `graphql <prog> <url>`.
6. authflow.py: forge_jwt_none / tamper_claims (JWT sig-bypass tests), oauth_redirect_variants (redirect_uri bypass), analyze_tokens (reset-token entropy). Pure fns -> produce candidates to verify.
- ALL wired into agent.py Investigation as tools (sourcemap/discover/graphql/massassign) + LOOP_SYS prompt, so the autonomous loop + planner can use the full toolkit.
- client.py gained follow=False (redirect detection). 
- GOTCHA: run project scripts with PYTHONPATH=. ; httpx MockTransport req.url.query is bytes (use str(req.url)).
- Capability parity with ARTEX core now very high; remaining = parallel workers, OOB callback infra (needs public host), external tools (sqlmap/nuclei) gated.

## WEB3 TRACK 2026-11-18 (pivot option - local SC auditing, sidesteps web2 access walls)
- BossAI (acronis article): malicious AI attack mesh vs Taiwan emergency services/critical infra across 11 countries. NOT a model - its distinctive parts are the crimes (abliterated/jailbroken models + no authorization). Report notes aligned commercial models REFUSED + asked for auth proof = validates our scoped/authorized approach. Nothing legit to add that we don't have.
- WEB3 pivot: good fit for "Claude does the actions" - contest auditing is local code-reasoning + Foundry PoC (no live target/geo/WAF/authorization). harness/web3/: solmap.py (regex Solidity mapper -> contracts/functions/risk-flags/invariants; heuristic, over-flags, leads only), foundry.py (forge build/test bridge, parses pass/fail; have_forge()), workspace.py (quarantined git clone into web3/contests/<name>; repo untrusted, only forge runs on it), consts.py (DeFi vuln checklist + SC report template).
- CLI: `web3 init|map|test|checklist|report`. map seeds hypotheses (source=solmap/invariant) into shared db -> contest shows on dashboard as a program. 87 tests pass.
- Workflow in WEB3.md. Gate unchanged: runnable forge PoC proves impact or no submission. Needs user to install Foundry (foundryup) + pick a contest (CodeHawks First Flights = beginner-friendly start). CHECK each contest's AI-submission rules.
- HTTP harness layer (scope/client/authz/injection/detectors) does NOT apply to web3; STATE layer (db/hypotheses/findings/report/dashboard) is reused.
- FOUNDRY INSTALLED 2026-11-18: forge/cast/anvil/chisel/solar v1.9.0 at /c/Users/kalik/.foundry/bin (sig-verified). PATH persisted in ~/.bashrc (git-bash) AND Windows user PATH (PowerShell). harness have_forge()=True. End-to-end verified: forge init + `web3 test` -> PASS parsed correctly. web3/contests/ gitignored (untrusted repos). READY - user just needs to pick a contest.
- DASHBOARD: consolidated to data/harness.db (arc+x merged). Relaunch: python -m harness dashboard. v2 UI (JSON API + client render, program tabs, agents/goals panels, investigation feed, status bars, findings-with-evidence). Old pre-rewrite dashboard process was stale on 8787 earlier - killed.

## REP-BUILDING TARGET 2026-11-19: WOLT (HackerOne) - programs/wolt.yaml  *** BEST REP FIT ***
- Food delivery (DoorDash-owned). Signal 1.0, Gold Standard Safe Harbor, 2h first response, 90%+ efficiency. LOADS FROM CANADA (verified - no geo-block). No AI/automation ban. Bounties "minimal" per user = fine, goal is SIGNAL.
- web2 authz/JWT/IDOR target = our harness (authz differ) + authflow.py (JWT). Scope notes MAP the boundaries:
  - ops.wolt.com: employee-only, "if you can show otherwise, very interesting" = find ANY regular-user access = bypass.
  - corporate/drive/merchant.wolt.com: regular-user JWT = "LIMITED" access -> test privesc beyond limited.
  - courier APIs: no courier accounts given, interacting without one = finding.
  - restaurant-api.wolt.com: users/orders/PRICES -> IDOR + business logic.
  - authentication.wolt.com: OAuth2/OIDC/JWT, grants cross-service access.
- Scope verified: in-scope hosts + *.wolt.com wildcard; out_of_scope blocks blog/press/links/gettest/atlassian + "do-not-POST" onboarding/lead endpoints + pipedrive/typeform. Mobile apps excluded (harness web/API only).
- Test entities PROVIDED: user_id 670fa3e9ead6e49d65cc3614, venue_id 670e7897e3c56dcc5b5a0989, test venue wolt.com/en/fin/helsinki/venue/test-...-sh0p. Open customer registration (H1 email alias). REQUIRED header X-HackerOne-Research: ghostshell (else bounty forfeit). Production -> gentle/targeted, no mass account creation, no POST to the 3rd-party endpoints.
- NEXT: register 2 customer accounts (H1 alias) -> `sessions` to build identities.wolt.yaml -> authz differ on restaurant-api + privesc checks on corporate/drive/merchant/ops + JWT tests via authflow on authentication.wolt.com.

## PLAYWRIGHT CAPTURE 2026-11-19: harness/pwbrowser.py ("you log in, harness grabs data")
- Playwright installed (pip + chromium ~150MB, verified launches headless). harness/pwbrowser.py: capture() opens HEADED chromium (user logs in - handles OTP/CAPTCHA/terms themselves; I never do), records HAR, user presses Enter in THEIR terminal to snapshot -> saves storage_state + HAR + harvests endpoints to db. storage_state_to_cookie_header / build_identities_from_states bridge captured session -> authz differ.
- CLI (run in USER's terminal, interactive): `pw capture <prog> <url> --label A` then `--label B`; `pw identities <prog> --domain wolt.com --owner A --others B --marker <id>` -> identities.<prog>.yaml.
- pw identities builds from the captured HARs via sessions.py (handles Cookie + Authorization/Bearer + CSRF - robust for JWT apps like Wolt), falls back to storage_state cookies.
- BOUNDARY (unchanged by any tooling): I cannot register accounts / solve CAPTCHA / handle OTP. User does one-time login; browser only reuses a session THEY established.
- Capture is HEADED (login needs to be seen); automated replay/testing after is headless. 91 tests pass.
- WOLT NEXT: user signs up 2 accounts -> `pw capture wolt https://wolt.com/en --label A` (in their terminal), repeat B -> `pw identities wolt --domain wolt.com --owner A --others B` -> `authz programs/wolt.yaml identities.wolt.yaml`. Then privesc checks on corporate/drive/merchant/ops + JWT via authflow on authentication.wolt.com.

## 4 FEATURES + KNOWLEDGE/SKILLS 2026-11-19 (97 tests pass)
- harness/subdomains.py: crt.sh passive subdomain discovery + scope filter + liveness. CLI `subdomains <prog> <domain> [--live]`. (Uses *.wolt.com wildcard.)
- harness/oob.py: OOBSession - blind-vuln payloads (ssrf/xxe/blind-xss/dns) w/ unique token correlation; pairs with interactsh-client/Burp (user runs collaborator). Built-in OAST server = future.
- harness/pocs.py: PoC scaffold library (idor/csrf/ssrf/jwt-none/foundry). CLI `poc <kind>`.
- harness/web3/slither.py: Slither (installed 0.11.6) static analysis -> hypotheses. CLI `web3 slither <contest> <repo>`.
- KNOWLEDGE BASE: knowledge/README.md (mining loop + note format), knowledge/patterns-2026-11.md (7 generalized patterns mined from Hacktivity: edge-cache session leak, cross-tenant IDOR, HTML-to-PDF SSRF/LFI, import/restore privesc, data-attr stored XSS, XFF rate-limit bypass, web3 RPC resource-exhaustion [Arc paid $10k for this]).
- HUNTING SKILLS (.claude/skills/): idor-hunting, ssrf-hunting, auth-jwt-hunting - loadable methodology tied to our tools. ONGOING: mine Hacktivity -> knowledge/ notes -> fold into skills. Distill PATTERNS not report text (copyright).
- Hacktivity = hackerone.com/hacktivity/overview?queryString=disclosed:true (user logged in). Auto-gen summaries = safe to generalize from.

## Next steps (pick up here)
1. DONE 2026-11-17: scope guard (harness/scope.py), guarded client (harness/client.py), SQLite store (harness/db.py), CLI (python -m harness check|fetch|status), tests (python -m pytest -q).
   DONE 2026-11-17: HAR import (harness/importer.py) + authz differ (harness/authz.py). CLI: import <prog> <har>, authz <prog> <identities.yaml> [--approve-writes]. 28 tests pass incl. end-to-end mock-IDOR detection. identities.example.yaml template; .gitignore protects *.har, identities.*.yaml, data/, real program files.
   Workflow: browse authorized app as test account A -> export HAR -> `import` loads in-scope endpoints -> fill identities.<prog>.yaml with A + B (+anon) own session headers -> `authz` replays, saves interesting diffs as hypotheses. Writes (POST/etc) skipped unless --approve-writes.
2. Build change monitor + two-account authz differ.
3. Pick an authorized program (needs a target decision).
4. Set up job-hunt tracker (resume base, tailoring, application log).
5. Set up one-command CTF / Foundry practice workspace.
6. Open question: current role/city for salary sanity-check.
