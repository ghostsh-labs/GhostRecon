# Base Everest — Rust audit learnings (2026-11-20)

Learning-focused dive into the Rust node (base-reth-node / base-consensus / proof). Scope reminder:
execution/consensus/state-root bugs = Blockchain/DLT impacts (in scope); **zkVM soundness is OOS**;
`crates/common/evm2` is OOS (not the Everest executor — the executor is `crates/common/evm`).

## Repo orientation (how to navigate)
- Docs are READMEs next to code (Base convention). Read the crate README first — it's the spec.
- crates/: batcher, builder, common, consensus, execution, infra, proof, utilities.
- Everest headline feature = **EIP-8430 "Base Transactions"** (tx type 0x79) + **gas-limit billing**.
  Dedicated crates: common/base-tx (engine-neutral primitives), execution/base-tx (revm validation),
  execution/base-tx-rpc, execution/payer-rpc, execution/txpool, execution/payload.

## Base Transactions (EIP-8430) — the model
- Account-abstraction-ish tx: a **sender** + optional **payer** (sponsored payments), **2D nonces**
  (protocol nonce key 0 = account nonce; other keys via ERC-7201 nonce manager; "nonce-free" replay mode),
  **7702-style delegation** (one account change, sets/clears delegation indicator, never real code),
  and multiple **calls** grouped in **phases**.
- Validation pipeline (execution/base-tx): auth (secp256k1 sender/payer) -> delegation -> 2D nonce ->
  gas/fees. Auth reads no state; K1_AUTHENTICATOR||r||s||v for named sender/payer, bare 65-byte for EOA.
- Intrinsic gas = AA_BASE_COST(12000) + payload(EIP-2028) [EIP-7623 floor] + nonce_key + value_transfer
  + account_changes + sender_auth(5100) + first_call(2600) + sender_access + payer_auth(5100).
- **gas-limit billing (Everest, NEW): settles the WHOLE reservation gas_limit+payer_auth_cost, NO REFUND.**

## *** KEY LESSON: fee validation is THREE layers; only one is consensus-critical ***
1. Pure accounting — execution/base-tx/src/fee.rs (FeeCheck). Stateless math. VERIFIED CLEAN:
   - effective_gas_price = min(max_fee, base_fee+tip) [saturating]; validate_fees (tip<=max_fee,
     max_fee>=base_fee); max_fee_charge=(gas_limit+payer_auth)*fee [saturating]; validate_balance;
     validate_gas_and_tip: self-pay -> one balance covers prepay+tip; sponsored -> payer>=prepay AND
     sender>=tip (separate balances). All saturating -> overflow fails SAFE (over-charges, reverts).
2. Pool/builder affordability — execution/payload/src/affordability.rs. BEST-EFFORT heuristic:
   - prepay() uses EFFECTIVE gas price (not max_fee) + L1 data cost + operator fee.
   - unaffordable_tip(): reads payer/sender balances from db; payer==sender -> one balance.
   - **FAIL-OPEN: a db.basic() read error returns "affordable" (don't drop)** — deliberate; low impact
     because it only affects builder inclusion priority, not the real debit. KI-37/49 live at this layer.
   - caller derives payer_is_sender = (payer==sender) CORRECTLY -> my "mislabel double-count" lead ruled out.
3. **Authoritative execution debit — crates/common/evm/src/handler.rs (+ precompiles).** THE consensus-
   critical layer: the actual balance debit, gas settlement (no-refund), and coinbase-tip payment happen
   here. A mis-debit / underpayment / refund bug here = Critical (fund loss / fee bypass). NOT YET READ.

RULE OF THUMB: a gap in layer 1/2 is Low/griefing (KI territory); only a layer-3 (handler/execution)
mismatch is Critical. Aim audit effort at handler.rs, and cross-check it against fee.rs (they must agree).

## handler.rs (common/evm/src/handler.rs) read — gas-limit billing mechanism + tip model
- validate_against_state_and_deduct_caller @121: pre-charge. Deposit path skips max-fee, mint-then-spend
  (saturating). Normal path: validate nonce/code, checked_sub(additional_cost) [L1 etc.], then
  calculate_caller_fee. Charges tx.caller().
- post_execution @278: **gas-limit billing** @314-321 — under BaseFeature::GasLimitBilling + fee-charge
  on + non-deposit: `gas.spend_all(); gas.set_refund(0)`. ONE place makes everything downstream
  (result gas, EIP-7623 floor, reimburse_caller, operator-fee refund, reward_beneficiary) observe
  gas_used==gas_limit => no refund, full-reservation billing. Deposits keep metered gas; sim keeps it too.
- reimburse_caller @246: unused-gas refund (==0 after spend_all) + operator_fee_refund. refund @263 =
  revm default. These are post-spend_all so they net ~0 under gas-limit billing. Looks consistent.
- reward_beneficiary @331: pays coinbase (mainnet.reward_beneficiary = EIP-1559 priority portion) +
  base_fee_vault (basefee*gas_used) + operator_fee_vault. Uses gas().used() (==gas_limit under billing).
  **Does NOT pay the Base-tx "declared coinbase tip".**
- INSIGHT: the **declared coinbase tip is an ordinary phase-0 CALL to the SequencerFeeVault** inside the
  Base tx's own call list (executes in SENDER context, uses call gas) — that's why validate_gas_and_tip
  makes the SENDER cover it, and why a phase-0 revert/OOG keeps the gas but drops the tip (KI-37, ack Low).

## NEXT THREAD (precise) — KI-37 Medium+ variant hunt
Locate how the phase-0 tip call is identified/validated vs the `tip` passed to validate_gas_and_tip
(search base tx consensus type + execution/base-tx/src/validate.rs + builder leadership.rs for the fee
vault / declared-tip extraction). Hunt for a variant beyond KI-37's acknowledged Low:
- does the DECLARED tip (validated, sender must cover) always equal the tip actually TRANSFERRED by the
  phase-0 call? If an attacker can declare a tip the sender covers but have the call transfer LESS (or to
  a different recipient), or have it paid from the PAYER not sender, that's a mismatch.
- double-pay: can both mainnet.reward_beneficiary (priority fee from pre-charge) AND the phase-0 call pay
  a tip to coinbase (payer overcharged / coinbase double-paid)? Check whether Base txs set
  max_priority_fee=0 so reward_beneficiary's priority portion is 0 and only the phase-0 call tips.
- context: confirm phase-0 executes with sender (not payer) as the value source.
Still honest: KI-37 stakes the obvious case; a Medium+ needs one of the above to actually hold.

## Coinbase tip hunt (#1-3) RESOLVED — all tight, no Medium+
CoinbaseTip::decode (common/consensus/.../base_tx/coinbase_tip.rs): the declared tip is a phase-0 call
that is EXACTLY one call: non-zero value -> SEQUENCER_FEE_VAULT, empty calldata; the value IS the tip.
- #1 declared==transferred: it's literally the executed call's value. Same call. Tight.
- #3 context: "protocol dispatches each call from the sender and moves call.value" -> sender pays. Tight.
- #2 double-pay: phase-0 vault tip (from sender) vs EIP-1559 priority fee (payer pre-charge) are distinct
  legitimate fees, not the same tip twice. Tight.
Every edge collapses to "tip declared but call reverts -> tip unpaid, no fund loss" = KI-37 ack-Low. Clean.

## Nonce-free REPLAY system AUDITED — sound (great learning: expiry-bounded ring + eviction guard)
Path: execution/base-tx validate.rs (check) -> common/evm/base_tx.rs:1049 record
(check_and_mark_expiring_nonce(replay_id, valid_before, now_ms)) -> common/precompiles/nonce/storage.rs.
- Replay entry expiry = valid_before (exactly covers the tx validity window). Validity window bounded to
  (now, now+NONCE_FREE_EXPIRY_WINDOW] (step 1). So no window where tx is valid but entry expired.
- Replay set = a RING BUFFER (expiring_nonce_ring + ptr). CLASSIC eviction-replay risk — BUT step 4
  (@259-263) reverts ExpiringNonceSetFull if the slot it would reclaim is still UNEXPIRED. So an
  unexpired replay entry is NEVER evicted -> no replay via ring wrap. Atomic checkpoint around the group.
- Residual: ring-full-under-flood -> new nonce-free txs revert (DoS of the nonce-free subset only;
  protocol-nonce/2D-channel txs unaffected). VOLUME-based => scope says "degradation by volume alone"
  is OOS. Not eligible.
LESSON: the correct on-chain replay-set pattern = (a) entry expiry >= the item's own validity bound,
(b) validity bound capped by a max window, (c) bounded ring sized for max throughput over that window,
(d) eviction guarded to only reclaim EXPIRED slots. Base does all four. Reusable audit checklist.

## Delegation (7702) validation AUDITED — sound (leans on EIP-3541)
execution/base-tx/src/delegation.rs. Invariant "delegation never replaces deployed contract code":
can_replace_code(code) = code.is_empty() || code.starts_with(0xEF0100). KEY: EIP-3541 bans deploying
any 0xEF-prefixed code EVM-wide, so the prefix branch can ONLY match a genuine 7702 indicator, never
real contract bytecode. => a delegation can't hijack a contract. check() reads original_bytes (the
indicator for a delegated acct, the real code for a contract). Elegant: the guarantee rests on an
EVM-wide invariant, not a local length check. Only break = some Base path writing 0xEF-code past 3541
(a separate bug). Clean.

## B20 token precompile transfer/allowance AUDITED — sound
common/precompiles/src/b20_asset/logic/v3.rs (2590 lines; v3 = Denim, enforces TRANSFER_EXECUTOR_POLICY).
transfer_from @275: pause check -> validate to (excl zero/self) + from (non-zero) -> allowance check
(is_infinite=allowance==MAX; if !infinite && allowance<amount -> InsufficientAllowance) -> transfer_inner
(policy unless privileged) -> if !infinite set_allowance(allowance-amount). Textbook ERC20: check-before,
decrement-after (no underflow), infinite skips decrement, privileged skips only POLICY not allowance.
Native precompile => atomic, no reentrancy. approve @316 standard (zero-addr guards). v3 executor policy
only ADDS a restriction. Clean. (KI-14..17 are the acknowledged B20 limitations; nothing new here.)

## FINAL STATUS (Base Everest, full audit effort) — 2026-11-20
Audited to real depth across BOTH languages: entire in-scope Solidity (proof system, nitro crypto,
deployments, cross-layer seam) + the core Rust execution (Base-tx fee engine, coinbase tip, nonce-free
replay, 7702 delegation, B20 transfer/allowance). ~30 hypotheses ruled out on concrete grounds; every
one of them explicitly guarded in-code. NO eligible finding. This is a complete, honest result on an
exceptionally hardened, twice-audited + post-audit-fixed target. Remaining eligible = base-consensus
derivation/state-root (huge/specialist) + deeper B20 roles/mint/policy (mostly trusted-role per KIs).
DURABLE WINS: (1) the harness (8 web3 tools + post-audit-diff + cross-layer methodology), (2) deep,
transferable knowledge of OP-stack/Base proof systems, AA fee models, replay sets, 7702, X.509/CBOR
attestation. Best next move: deploy the harness on a fresh, pre-audit contest where a first finding is
reachable.

## STATUS after Rust fee+nonce deep-dive
Rust audited to depth: Base-tx fee engine (fee.rs/affordability.rs/handler.rs — gas-limit billing),
coinbase tip (phase-0 call), nonce-free replay (ring). All SOUND or acknowledged-Low/OOS. The Rust is
as hardened as the Solidity. Genuinely-unexplored eligible surfaces remain but are large/specialist:
delegation (7702) validation (DelegationEffect — "never replaces deployed code"), the B20 token Rust
precompiles (unauth mint/transfer — KI-14..17 cluster), and base-consensus derivation/state-root.
EV remains low; this is learning-mode. Durable win = the deep Base AA/fee/nonce knowledge + the harness.

## Leads ruled out this dive
- validate_gas_and_tip double-count (payer==sender but flag=false): caller sets flag=payer==sender. No.
- affordability fail-open on db error: pool-only, low impact, deliberate. No.

## NEXT (consensus-critical, in scope)
Read crates/common/evm/src/handler.rs: Base-tx fee settlement — does the executed debit match fee.rs's
prepay (gas_limit*effective_price + l1 + operator), is the no-refund gas-limit-billing applied exactly
once, is the coinbase tip paid from the SENDER (sponsored) vs payer correctly, and can a call-phase
revert leave the tip unpaid while gas is kept (KI-37 is the acknowledged Low version — look for a
Medium+ variant: e.g. payer debited but tip double-paid, or sender/payer balance confusion at execution).
Also: nonce-free replay (NonceValidator, KI-10) and the 2D nonce manager SSTORE accounting.
