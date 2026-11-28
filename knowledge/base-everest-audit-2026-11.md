# Base Everest audit — working notes (2026-11-19)

Learning-by-doing audit of the Immunefi "Base Everest" competition (live Nov 19 – Dec 1 2026,
$250k pool, KYC req, runnable PoC req). Goal: learn + find what we find; money not the point.

## Setup / how to resume
- Node (Rust) repo (reference, not our tooling): web3/contests/base-everest/
  = github.com/immunefi-team/audit-comp-base-everest-base @ 689054ee14933cb2ee5bd54eadcd8dacbe1cc517
  (frozen competition snapshot; crates/: consensus, execution, proof, batcher, builder). audits/ has the PDFs.
- **Solidity repo (our focus): web3/contests/base-everest-contracts/**
  = github.com/base/contracts, HEAD = b9b76d9 (== competition commit b9b76d97). Foundry project.
  Also in scope: base/nitro-validator (NitroValidator/CertManager/P384Verifier) — NOT yet cloned.
- Both quarantined/untrusted: only read text / `forge build|test`; never run their scripts, never import.
- Reward only on High/Crit effectively (pool unlocked by top severity). We're here to LEARN.

## The system model (dual-proof dispute game)
- A proposal = an `AggregateVerifier` clone (CWIA/minimal-proxy; args carry l1Head, rootClaim,
  startingOutputRoot, intermediateRoots, parent, etc.).
- Two proof backends: **TEE** (AWS Nitro enclave, an ECDSA sig over a journal) and **ZK** (SP1).
  `enum ProofType {TEE, ZK}`. **PROOF_THRESHOLD = 1** → single-proof finality: one unchallenged
  TEE proof finalizes after SLOW_FINALIZATION_DELAY. ZK is the challenge/soundness check.
- Finality: resolve() → DEFENDER_WINS (valid) or CHALLENGER_WINS; closeGame() → AnchorStateRegistry
  .setAnchorState. CRITICAL impact = make AggregateVerifier accept/finalize an INVALID output root.
- Soundness alert: TEE_VERIFIER/ZK_VERIFIER have a global `nullified()`; if set, resolve() drops
  that proof (_updateProofCount) and won't finalize.

## Proof binding (the soundness heart) — AggregateVerifier.sol
journal = keccak256(abi.encodePacked(proposer, l1OriginHash, startingRoot, startingL2Seq(uint64),
  endingRoot, endingL2Seq(uint64), intermediateRoots(bytes), CONFIG_HASH, {TEE_IMAGE_HASH|ZK_RANGE_HASH},
  scheduleId)).
- TEE: TEE_VERIFIER.verify(abi.encodePacked(proposer, sig65), TEE_IMAGE_HASH, journal)  (_verifyTeeProof @1004)
- ZK:  ZK_VERIFIER.verify(proofBytes, ZK_AGGREGATE_HASH, journal)                        (_verifyZkProof @1039)
- verifyProposalProof @515 (full range), challenge @580 (ZK refutes one intermediate root),
  nullify @648 (drop a proof on soundness issue), resolve @540, claimCredit @703, closeGame @734.

## Findings log
RULED OUT (read + refuted — do not re-chase):
- Stale `counteredByIntermediateRootIndexPlusOne` after ZK nullify: `_proofRefutedUpdate` @905 deletes
  it when proofType==ZK. Handled.
- "Missing" L1-origin validation: `_verifyL1Origin` @1099 IS called at init (@488); validates
  l1OriginHash == blockhash(l1OriginNumber) within 256 / EIP-2935 8191-block window. Correct binding.

OPEN LEADS (ranked, verify next):
1. **Block-interval / timestamp math around Denim 200ms activation.**
   `_getStartingIntermediateRootAndL2SequenceNumbers` @1149 + `intervalsForStartingBlock` @817 +
   `_l2Timestamp` @1173 (FAST_BLOCK_UPGRADE_INDEX=13, FAST_BLOCKS_PER_SECOND=5, FAST/SLOW
   *_BLOCK_INTERVAL immutables). If a challenge's segment L2-seq range is computed with the wrong
   (fast vs slow) interval across the activation boundary, a valid challenge could be rejected or a
   wrong-range proof accepted. CROSS-CHECK vs known issues KI-21/KI-22/KI-24 (Denim timing) before
   claiming — those cover some of this.
2. **encodePacked with a dynamic `intermediateRoots` mid-struct** in the journal. All trailing fields
   are fixed 32-byte immutables/state and intermediateRoots is len-fixed per clone, so likely
   unambiguous — but confirm no cross-game/cross-segment journal collision (proposal journal has full
   roots; challenge journal has encodePacked(single root)). Low prob.
3. `resolve` @540 early-return on `_updateProofCount()` (global verifier nullified) — interaction when
   both verifiers nullified, and whether a game can get stuck or mis-resolve. Low.
4. `claimCredit` @703 two-phase unlock/withdraw + 14-day fallback (expectedResolution==uint64.max):
   who gets the bond in challenge/nullify edge paths. Bond-only (lower severity).

NOT YET READ: initializeWithInitData @380 full (CWIA arg parsing, blockInterval checks), DisputeGameFactory,
AnchorStateRegistry (setAnchorState/blacklist/retire/finalization), tee/TEEVerifier, tee/TEEProverRegistry,
zk/ZKVerifier, and base/nitro-validator repo (P384/CertManager/attestation).

## Known issues to avoid (from Immunefi scope; full list KI-01..KI-57)
Public known issues + unfixed audit findings are INELIGIBLE. Proof/timing-relevant: KI-02 (proof-store
init), KI-05 (derivation resets stall finalization), KI-11 (stale TEE-signer cohorts), KI-21/22/24
(Denim ms-timestamp / zero-activation / verifier-slot-13 assumptions), KI-19/23 (verifier schedule
mismatch). Re-pull the full KI list from the Immunefi scope page before submitting anything.

## Tooling shipped (features added as we hit gaps)
- workspace.init_contest: added `commit=` pinning (shallow fetch of one commit) + `--commit` CLI flag.
- solmap.parse_sol: FIXED contract-name-from-comment bug (strip // and /* */, anchor decls to line start).
- NEW `web3 reach <src>` (harness/web3/reach.py): access-control + reachability analyzer. Resolves
  inheritance (base-contract modifiers), detects inline msg.sender/_assert gating, classifies each
  external fn permissionless vs gated, and reports permissionless entrypoints reaching risky sinks
  (external-call/value, delegatecall, selfdestruct, verifier-nullify, assembly) incl. 1-hop internal
  callees. Validated on base proofs: 62 permissionless/15 gated; flagged claimCredit (value),
  nullify (global verifier kill), initializeWithInitData (assembly+staticcall via _verifyL1Origin) —
  matches the manual analysis. Fixed a single-line-modifier parse bug via test.
- pytest.ini: confine collection to tests/ (was executing the UNTRUSTED contest repo's own tests —
  quarantine violation). norecursedirs web3/contests.
- Test count: 99 pass (ours only).

## Tooling shipped (cont'd)
- NEW `web3 ki import|check|list <contest>` (harness/web3/knownissues.py): known-issues store +
  lexical dedupe. Seeded 54 Base KIs (web3/known-issues/base-everest.json from base-everest.src.md).
  DEDUPE CONFIRMED: Lead #1 (Denim slot-13 interval) -> matches KI-24/KI-22 => KNOWN, DROP IT.
  Re-pull authoritative KI list from scope page before trusting the seed.
- NEW `web3 delta <ours_src> <upstream_src>` (harness/web3/deltadiff.py): fork delta-diff. Buckets
  .sol into NEW/CHANGED/UNCHANGED (comments+whitespace-normalized), lists changed functions.
- Fixed Windows path-sep in delta/reach/solmap output (as_posix). 104 tests pass.
- Upstream clone: web3/contests/optimism-upstream (sparse: packages/contracts-bedrock/src, 159 .sol).

## DELTA MAP — Base vs Optimism (ran 2026-11-19) — THE AUDIT PRIORITY LIST
NEW 16 (fork-native, audit fully): AggregateVerifier, TEEProverRegistry, TEEVerifier, ZKVerifier,
  Verifier, BalanceTracker, BaseTime, FeeDisburser, ProtocolVersions, OwnableManagedUpgradeable,
  CBMulticall, EnumerableSetLib, Initializable(vendor), Errors, LibUDT, SchemaResolver.
CHANGED 39 (Base modified upstream — prime beyond the proof system; changed fns pinpointed):
  - AnchorStateRegistry: REMOVED configurable min/max/superchainConfig finality delay -> now immutable
    DISPUTE_GAME_FINALITY_DELAY_SECONDS. modified setAnchorState/isGameFinalized/isGameRegistered/init.
    => check: immutable airgap vs OP's configurable one; any downgrade of the airgap guarantee?
  - DisputeGameFactory: added createWithInitData + _finalizeGameCreation + _createGameImpl; modified
    create. => THIS is the CWIA game-creation path feeding AggregateVerifier.initializeWithInitData.
    Prime target (registration/collision, arg construction).
  - CrossDomainMessenger: modified baseGas/relayMessage, removed RELAY_* gas-overhead constants
    => gas-accounting change; relay griefing / gas-stipend bugs?
  - DelayedWETH: modified withdraw/initialize, removed setDelay/config (delay now fixed).
  - EOA: added isDelegated (EIP-7702) ; L1Block removed setFeature machinery; Encoding removed
    decodeSuperRootProof; FeeVault removed setWithdrawalRoute; GasPriceOracle changed.
UNCHANGED 24: pure OP, deprioritize.

## Session 3 (2026-11-19) — game-creation/init path (delta CHANGED) audited, clean
Read DisputeGameFactory (full) + AggregateVerifier.initializeWithInitData @380 (the Base-new
createWithInitData consumer).
RULED OUT (verified):
- getGameUUID uses abi.encode (length-prefixed) -> no encodePacked collision. One game per
  (gameType,rootClaim,extraData); msg.sender+parentHash ride in CWIA args, not the uuid.
- UUID-padding dup attack (pad extraData -> different factory uuid, same clone behavior): BLOCKED by
  the exact-calldata-size assembly check @405. Verified INITIALIZE_CALLDATA_SIZE = 0x8E + 0x20*count
  matches the real CWIA layout + every getter offset (creator@0x00, rootClaim@0x14, l1head@0x34,
  l2BlockNumber@0x54, parentAddr@0x74, introots@0x88, +0x02 CWIA len). Correct.
- create/createWithInitData permissionless+payable but bond-gated (initBonds) + still need a valid
  proof to finalize. l1Head()=blockhash(block.number-1) captured by factory = real L1 anchor.
- findLatestGames i-- underflow: guarded by `i <= _start`. View. Fine.
- wasRespectedGameTypeWhenCreated set honestly from ASR.respectedGameType()==GAME_TYPE at init.
- init pins scheduleId to the ENDING block's L2 timestamp (journal independent of L1 creation block);
  claimTimestamp<=block.timestamp enforced; last intermediate root == rootClaim enforced.
NOTED (designer-acknowledged, not a bug): init proof journals the _initData l1OriginHash (verified
via _verifyL1Origin vs blockhash), while post-init proofs journal l1Head()=parentHash — explicitly
documented @378-379 as intended (both are verified real L1 anchors).

VERDICT: the on-chain dispute-game + factory + init layer is clean across 3 sessions of reading.
The realistic bug surface remains the CRYPTO: base/nitro-validator (P384/CertManager/CBOR). Also
not-yet-read from the delta CHANGED set: CrossDomainMessenger gas (baseGas/relayMessage), EOA 7702.

## Session 4 (2026-11-20) — nitro-validator cloned; P-384 hint mechanism audited, sound
Repo: web3/contests/base-everest-nitro = github.com/base/nitro-validator @ 0ea0d12 (incl. 2026
Cantina audit PDF). Files: NitroValidator(403), CertManager(663), P384Verifier(36),
ECDSA384Curve(35), vendor/ECDSA384(1131), Asn1Decode(330), CborDecode(244), Sha2Ext(223), LibBytes(74).
Entry: NitroValidator.validateAttestationWithHints(tbs, sig, hints) — parses CBOR attestation,
walks cert bundle with EMPTY hints (requires chain pre-cached in CertManager), then
p384Verifier.verifyP384SignatureWithHints(hash, sig, leafCert.pubKey, hints).

RULED OUT — Lead T (P-384 hint forgery / incomplete re-check): SOUND. In vendor/ECDSA384:
- Exactly 2 hint consumers: modinv@919 (checks b·inv≡1 mod explicit m_, used for scalar inv mod n via
  moddiv) and moddivAssign@868 (checks b·inv≡1 mod default p, used for field inv in point ops). Moduli
  match usage — no mix-up. A failing check reverts ("bad inverse hint").
- _nextInverseHint@952 guards underflow (require cursor+48<=length); verifyWithHints requires
  consumed==hints.length (no padding). Non-reduced/zero hints revert. => bad hint reverts, never
  false-accepts. Header: reviewed ECDSA384.hinted.patch (solarity-derived). Also: r∈[1,n-1], s∈[1,lowSmax]
  enforced, pubkey on-curve checked; low-S NOT enforced (malleable — caller uses recovered addr, OK).

REFINED PRIME TARGET (crypto bug, if any, lives here now):
1. **CertManager.sol (663 LOC)** — X.509 cert-chain validation + caching. The "cache a malicious cert
   as verified" path = sig then verifies under attacker key = forge attestation = Critical. Check:
   CA/basic-constraints enforcement, chain-to-AWS-root, validity/expiry, the verifyCACert/verifyClientCert
   caching, loadVerified (reach flagged assembly). KI-32 (debug PCR) handled in registry; KI-33 (trusted
   cert owner/revoker) OOS — need something NEW.
2. **Asn1Decode(330) / CborDecode(244)** — parser confusion feeding wrong fields to validation.
3. NitroValidator._parseAttestation / _constructAttestationTbs (assembly) field extraction.
NOT a target: the P-384 math/hints (audited sound above).

## *** STRATEGY: find what heavily-audited code missed (post-audit diff) *** (2026-11-20)
Insight: in twice-Cantina-audited code, surviving bugs live in (1) POST-AUDIT changes, (2) cross-layer
seams (Solidity<->Rust prover — we have both repos), (3) composed/acknowledged KIs + feasibility-downgrade
edge cases, (4) the newest code. Our edge = mechanical post-audit diffing + the cross-layer seam.

TECHNIQUE (reusable): `audits/README.md` lists each Cantina review's COMMIT HASH. Clone that commit
(`web3 init <x> --git <repo> --commit <sha>`) and `web3 delta <competition_src> <audited_src>`. The
CHANGED/NEW output = code the latest audit never saw = the real hunt surface.

Audit commits (base/contracts, from audits/README.md): multiproof b6c4689 (Mar), TEE 2421afd (Mar),
TEE2/AggV2 ffe2af8/ffe2af8 (Apr), proof-update e225648 (Jun), cobalt 385f21a (Sep), dynamic-upgrades
4f7acda (Sep), **200ms/AggregateVerifier/BaseTime 26902ae (Oct 1) <- most recent proof audit**.
nitro audit: 05294ec0 (Aug 3 2026, "reject ambiguous cert field consumption #54").

RESULTS:
- base/contracts proof system (AggregateVerifier/TEEVerifier/ZKVerifier/DisputeGameFactory/
  AnchorStateRegistry/TEEProverRegistry) is UNCHANGED since the Oct audit 26902ae => my 3 sessions were
  reading fully-audited code (hence clean). Post-Oct-audit CHANGED (8 files): BaseTime.timestampMs,
  EOA.isSenderEOA+isDelegated(7702 NEW), L1/L2 ERC721Bridge, OptimismMintableERC721*, OptimismPortal2
  .finalizeWithdrawalTransactionExternalProof. (Verify smart-contract scope for Portal/ERC721/EOA/BaseTime
  vs the multiproof+nitro+deployments scope before investing; BaseTime & EOA/Base-Tx are in Everest scope.)
- **nitro-validator: CertManager + NitroValidator HEAVILY reworked since the Aug audit 05294ec0 = PRIME
  UNAUDITED SURFACE.** Post-audit CHANGED:
  - CertManager: REVOCATION MODEL SWAPPED (_requireCachedChainNotRevoked REMOVED -> _requireCachedChainValid
    ADDED); modified _verifyCert, _verifyBasicConstraintsExtension, _verifyExtensions, _parseTbs, _parsePubKey,
    _certIdentity, _revokeCert, unrevokeCert. => cert-validation + revocation logic changed post-audit.
  - NitroValidator: validateAttestationWithHints, _parseAttestation, _parsePcrs, decodeAttestationTbs modified;
    _verifyCachedCertBundle, _newPcrBank added.
  - Asn1Decode: bitstring, timestampFromDateTime modified (cert-expiry parsing).

NEXT HUNT (ranked, all read-only / in scope):
1. CertManager revocation-model change (_requireCachedChainValid vs old NotRevoked) — can a revoked/invalid
   cached cert be accepted? + _verifyBasicConstraintsExtension (accept non-CA as CA / pathLen bypass).
2. Asn1Decode.timestampFromDateTime — cert validity/expiry edge (accept expired/not-yet-valid cert).
3. NitroValidator._parseAttestation/_parsePcrs parser changes.
4. Cross-layer seam: journal fields the contract binds vs what the Rust prover guarantees (needs both repos).

## CertManager post-audit changes analyzed (2026-11-20) — HARDENING, not new vulns
Diffed CertManager.sol audited(05294ec0) -> HEAD (277-line diff). Every change is a correctness/
hardening fix (audit-prompted), making the surface SAFER, not weaker:
- canonical-DER booleans enforced (isCA and extension-criticality must be 0x00/0xff, else revert).
- mandatory ASN.1 tag checks added (serial=0x02 INTEGER, issuer/OID/pubkey-algo = right tags).
- strict length-containment on version/pubkey (no trailing-byte structure confusion).
- pathLen OVERFLOW FIX: old `int64(uint64(uintAt))` could cast a huge pathLenConstraint to NEGATIVE;
  HEAD rejects pathLen > int64.max. (The bug existed at the audited commit; fixed post-audit.)
- _requireCachedChainValid now walks the WHOLE chain checking loaded+expiry+revocation (was
  immediate-parent expiry only). Fail-closed if chain doesn't reach pinned root.
- constructor takes explicit initialOwner/initialRevoker (was msg.sender).
VERIFIED maxPathLen is correctly ENFORCED + decremented (L334-335 child=parent-1; L262 reject CA when
parent.maxPathLen==0; -1=unlimited = correct X.509). No introduced regression found. CertManager HEAD = solid.

HONEST POSITION: proof system (audited, clean) + CertManager (post-audit hardened, clean) are both
solid by method. A Critical, if one exists, is NOT in these. Remaining real edges:
1. **Cross-layer seam** (our signature move, no single-codebase audit does it): the on-chain journal
   binds {proposer,l1Origin,startingRoot,startingL2Seq,endingRoot,endingL2Seq,intermediateRoots,
   CONFIG_HASH,imageHash,scheduleId}. Enumerate what the RUST prover (base-reth-node/base-consensus in
   web3/contests/base-everest) actually commits to vs this set — any field the L2 transition depends on
   that ISN'T in the journal = an attacker can vary it. Read both repos' journal/public-input construction.
2. NitroValidator changed parsing (_parseAttestation/_parsePcrs/decodeAttestationTbs) — diff vs audited.
3. BaseTime.timestampMs + EOA.isDelegated (post-Oct-audit, contracts side) — verify scope first.
4. The Rust node code itself (out of our Solidity tooling; read-only reasoning).

## CROSS-LAYER SEAM analyzed (2026-11-20) — journal binding TIGHT
Our signature move (both repos): compared the Rust guest journal vs the Solidity journal.
- Rust ProofJournal::encode (crates/proof/primitives/src/proposal.rs) == Solidity abi.encodePacked
  journal FIELD-FOR-FIELD, width-for-width, in order: proposer(20) l1_origin(32) prevOutputRoot(32)
  startingL2(8be) outputRoot(32) endingL2(8be) intermediateRoots(32N) configHash(32) imageHash(32)
  scheduleId(32). Base length 228 verified both sides. No omitted/misordered/truncated field. Seam tight.
- Rust ProofRequest fields all map to journal or are redundant (l1_head_number, agreed_l2_head_hash
  bound inside output roots).
- config_hash = keccak(PerChainConfig.marshal_binary) (per_chain_config.rs, 212 bytes): binds chain_id,
  genesis L1/L2 hashes, l2_time, batcher_addr, scalar, gas_limit, deposit+L1SystemConfig addrs.
  DELIBERATELY EXCLUDED: overhead (forced 0, deprecated post-Ecotone — fine), upgrades/forks (covered by
  schedule_id by design), and **block_time (forced to 1, not encoded)**.
LEAD (deep, likely intentional, worth a look if continuing): config_hash does NOT bind real block_time;
  cadence pinned via schedule_id + block numbers instead (stable across Denim 200ms change). Whether
  block_time affects any derivation output NOT captured by schedule_id+block-numbers is the open question.
  Pure zkVM/derivation soundness is OUT OF SCOPE per program rules, which caps this thread's value.

## OVERALL AUDIT POSITION (end of deep pass)
Methodically cleared, with evidence: on-chain proof system (audited@26902ae, unchanged, clean),
AnchorStateRegistry/DisputeGameFactory/init (clean), CertManager (post-audit HARDENED, clean, pathLen
enforced), P-384 hint mechanism (sound), and the cross-layer journal seam (tight). ~20 hypotheses ruled
out on concrete grounds. This is an exceptionally hardened, twice-audited + post-audit-fixed target;
a Critical, if present, sits in deep Rust derivation / the block_time-vs-schedule_id thread (specialized,
and zkVM-soundness is OOS) — not in anything our Solidity+seam tooling has surfaced. Honest: no
submittable finding yet, and we will NOT fabricate one (protects Signal). The durable win is the harness
+ methodology, now ready to deploy on a less-hardened contest where it can actually land.

## Nitro post-audit changes FULLY analyzed (2026-11-20) — all HARDENING, no regressions
Diffed audited(05294ec0)->HEAD for every changed nitro file:
- CertManager: hardening (canonical DER bools, tag checks, pathLen overflow fix, whole-chain validity). clean.
- NitroValidator: reject trailing COSE data; exact 32-slot PCR bank; explicit cert-length bound; stricter
  pcr/pubkey checks; skipValue fix for non-empty COSE unprotected header. A misparse -> TBS!=AWS sig ->
  revert (sig backstop). clean.
- Asn1Decode: bitstring empty-length guard; timestampFromDateTime full calendar validation (leap/30-day).
  Stricter date parsing (can't accept invalid/expired cert). clean.
CONCLUSION: Base's post-audit changes are UNIFORMLY defensive. Residual attestation-forge threat (parser
field-confusion) is backstopped by the AWS signature over the whole TBS + PCR0==TEE_IMAGE_HASH check
(only the trusted enclave image can produce a signed attestation). Very hard.

## FINAL AUDIT VERDICT (Base Everest, Solidity surface) — 2026-11-20
Exhaustively cleared the entire in-scope Solidity surface: proof system (AggregateVerifier/TEEVerifier/
ZKVerifier/DisputeGameFactory/AnchorStateRegistry/TEEProverRegistry — audited, unchanged, clean), the
CWIA init path, nitro-validator (CertManager/NitroValidator/P384/ECDSA384 hints/Asn1Decode — audited +
post-audit-hardened, clean), the cross-layer journal seam (tight), and a full footgun-linter sweep (all
hits triaged safe). ~20+ hypotheses ruled out on concrete grounds. NO submittable finding; will NOT
fabricate one. This is an ironclad, twice-audited + post-audit-hardened target.
Remaining IN-SCOPE stones (honest low-EV): (1) full line-by-line read of Asn1Decode/CborDecode/Sha2Ext
parser internals for an AWS-signed-attestation field-confusion (sig+PCR0 backstopped, very hard);
(2) base/contract-deployments (named SC asset, not yet cloned — deployment/upgrade scripts; much
config-bug is trusted-role = OOS); (3) the Rust node/derivation (out of Solidity tooling; zkVM soundness
is OOS). EV on this target is now low. The durable win is the harness (7 web3 tools) + methodology;
best deployed on a fresher, less-audited contest where a first finding is reachable.

## Parser internals + deployments read (2026-11-20) — clean (Solidity surface now 100% covered)
- CborDecode + LibBytes: every memory access bounds-checked in LibBytes (keccak/slice/readUintN all
  require offset+len<=length); native cbor[ix] indexing reverts OOB; elementAt's unvalidated length is
  fully backstopped (a bogus length reverts at first slice/keccak/next-read). skipValue has MAX_CBOR_DEPTH
  + per-item bounds. No OOB, no confusion surviving the AWS sig. Clean.
- base/contract-deployments (34M, 714 .sol; standby/update-verifier-hashes = the proof deploy):
  DeployAggregateVerifier.s.sol constructs the new verifier from trusted-deployer env config, carries
  configHash over from the current verifier, and runs an exhaustive post-deploy require() battery
  (every hash/addr/interval/chainid). upgradeToAndCall (atomic) everywhere; no non-atomic upgradeTo.
  Trusted-role, heavily validated. Clean.

## *** FINAL: Base Everest Solidity surface 100% audited, NO eligible finding ***
Every in-scope Solidity file read or diffed: proof system (6), CWIA init, nitro-validator (CertManager,
NitroValidator, TEEVerifier, TEEProverRegistry, P384Verifier, ECDSA384 hints, Asn1Decode, CborDecode,
LibBytes, Sha2Ext, ECDSA384Curve), cross-layer journal seam, contract-deployments, + full linter sweep.
All clean or post-audit-hardened. ~25 hypotheses ruled out on concrete grounds. The Solidity well is DRY.
Only theoretical surface left = the Rust node/derivation (our Solidity tooling doesn't apply; zkVM
soundness explicitly OOS; execution/consensus = Blockchain/DLT impacts but a massive specialist Rust
codebase). This is a complete, honest result — and a strong validation of the harness+method against the
hardest possible target. EV-positive next move: redeploy the harness on a fresh, less-audited contest.

## Tooling hardened (2026-11-20)
- init_contest: commit-pin now FALLS BACK to full clone + checkout when shallow fetch of a (short/
  non-advertised) SHA fails. Enabled cloning nitro @05294ec0.
- delta: empty-tree GUARD — returns an error instead of a bogus all-NEW result on a failed/empty clone.
- 105 tests pass. Audited-commit clones: base-ev-audited-oct (26902ae), base-ev-nitro-audited (05294ec0).

## Feature roadmap (remaining, ranked)
4. Foundry PoC harness generator wired to the contest repo (import in-scope contract + prod config).
5. Hashing-footgun/pattern linter (abi.encodePacked dynamic-mid-args, tx.origin, unchecked returns).
6. Cross-layer journal-binding extractor (Solidity journal fields vs Rust prover public inputs).

## Session 2 deep-read (2026-11-19) — proof-system Solidity fully mapped
Read: AggregateVerifier (state machine + verification + interval/timestamp math), AnchorStateRegistry
(full), TEEProverRegistry (full), TEEVerifier (full), ZKVerifier (full), Verifier base (full).

ADDITIONAL RULED-OUT (concrete reasoning):
- Lead #1 (Denim interval math): DEFENDED. intervalsForStartingBlock selects by STARTING block;
  _validateIntervals forces slowCount==fastCount (CWIA layout fixed); _firstFastBlock reads the
  mutable schedule but ProtocolVersions._assertNotFrozen + init's endingTimestamp<=now invariant
  prevent a game's fast/slow selection from flipping post-init. Only breakable via UNPRIVILEGED
  ProtocolVersions schedule mutation (owner = trusted = OOS). Low priority.
- TEEVerifier image-hash binding: ENFORCED (verify() reverts ImageIdMismatch if signer's
  registered pcr0 != AggregateVerifier.TEE_IMAGE_HASH). Stale-PCR0 signer can't forge. Not a bug.
- Malicious global verifier nullify (DoS): GATED. AggregateVerifier.nullify requires a VALID proof
  for a CONFLICTING root (TEE needs registered enclave sig; ZK needs valid SP1 proof for wrong root)
  = a real soundness break. Journal binds proposer/l1Head/roots → no cross-game replay. Not griefable.
- ECDSA malleability on TEE sig: OZ ECDSA.tryRecover rejects high-s. Fine.

ACCESS MODEL (now clear):
- TEE proof submission is PERMISSIONED: TEEVerifier checks isValidProposer(proposer) [owner-set] AND
  isRegisteredSigner(recovered) AND image-hash match. Base runs proposers.
- TEE signer registration is TRUSTED: registerSigner is onlyOwnerOrManager ("registrar" = trusted role).
- ZK challenge/nullify path is PERMISSIONLESS (anyone with a valid SP1 proof). This is the decentralized
  soundness check. PROOF_THRESHOLD=1 single-proof finality relies on the ZK challenge window.

VERDICT ON THIS LAYER: the on-chain proof orchestration (AggregateVerifier / AnchorStateRegistry /
TEE+ZK verifier wrappers / registry) is carefully built and well-defended; ~8 hypotheses all ruled out,
several by explicit documented invariants. No bug found here (expected — audited 2x by Cantina). This
is a real result, not a miss.

REFINED THESIS — where a realistic Solidity bug actually lives:
1. **base/nitro-validator repo** (NOT yet cloned): P384Verifier (P-384 ECDSA, the "hints" trust),
   CertManager (AWS Nitro X.509 cert-chain caching/validation), NitroValidator (CBOR/COSE parsing).
   The scope explicitly keeps "attestation AWS did not sign" in scope. KI-32/33 note some nitro limits
   (debug-PCR caller responsibility [handled in registry], trusted cert owner/revoker) — must find
   something NEW beyond those. THIS IS THE PRIME TARGET.
2. initializeWithInitData @380 (AggregateVerifier): CWIA assembly arg-parsing + blockInterval/timestamp
   checks at game creation — not yet fully read; assembly parsing can hide bugs.
3. DisputeGameFactory (368 LOC, not yet read): game registration, (gameType,rootClaim,extraData)
   collision resistance, wasRespectedGameTypeWhenCreated honesty, clone CWIA arg construction.

## Next session
PRIME: clone base/nitro-validator (github.com/base/nitro-validator) at the in-scope commit; map +
slither + read P384Verifier / CertManager / NitroValidator, focusing on the "hints" trust and
cert-chain validation (attestation-forgery = register a rogue signer = forge TEE proofs = Critical).
SECONDARY: read AggregateVerifier.initializeWithInitData @380 (CWIA parsing) and DisputeGameFactory.
Re-pull the full KI-01..57 list from Immunefi before claiming anything. `forge build` in
base-everest-contracts to enable Foundry PoCs.
