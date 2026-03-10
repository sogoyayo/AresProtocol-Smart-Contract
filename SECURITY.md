# ARES Protocol — Security Analysis

## Attack Surfaces and Mitigations

### 1. Reentrancy

**Surface**: The `execute()` path in TimelockEngine calls arbitrary external contracts (the proposal targets). A malicious target could attempt to call back into the timelock or treasury before state is finalized.

**Mitigation**: The `_executing` flag in TimelockEngine is a dedicated execution mutex. The `_locked` flag is a general reentrancy guard on all state-changing functions. Critically, `entry.executed = true` is written in the effects phase before the external call loop begins (strict CEI ordering). Even if a reentrant call reaches the execute function, it will find the entry already marked as executed and revert.

**Remaining Risk**: If an action target performs a delegatecall to a contract that modifies TimelockEngine's storage layout, the reentrancy flag could theoretically be bypassed. This is mitigated by only allowing governance-approved actions, and by the flag occupying a known storage slot that would need to be explicitly targeted.

---

### 2. Signature Replay

**Surface**: An authorizer signs a proposal approval. If that signature can be replayed on another proposal or on a future re-submission of the same proposal, an attacker could accumulate authorizations.

**Mitigation**: The `AuthorizationRequest` struct binds the signature to a specific `proposalId`, a specific `signer`, a monotonically increasing per-signer `nonce`, and an `expiry` timestamp. The nonce is incremented on first use and can never decrease, so any second use of the same signature encounters a nonce mismatch and reverts. The expiry caps the window in which a stolen private key can produce valid delayed replays.

**Cross-chain replay** is prevented by including `block.chainid` in the EIP-712 domain separator. A signature produced on Ethereum mainnet has a different digest on any other chain.

**Remaining Risk**: If an authorizer's private key is compromised during the expiry window, the attacker can produce one valid authorization before the key is rotated. This is inherent to any signature-based scheme and is mitigated by the multi-signature threshold (one compromised key alone cannot authorize a proposal).

---

### 3. Double Claim

**Surface**: A contributor claims their reward, then submits the same proof again.

**Mitigation**: Each claim index maps to a single bit in a persistent bitmap. The `MerkleLib.setClaimed()` function checks and then sets this bit atomically. The check runs before the token transfer (CEI ordering), so a reentrancy attack on the transfer cannot re-enter before the bit is set. Once a bit is set, no future root update can unset it — indices are global and permanent.

**Remaining Risk**: If the admin publishes a root with a duplicate index (the same index appearing for two different recipients), only the first claimant for that index will succeed. This is a root construction error, not a contract vulnerability, and is mitigated by the 48-hour root delay allowing verification before activation.

---

### 4. Flash Loan Governance Manipulation

**Surface**: An attacker acquires a large amount of governance tokens within a single transaction using a flash loan, uses that voting power to push through a malicious proposal, then repays the loan.

**Mitigation**: The proposal's `snapshotBlock` is recorded at submission time (`block.number` at the moment of the `propose()` call). When voting power is validated, `GovernanceGuard.validateVotingPower()` calls `getPastVotes(account, snapshotBlock)` — a historical snapshot query. Because flash loans must be borrowed and repaid within the same transaction, and transactions execute within a single block, no flash loan can affect a snapshot taken in a past block. By the time a proposal has passed its commit delay and entered the authorization phase, the snapshot block is days in the past.

**Remaining Risk**: An attacker who holds governance tokens legitimately at the snapshot block can still propose. The stake requirement and cooldown add a cost to spam but do not prevent a well-resourced legitimate attacker from submitting malicious proposals. The guardian's cancellation power and the timelock observation window are the backstops in this case.

---

### 5. Treasury Drain Attack

**Surface**: A compromised governance key (or a successful governance takeover) attempts to drain the entire treasury in a single transaction.

**Mitigation**: The `GovernanceGuard` rolling drain window allows at most N tokens (default: 5% of treasury reference balance) to leave in any 24-hour period. Even a fully compromised governance address can only extract 5% per day. This gives the team time to detect the breach, freeze the guardian, and rotate keys before significant damage occurs. The limit is configurable per token and applies separately to each asset.

**Remaining Risk**: If governance is compromised and also controls the `setDrainLimit` admin function, they could raise the limit before draining. This is mitigated by requiring the limit change itself to go through the governance/timelock pipeline, which adds another 2-day delay before a raised limit takes effect.

---

### 6. Proposal Griefing

**Surface**: An attacker submits many proposals to clog the queue, block legitimate proposals, or force the team to waste gas cancelling them.

**Mitigation (Stake Requirement)**: Each proposer must lock ETH stake to submit a proposal. This stake is slashed by the guardian if the proposal is cancelled as malicious. The cost of griefing scales with the number of proposals and the stake amount.

**Mitigation (Cooldown)**: Each proposer address can only submit one proposal per cooldown period (default: 1 hour). A single attacker address cannot flood the queue.

**Remaining Risk**: An attacker with many addresses and sufficient ETH could still submit multiple proposals simultaneously. The guardian's cancellation power is the response mechanism. A future upgrade could add a whitelist of approved proposers to eliminate this surface entirely.

---

## Summary Table

| Attack Class         | Primary Mitigation               | Backstop                     |
|----------------------|----------------------------------|------------------------------|
| Reentrancy           | CEI ordering + _executing flag  | General _locked guard        |
| Signature replay     | Per-signer nonces + expiry       | EIP-712 domain binding       |
| Cross-chain replay   | chainId in domain separator      | verifyingContract binding    |
| Signature malleability | High-s rejection + length check | ecrecover zero-address check |
| Double claim         | Bitmap setClaimed before transfer| Global index permanence      |
| Flash loan voting    | Historical snapshot (pastVotes)  | Commit delay (days)          |
| Treasury drain       | Rolling 24h drain cap            | Guardian cancellation        |
| Proposal griefing    | ETH stake + slash                | Per-address cooldown         |
| Timelock bypass      | Executed flag written pre-call   | Actions hash integrity check |
| Proposal replay      | State machine (CANCELLED final)  | Deterministic ID system      |
