# ARES Protocol

**Autonomous treasury execution infrastructure for $500M+ in protocol-managed assets.**

---

## Quick Start

```bash
# Install Foundry
curl -L https://foundry.paradigm.xyz | bash && foundryup

# Install dependencies
forge install foundry-rs/forge-std

# Build
forge build

# Run all tests
forge test -vvv

# Run only exploit tests
forge test --match-test "test_Exploit" -vvv
```

---

## Repository Structure

```
src/
├── interfaces/
│   ├── IProposalSystem.sol       # Proposal lifecycle types and functions
│   ├── IAuthorizationLayer.sol   # EIP-712 multisig interface
│   ├── ITimelockEngine.sol       # Queue-based execution interface
│   ├── IRewardDistributor.sol    # Merkle claim interface
│   └── IGovernanceGuard.sol      # Economic protection interface
├── libraries/
│   ├── SignatureLib.sol           # EIP-712 digest + ECDSA recovery
│   ├── MerkleLib.sol              # Proof verification + bitmap claims
│   └── ProposalLib.sol            # Proposal ID and action hashing
├── modules/
│   ├── AuthorizationLayer.sol    # Multisig with replay protection
│   ├── TimelockEngine.sol         # Hash-queue execution with reentrancy guard
│   ├── RewardDistributor.sol      # Merkle distributor with 48h root delay
│   └── GovernanceGuard.sol        # Flash-loan defense + drain circuit breaker
└── core/
    └── AresTreasury.sol           # Core proposal lifecycle orchestrator

test/
├── AresProtocol.t.sol             # 8+ functional + 11 exploit tests
└── mocks/
    ├── MockERC20.sol
    └── MaliciousReentrant.sol

ARCHITECTURE.md   # 700-word system architecture description
SECURITY.md       # 800-word attack surface analysis
README.md         # This file + protocol specification
```

---

## Protocol Specification

### Actors

| Actor | Capabilities |
|-------|-------------|
| **Governance** | Queue/execute approved proposals; update module parameters via timelock |
| **Guardian** | Emergency cancel of any pre-execution proposal; slashes stake |
| **Proposer** | Submit proposals (requires stake + cooldown); cancel own proposals |
| **Authorizer** | Sign EIP-712 authorizations for proposals |
| **Claimant** | Claim rewards independently using Merkle proofs |

---

### Proposal Lifecycle

#### 1. Proposal Creation (`propose()`)

A proposer submits one or more `Action` structs (target, value, calldata) alongside a text description. The system:
- Verifies the proposer has waited through the cooldown period
- Requires a stake deposit in ETH (anti-spam)
- Records `snapshotBlock = block.number` (anti-flash-loan)
- Computes a deterministic `proposalId = keccak256(abi.encode(actions, keccak256(description)))`
- Sets state to `DRAFT` and records `activeAt = now + 24 hours`

If an identical proposal ID already exists (same actions + description), the submission reverts. This prevents replay of cancelled or expired proposals.

#### 2. Activation (`activate()`)

After the 24-hour commit delay, anyone can call `activate()` to advance the proposal to `ACTIVE` state. This is a permissionless function — the time check is the only gate. No auth required.

**Why a commit delay?** The commit phase prevents a scenario where an attacker proposes something and immediately begins collecting authorizations before anyone can observe the proposal content. The 24-hour window ensures the full community has time to see what's being proposed before signers commit.

#### 3. Authorization

While `ACTIVE`, registered authorizers submit EIP-712 signatures via `AuthorizationLayer.authorize()`. Each signature is bound to:
- The specific `proposalId`
- The authorizer's address
- A monotonically incremented nonce (prevents replay)
- An expiry timestamp (limits stolen-key window)

Authorizers can revoke their authorization before the proposal is queued. The threshold (e.g. 2-of-3) is enforced by the module.

#### 4. Approval (`approve()`)

Once the authorization threshold is met, anyone can call `approve()`. This checks `AuthorizationLayer.isAuthorized(proposalId)` and advances the state to `APPROVED`.

#### 5. Queueing (`queue()`)

Governance calls `queue()` to push the proposal into the `TimelockEngine`. This:
- Hashes the actions array (tamper-detection)
- Sets `eta = now + delay` (default: 2 days)
- Transitions state to `QUEUED`
- Records `queuedAt`

#### 6. Execution (`execute()`)

After `eta` has passed (and before `eta + gracePeriod = eta + 14 days`), governance calls `execute()`. The system:
- Verifies state is `QUEUED`
- Records any ETH drain in `GovernanceGuard` (circuit breaker)
- Forwards to `TimelockEngine.execute()` which:
  - Marks the entry as executed (before any external calls)
  - Re-hashes the actions and compares with stored hash
  - Executes each action in order via low-level `call`
  - Reverts the entire batch if any action fails
- Refunds the proposer's stake on success

#### 7. Cancellation (`cancel()`)

- **By proposer**: Available in DRAFT, ACTIVE, APPROVED, QUEUED states. Stake is refunded.
- **By guardian**: Available in any pre-execution state. Stake is slashed (sent to governance admin address). If queued, the TimelockEngine entry is also cancelled.

---

### Reward Distribution Lifecycle

1. **Propose Root**: Admin calls `proposeRoot(root, totalAmount, token, ipfsUri)`. A 48-hour delay begins.
2. **Observe Window**: During 48 hours, anyone can audit the root against the off-chain data at the IPFS URI. Admin can cancel if an error is found.
3. **Activate Root**: After 48 hours, anyone calls `activateRoot()`. The root becomes the active root for claims.
4. **Claim**: Claimants call `claim(index, account, amount, proof)` with a valid Merkle proof. The index is burned in the bitmap. Claims are pull-based — the protocol never pushes tokens.

---

## Security Properties

See [SECURITY.md](./SECURITY.md) for full analysis.

| Property | Mechanism |
|----------|-----------|
| No immediate execution | 24h commit + 2-day timelock |
| No replay | Deterministic IDs + state machine + nonces |
| No flash-loan manipulation | Snapshot-block voting power |
| No treasury drain | Rolling 24h cap per token |
| No double claim | Bitmap with CEI ordering |
| No malleability | High-s rejection + 65-byte check |
| No unauthorized execution | Multisig threshold + onlyGovernance |
| No griefing at low cost | ETH stake + per-address cooldown |

---

## Deployment

```solidity
// 1. Deploy modules
AuthorizationLayer authLayer = new AuthorizationLayer(admin, [signer1, signer2, signer3], 2);
TimelockEngine timelock = new TimelockEngine(address(0), 2 days); // admin set later
GovernanceGuard guard = new GovernanceGuard(admin, govToken, 0.1 ether, 1 hours);
RewardDistributor distributor = new RewardDistributor(admin);

// 2. Deploy core
AresTreasury treasury = new AresTreasury(governance, guardian, address(authLayer), address(timelock), address(guard));

// 3. Wire access
guard.setProtocolCore(address(treasury));
// Transfer timelock admin to treasury (or set directly if constructor allows)
```
