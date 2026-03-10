# ARES Protocol — Architecture Document

## Overview

ARES is a modular treasury execution protocol designed for adversarial conditions. Rather than building a single monolithic vault contract, the system distributes responsibility across five independent modules with clearly defined trust boundaries between them. No single component has enough power to execute a treasury action alone. The architecture forces an attacker to simultaneously compromise multiple independent layers to succeed.

## Module Separation

### AresTreasury (Core)
The core contract is intentionally thin. It owns the proposal registry (a mapping from proposal ID to Proposal struct) and orchestrates transitions between modules. It contains no cryptographic logic, no execution logic, and no economic protection logic. Its sole jobs are to enforce the state machine and call the appropriate module at each lifecycle stage. This design means the core contract is small, easy to audit, and unlikely to need upgrades.

### AuthorizationLayer (Module)
This module handles all signature-based approvals. It is the only contract that knows about authorizers, thresholds, and nonces. It implements EIP-712 structured signing with a domain separator bound to the chain ID and verifying contract address, making signatures non-portable across chains or contract deployments. Per-signer nonces are monotonically incremented on each use, making any already-used signature permanently invalid. The module is stateless with respect to proposal logic — it only answers "has this proposal received enough valid signatures?"

### TimelockEngine (Module)
This module owns the execution queue. It stores a hash of each proposal's actions at enqueue time and re-verifies the hash at execution time, ensuring that nothing about the actions can be changed between the two operations. It enforces a minimum delay (2 days) and a maximum grace period (14 days), providing both an intervention window and a liveness bound. The module includes a dedicated reentrancy guard and follows strict checks-effects-interactions ordering on the execution path.

### RewardDistributor (Module)
This module handles token distribution to contributors via Merkle proofs. It is fully independent of the proposal system and can be operated in parallel. A bitmap indexed by claim position tracks which claims have been processed, providing O(1) lookup and write for double-spend prevention. Root updates are themselves time-delayed by 48 hours, creating an observation window during which a malicious or erroneous root can be cancelled before any claims are processed.

### GovernanceGuard (Module)
This module implements economic attack mitigations. It tracks a rolling 24-hour drain window per token and rejects any outflow that would exceed the configured cap. It requires proposers to post ETH stake before submitting a proposal, which is slashed if the proposal is cancelled by the guardian as malicious. It enforces a per-proposer cooldown to prevent spam. For voting-power-gated operations, it queries historical snapshots via an ERC-20 Votes compatible interface, making the module immune to flash loan manipulation.

## Security Boundaries

The trust hierarchy is explicit:
- **Governance** can call admin functions on modules (add authorizers, update delays, set drain limits).
- **Guardian** can cancel proposals at any pre-execution state in emergencies.
- **Proposers** can submit proposals and cancel their own.
- **TimelockEngine** is callable only by AresTreasury (enforced by the onlyAdmin modifier), preventing external parties from directly injecting proposals into the queue.
- **GovernanceGuard** restricts drain recording and stake operations to the protocol core address, preventing external drain reporting that could falsely trigger the circuit breaker.

## Trust Assumptions

The system assumes that a 2-of-3 (or higher) threshold of authorizers cannot simultaneously be compromised. If all authorizers are compromised, the guardian can cancel proposals before execution. If the guardian is also compromised, the 2-day timelock still provides an external observation window for the community to detect and react (e.g. via front-running the execution with a chain fork or coordinated counter-governance action).

The system does not assume the proposer is trusted — the stake mechanism and commit delay ensure that even a malicious governance participant cannot push through an attack proposal unobserved.

The Merkle distributor trusts that the admin publishing roots is honest, but the 48-hour root delay provides a window for detecting a fraudulent root before it becomes claimable.

## Libraries

Two shared libraries exist to prevent duplication:
- **SignatureLib**: Handles EIP-712 digest construction and ECDSA recovery with malleability protection. Used only by AuthorizationLayer.
- **MerkleLib**: Handles proof verification and bitmap state. Used only by RewardDistributor.
- **ProposalLib**: Handles deterministic ID computation and action hashing. Used by AresTreasury and TimelockEngine.

By keeping libraries single-purpose and stateless, they can be independently reviewed and their correctness does not depend on deployment context.
