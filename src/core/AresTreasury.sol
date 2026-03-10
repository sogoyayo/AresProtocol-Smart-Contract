// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IProposalSystem }    from "../interfaces/IProposalSystem.sol";
import { IAuthorizationLayer } from "../interfaces/IAuthorizationLayer.sol";
import { ITimelockEngine }    from "../interfaces/ITimelockEngine.sol";
import { IGovernanceGuard }   from "../interfaces/IGovernanceGuard.sol";
import { ProposalLib }        from "../libraries/ProposalLib.sol";

/// @title AresTreasury
/// @notice Core execution hub for the ARES treasury protocol
///
/// @dev Architecture philosophy:
///   This contract is intentionally thin. It owns the proposal storage and
///   orchestrates module calls, but contains no cryptographic logic, no execution
///   logic, and no economic logic. Each of those lives in its own module.
///
///   Trust model:
///   - Only `governance` can call admin functions
///   - Only this contract can call TimelockEngine.enqueue() and execute()
///   - GovernanceGuard.validateProposerStake() enforces economic spam prevention
///   - AuthorizationLayer.isAuthorized() is the single gate for proposal advancement
///
///   Proposal lifecycle:
///     propose()    → DRAFT   (commit phase begins)
///     activate()   → ACTIVE  (accepting authorizations)
///     approve()    → APPROVED (threshold met — verified here)
///     queue()      → QUEUED  (enters TimelockEngine)
///     execute()    → EXECUTED (after timelock delay)
///     cancel()     → CANCELLED (proposer or guardian)
///
/// @dev Attack mitigations summary:
///   Reentrancy           → TimelockEngine nonReentrant + CEI ordering
///   Signature replay     → AuthorizationLayer nonces + expiry
///   Double claim         → RewardDistributor bitmap (separate module)
///   Unauthorized execute → isAuthorized() + onlyQueued + onlyAfterDelay
///   Timelock bypass      → executed flag written before external calls
///   Governance griefing  → stake requirement + proposer cooldown in GovernanceGuard
///   Flash loan attack    → snapshot-block voting power via GovernanceGuard
///   Large treasury drain → rolling drain limit via GovernanceGuard.recordDrain()
contract AresTreasury is IProposalSystem {

    using ProposalLib for IProposalSystem.Action[];

    // ─── Constants ────────────────────────────────────────────────────────────

    /// @notice Minimum time a proposal must sit in DRAFT before it can be ACTIVE
    /// @dev 24 hours prevents last-minute action injection before authorization window opens
    uint256 public constant COMMIT_DELAY = 24 hours;

    /// @notice Maximum number of actions per proposal (gas bound)
    uint256 public constant MAX_ACTIONS = 10;

    // ─── State ────────────────────────────────────────────────────────────────

    address public governance; // address (multisig or future on-chain gov) with admin rights
    address public guardian;   // emergency canceller with no other privileges

    IAuthorizationLayer public immutable authLayer;
    ITimelockEngine     public immutable timelock;
    IGovernanceGuard    public immutable guard;

    // All proposals indexed by ID
    mapping(bytes32 => Proposal) private _proposals;

    // ─── Constructor ──────────────────────────────────────────────────────────

    constructor(
        address governance_,
        address guardian_,
        address authLayer_,
        address timelock_,
        address guard_
    ) {
        require(governance_ != address(0), "AresTreasury: zero governance");
        require(guardian_   != address(0), "AresTreasury: zero guardian");
        require(authLayer_  != address(0), "AresTreasury: zero authLayer");
        require(timelock_   != address(0), "AresTreasury: zero timelock");
        require(guard_      != address(0), "AresTreasury: zero guard");

        governance = governance_;
        guardian   = guardian_;
        authLayer  = IAuthorizationLayer(authLayer_);
        timelock   = ITimelockEngine(timelock_);
        guard      = IGovernanceGuard(guard_);
    }

    // ─── Modifiers ────────────────────────────────────────────────────────────

    modifier onlyGovernance() {
        require(msg.sender == governance, "AresTreasury: not governance");
        _;
    }

    modifier inState(bytes32 id, ProposalState required) {
        ProposalLib.assertTransition(id, _proposals[id].state, required);
        _;
    }

    // ─── IProposalSystem implementation ───────────────────────────────────────

    /// @inheritdoc IProposalSystem
    /// @dev Proposer must send the required stake (forwarded to GovernanceGuard).
    ///      Proposal ID is derived from actions + descriptionHash, making it
    ///      deterministic. A previously executed proposal's ID cannot be reused
    ///      to re-execute because the stored state is EXECUTED.
    function propose(
        Action[] calldata actions,
        string calldata description
    ) external payable override returns (bytes32 proposalId) {
        if (actions.length == 0) revert EmptyActionSet();
        if (actions.length > MAX_ACTIONS) revert TooManyActions(actions.length, MAX_ACTIONS);

        bytes32 descriptionHash = keccak256(bytes(description));
        proposalId = ProposalLib.computeId(actions, descriptionHash);

        if (_proposals[proposalId].state != ProposalState.NONE) {
            revert ProposalAlreadyExists(proposalId);
        }

        // Validate proposer stake (reverts if cooldown or insufficient stake)
        // Forward any ETH sent with this call to the guard
        guard.validateProposerStake{ value: msg.value }(msg.sender, proposalId);

        // Build proposal — we copy actions into storage
        Proposal storage p = _proposals[proposalId];
        p.id              = proposalId;
        p.proposer        = msg.sender;
        p.createdAt       = uint64(block.timestamp);
        p.activeAt        = uint64(block.timestamp + COMMIT_DELAY);
        p.snapshotBlock   = block.number; // snapshot NOW — flash loans can't affect past blocks
        p.state           = ProposalState.DRAFT;
        p.descriptionHash = descriptionHash;

        // Copy actions into storage (Solidity doesn't support calldata→storage array assign directly)
        for (uint256 i; i < actions.length; ) {
            p.actions.push(Action({
                target: actions[i].target,
                value:  actions[i].value,
                data:   actions[i].data
            }));
            unchecked { ++i; }
        }

        emit ProposalCreated(proposalId, msg.sender, block.number);
    }

    /// @inheritdoc IProposalSystem
    /// @dev Anyone can call activate() — no auth required, since it's purely a time check.
    function activate(bytes32 proposalId)
        external
        override
        inState(proposalId, ProposalState.DRAFT)
    {
        Proposal storage p = _proposals[proposalId];

        if (block.timestamp < p.activeAt) {
            revert CommitPhaseActive(proposalId, p.activeAt);
        }

        p.state = ProposalState.ACTIVE;

        emit ProposalActivated(proposalId);
    }

    /// @inheritdoc IProposalSystem
    /// @dev Checks authorization threshold via AuthorizationLayer.
    ///      Can only advance if the proposal is ACTIVE and threshold is met.
    function approve(bytes32 proposalId)
        external
        override
        inState(proposalId, ProposalState.ACTIVE)
    {
        if (!authLayer.isAuthorized(proposalId)) {
            revert IAuthorizationLayer.ThresholdNotMet(
                authLayer.authorizationCount(proposalId),
                authLayer.getThreshold()
            );
        }

        _proposals[proposalId].state = ProposalState.APPROVED;

        emit ProposalApproved(proposalId);
    }

    /// @inheritdoc IProposalSystem
    /// @dev Moves an APPROVED proposal into the TimelockEngine queue.
    ///      Only governance can trigger this transition.
    function queue(bytes32 proposalId)
        external
        override
        onlyGovernance
        inState(proposalId, ProposalState.APPROVED)
        returns (uint64 eta)
    {
        Proposal storage p = _proposals[proposalId];
        p.state = ProposalState.QUEUED;

        // Load actions into memory — passed directly to timelock (memory is fine for external calls)
        Action[] memory actions = _loadActions(proposalId);

        eta = timelock.enqueue(proposalId, actions);
        p.queuedAt = uint64(block.timestamp);

        emit ProposalQueued(proposalId, eta);
    }

    /// @inheritdoc IProposalSystem
    /// @dev Governance calls execute() here; this forwards to TimelockEngine.
    ///      TimelockEngine performs all timing and hash-integrity checks.
    ///      GovernanceGuard.recordDrain() is called for ETH value transfers.
    function execute(bytes32 proposalId)
        external
        payable
        override
        onlyGovernance
        inState(proposalId, ProposalState.QUEUED)
    {
        Proposal storage p = _proposals[proposalId];
        p.state = ProposalState.EXECUTED;

        Action[] memory actions = _loadActions(proposalId);

        // Record any ETH drain for the circuit breaker
        uint256 totalValue;
        for (uint256 i; i < actions.length; ) {
            totalValue += actions[i].value;
            unchecked { ++i; }
        }
        if (totalValue > 0) {
            guard.recordDrain(address(0), totalValue);
        }

        // Execute via timelock — contains reentrancy guard and all timing checks
        timelock.execute{ value: msg.value }(proposalId, actions);

        // Refund proposer stake on successful execution
        guard.refundStake(p.proposer, proposalId);

        emit ProposalExecuted(proposalId);
    }

    /// @inheritdoc IProposalSystem
    /// @dev Proposer can cancel their own DRAFT/ACTIVE/APPROVED proposals.
    ///      Guardian can cancel at any pre-execution state (emergency power).
    ///      Cancelled proposals by guardian result in stake slashing.
    function cancel(bytes32 proposalId) external override {
        Proposal storage p = _proposals[proposalId];

        ProposalState state = p.state;
        if (
            state == ProposalState.NONE     ||
            state == ProposalState.EXECUTED ||
            state == ProposalState.CANCELLED
        ) {
            revert InvalidState(proposalId, state, ProposalState.ACTIVE);
        }

        bool isProposer  = (msg.sender == p.proposer);
        bool isGuardian  = (msg.sender == guardian);

        if (!isProposer && !isGuardian) {
            revert UnauthorizedCanceller(msg.sender);
        }

        p.state = ProposalState.CANCELLED;

        // If queued, cancel in the timelock as well
        if (state == ProposalState.QUEUED) {
            try timelock.cancel(proposalId) {} catch {}
        }

        if (isGuardian && !isProposer) {
            // Malicious proposal — slash the stake
            guard.slashStake(p.proposer, proposalId);
        } else {
            // Legitimate cancellation — refund stake
            guard.refundStake(p.proposer, proposalId);
        }

        emit ProposalCancelled(proposalId, msg.sender);
    }

    // ─── Views ────────────────────────────────────────────────────────────────

    /// @inheritdoc IProposalSystem
    function getProposal(bytes32 proposalId) external view override returns (Proposal memory) {
        return _proposals[proposalId];
    }

    /// @inheritdoc IProposalSystem
    function getState(bytes32 proposalId) external view override returns (ProposalState) {
        return _proposals[proposalId].state;
    }

    /// @inheritdoc IProposalSystem
    function hashProposal(
        Action[] calldata actions,
        bytes32 descriptionHash
    ) external pure override returns (bytes32) {
        return ProposalLib.computeId(actions, descriptionHash);
    }

    // ─── Internal Helpers ─────────────────────────────────────────────────────

    /// @dev Load actions from a proposal into memory
    function _loadActions(bytes32 proposalId) internal view returns (Action[] memory) {
        Proposal storage p = _proposals[proposalId];
        uint256 len = p.actions.length;
        Action[] memory actions = new Action[](len);
        for (uint256 i; i < len; ) {
            actions[i] = p.actions[i];
            unchecked { ++i; }
        }
        return actions;
    }

    receive() external payable {}
}
