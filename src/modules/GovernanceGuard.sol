// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IGovernanceGuard } from "../interfaces/IGovernanceGuard.sol";

/// @title GovernanceGuard
/// @notice Economic attack mitigation module for the ARES treasury
///
/// @dev Implements TWO primary protective mechanisms as required:
///
///   MECHANISM 1 — ROLLING DRAIN LIMIT (Circuit Breaker):
///     For each tracked token, the system maintains a 24-hour rolling window.
///     Within any 24-hour period, treasury outflows cannot exceed a configured
///     percentage cap. This limits blast radius from a compromised governance key
///     or a successful governance takeover: even if an attacker gets full proposal
///     power, they can only drain a fraction of the treasury per day.
///
///     Design: On each treasury outflow, `recordDrain()` is called. If the current
///     window has elapsed, it resets. Otherwise it accumulates. If accumulated +
///     new amount would exceed the limit, the call reverts.
///
///   MECHANISM 2 — ANTI-FLASH-LOAN SNAPSHOT VOTING:
///     Voting power is measured at the proposal's `snapshotBlock`, not at execution
///     time. Since flash loans must be borrowed and repaid within the same transaction,
///     and block numbers advance between proposal submission and execution (days later),
///     a flash loan cannot influence voting power retroactively.
///
///     Design: `validateVotingPower()` looks up a historical snapshot stored at
///     proposal time. The IVotingToken interface provides `getPastVotes()` following
///     the ERC-20 Votes (OpenZeppelin) pattern.
///
///   MECHANISM 3 — PROPOSAL SPAM PREVENTION (bonus):
///     Proposers must post a stake in native ETH to submit a proposal. The stake is:
///     - Refunded on legitimate execution or cancellation by the proposer
///     - Slashed if the proposal is cancelled by a guardian as malicious
///     A per-proposer cooldown is also enforced to prevent spam.
contract GovernanceGuard is IGovernanceGuard {

    // ─── Constants ────────────────────────────────────────────────────────────

    uint256 public constant DRAIN_WINDOW  = 24 hours;
    uint256 public constant DEFAULT_DRAIN_BPS = 500; // 5% of treasury per 24h (basis points)
    uint256 public constant BPS_DENOMINATOR   = 10_000;

    // ─── Interfaces ───────────────────────────────────────────────────────────

    // Minimal interface for ERC-20 Votes-style token (EIP-5805 / OpenZeppelin)
    interface IVotingToken {
        function getPastVotes(address account, uint256 blockNumber) external view returns (uint256);
        function totalSupply() external view returns (uint256);
    }

    // ─── State ────────────────────────────────────────────────────────────────

    address private _admin;
    address private _votingToken;

    // Drain tracking: token → drain window state
    mapping(address => DrainWindow) private _drainWindows;

    // Drain limits: token → max amount per window (0 = use default BPS)
    // If the limit is 0, the BPS-based default applies against current treasury balance.
    mapping(address => uint256) private _drainLimits;

    // Treasury balances for BPS calculation (set externally or via recordDrain)
    mapping(address => uint256) private _treasuryReference; // snapshot reference balances

    // Proposal stakes: proposer → proposalId → staked amount
    mapping(address => mapping(bytes32 => uint256)) private _stakes;

    // Proposer cooldowns: proposer → next allowed proposal timestamp
    mapping(address => uint64) private _nextProposalTime;

    // Required stake amount (in ETH wei)
    uint256 private _requiredStake;

    // Proposal cooldown duration
    uint64 private _proposalCooldown;

    // Only this address can call privileged functions
    address private _protocolCore;

    // ─── Constructor ──────────────────────────────────────────────────────────

    constructor(
        address admin_,
        address votingToken_,
        uint256 requiredStake_,
        uint64  proposalCooldown_
    ) {
        require(admin_ != address(0), "GovernanceGuard: zero admin");
        _admin            = admin_;
        _votingToken      = votingToken_;
        _requiredStake    = requiredStake_;
        _proposalCooldown = proposalCooldown_;
    }

    // ─── Modifiers ────────────────────────────────────────────────────────────

    modifier onlyAdmin() {
        require(msg.sender == _admin, "GovernanceGuard: not admin");
        _;
    }

    modifier onlyProtocol() {
        require(
            msg.sender == _protocolCore || msg.sender == _admin,
            "GovernanceGuard: not protocol"
        );
        _;
    }

    // ─── IGovernanceGuard implementation ──────────────────────────────────────

    /// @inheritdoc IGovernanceGuard
    /// @dev MECHANISM 1: Rolling drain window circuit breaker
    function recordDrain(address token, uint256 amount) external override onlyProtocol {
        DrainWindow storage window = _drainWindows[token];

        // Reset window if 24h has elapsed
        if (block.timestamp >= window.windowStart + DRAIN_WINDOW) {
            window.amountDrained = 0;
            window.windowStart   = uint64(block.timestamp);
        }

        uint256 limit = _effectiveDrainLimit(token);
        uint256 newTotal = window.amountDrained + amount;

        if (newTotal > limit) {
            revert DrainLimitExceeded(token, amount, limit - window.amountDrained);
        }

        window.amountDrained = newTotal;

        emit DrainRecorded(token, amount, newTotal);
    }

    /// @inheritdoc IGovernanceGuard
    function validateProposerStake(
        address proposer,
        bytes32 proposalId
    ) external payable override onlyProtocol {
        // Check cooldown
        uint64 nextTime = _nextProposalTime[proposer];
        if (block.timestamp < nextTime) {
            revert CooldownActive(proposer, nextTime);
        }

        // Check stake
        uint256 stake = msg.value;
        if (stake < _requiredStake) {
            revert InsufficientStake(stake, _requiredStake);
        }

        // Record stake and set cooldown
        _stakes[proposer][proposalId] = stake;
        _nextProposalTime[proposer]   = uint64(block.timestamp + _proposalCooldown);

        emit ProposalStakeDeposited(proposer, stake);
    }

    /// @inheritdoc IGovernanceGuard
    function slashStake(address proposer, bytes32 proposalId) external override onlyProtocol {
        uint256 stake = _stakes[proposer][proposalId];
        if (stake == 0) return;

        delete _stakes[proposer][proposalId];

        // Slashed ETH is sent to admin (protocol treasury or burn address)
        (bool ok,) = _admin.call{ value: stake }("");
        require(ok, "GovernanceGuard: slash transfer failed");

        emit ProposalStakeSlashed(proposer, proposalId, stake);
    }

    /// @inheritdoc IGovernanceGuard
    function refundStake(address proposer, bytes32 proposalId) external override onlyProtocol {
        uint256 stake = _stakes[proposer][proposalId];
        if (stake == 0) return;

        delete _stakes[proposer][proposalId];

        (bool ok,) = proposer.call{ value: stake }("");
        require(ok, "GovernanceGuard: refund transfer failed");

        emit ProposalStakeRefunded(proposer, proposalId, stake);
    }

    /// @inheritdoc IGovernanceGuard
    /// @dev MECHANISM 2: Historical snapshot voting power — immune to flash loans
    function validateVotingPower(
        address account,
        uint256 snapshotBlock,
        uint256 requiredPower
    ) external view override {
        // Cannot query a future snapshot (not yet recorded)
        if (snapshotBlock >= block.number) {
            revert SnapshotInFuture(snapshotBlock, block.number);
        }

        // If no voting token configured, skip check (governance-only deployments)
        if (_votingToken == address(0)) return;

        uint256 power = IVotingToken(_votingToken).getPastVotes(account, snapshotBlock);

        if (power < requiredPower) {
            revert VotingPowerNotSufficient(account, power, requiredPower);
        }
    }

    // ─── Views ────────────────────────────────────────────────────────────────

    /// @inheritdoc IGovernanceGuard
    function drainedInWindow(address token) external view override returns (uint256) {
        DrainWindow storage w = _drainWindows[token];
        if (block.timestamp >= w.windowStart + DRAIN_WINDOW) return 0;
        return w.amountDrained;
    }

    /// @inheritdoc IGovernanceGuard
    function remainingDrainAllowance(address token) external view override returns (uint256) {
        DrainWindow storage w = _drainWindows[token];
        uint256 drained = (block.timestamp >= w.windowStart + DRAIN_WINDOW)
            ? 0
            : w.amountDrained;
        uint256 limit = _effectiveDrainLimit(token);
        return limit > drained ? limit - drained : 0;
    }

    /// @inheritdoc IGovernanceGuard
    function stakeOf(address proposer, bytes32 proposalId) external view override returns (uint256) {
        return _stakes[proposer][proposalId];
    }

    /// @inheritdoc IGovernanceGuard
    function nextProposalTime(address proposer) external view override returns (uint64) {
        return _nextProposalTime[proposer];
    }

    // ─── Admin ────────────────────────────────────────────────────────────────

    /// @inheritdoc IGovernanceGuard
    function setDrainLimit(address token, uint256 limit) external override onlyAdmin {
        _drainLimits[token] = limit;
        emit DrainLimitUpdated(token, limit);
    }

    /// @inheritdoc IGovernanceGuard
    function setRequiredStake(uint256 amount) external override onlyAdmin {
        _requiredStake = amount;
    }

    /// @inheritdoc IGovernanceGuard
    function setProposalCooldown(uint64 duration) external override onlyAdmin {
        _proposalCooldown = duration;
    }

    /// @notice Set the reference treasury balance used for BPS drain calculations
    function setTreasuryReference(address token, uint256 balance) external onlyAdmin {
        _treasuryReference[token] = balance;
    }

    /// @notice Set the address allowed to call protocol-only functions
    function setProtocolCore(address core) external onlyAdmin {
        _protocolCore = core;
    }

    // ─── Internal ─────────────────────────────────────────────────────────────

    /// @dev Returns the effective drain limit for a token.
    ///      If a hard limit is set, use it. Otherwise, derive from BPS of reference balance.
    function _effectiveDrainLimit(address token) internal view returns (uint256) {
        uint256 hardLimit = _drainLimits[token];
        if (hardLimit > 0) return hardLimit;

        uint256 reference = _treasuryReference[token];
        if (reference == 0) return type(uint256).max; // uncapped if no reference

        return (reference * DEFAULT_DRAIN_BPS) / BPS_DENOMINATOR;
    }

    receive() external payable {}
}
