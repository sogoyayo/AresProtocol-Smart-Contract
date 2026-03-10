// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { ITimelockEngine } from "../interfaces/ITimelockEngine.sol";
import { IProposalSystem }  from "../interfaces/IProposalSystem.sol";
import { ProposalLib }      from "../libraries/ProposalLib.sol";

/// @title TimelockEngine
///
/// @dev Security properties:
///
///   REENTRANCY:
///     The `_executing` flag provides a single-transaction mutex. Any reentrant
///     call to `execute()` during an ongoing execution will revert. The flag is
///     set before any external calls and cleared in the same transaction's
///     final statement, making it impossible to re-enter the execute path.
///     The `_locked` flag covers all state-changing functions more broadly.
///
///   PROPOSAL REPLAY:
///     Executed entries are marked `executed = true` and the check runs before
///     any state mutation or external call. Cancelled proposals are marked
///     `cancelled = true`. Neither can be re-executed.
///
///   TIMESTAMP MANIPULATION:
///     A minimum delay (MIN_DELAY = 2 days) and grace period (GRACE_PERIOD = 14 days)
///     are enforced. Even if a miner manipulates block.timestamp by a few seconds
///     (the ~900-second drift tolerance), this is negligible compared to multi-day
///     windows. Short delays (hours) would be more susceptible — we prevent those.
///
///   TRANSACTION REPLACEMENT:
///     Actions are hashed at enqueue time (actionsHash). At execution time, the
///     supplied actions are re-hashed and compared. Any modification to the
///     actions between enqueue and execution will produce a different hash and revert.
///
///   TIMELOCK BYPASS VIA REENTRANCY:
///     The standard pattern of "checks-effects-interactions" is followed strictly.
///     `entry.executed = true` is written BEFORE the external call loop begins.
///     The reentrancy guard provides a belt-and-suspenders defence.
contract TimelockEngine is ITimelockEngine {

    using ProposalLib for IProposalSystem.Action[];

    // ─── Constants ────────────────────────────────────────────────────────────

    uint256 public constant MIN_DELAY    = 2 days;
    uint256 public constant MAX_DELAY    = 30 days;
    uint256 public constant GRACE_PERIOD = 14 days;

    // ─── State ────────────────────────────────────────────────────────────────

    address private _admin;
    uint256 private _delay;

    // Reentrancy guard
    bool private _locked;
    // Execution mutex (belt-and-suspenders for the execution path specifically)
    bool private _executing;

    // proposal ID → queue entry
    mapping(bytes32 => QueueEntry) private _queue;

    // ─── Constructor ──────────────────────────────────────────────────────────

    constructor(address admin_, uint256 delay_) {
        require(admin_ != address(0), "TimelockEngine: zero admin");
        require(delay_ >= MIN_DELAY && delay_ <= MAX_DELAY, "TimelockEngine: delay out of range");
        _admin = admin_;
        _delay = delay_;
    }

    // ─── Modifiers ────────────────────────────────────────────────────────────

    modifier nonReentrant() {
        require(!_locked, "TimelockEngine: reentrant call");
        _locked = true;
        _;
        _locked = false;
    }

    modifier onlyAdmin() {
        require(msg.sender == _admin, "TimelockEngine: not admin");
        _;
    }

    // ─── ITimelockEngine implementation ──────────────────────────────────────

    /// @inheritdoc ITimelockEngine
    function enqueue(
        bytes32 proposalId,
        IProposalSystem.Action[] memory actions
    ) external override nonReentrant onlyAdmin returns (uint64 eta) {
        if (_queue[proposalId].eta != 0) {
            revert AlreadyQueued(proposalId);
        }

        bytes32 actionsHash = ProposalLib.hashActions(actions);
        eta = uint64(block.timestamp + _delay);

        _queue[proposalId] = QueueEntry({
            proposalId:  proposalId,
            actionsHash: actionsHash,
            eta:         eta,
            executed:    false,
            cancelled:   false
        });

        emit Queued(proposalId, actionsHash, eta);
    }

    /// @inheritdoc ITimelockEngine
    function execute(
        bytes32 proposalId,
        IProposalSystem.Action[] memory actions
    ) external payable override nonReentrant onlyAdmin {
        // CHECKS ──────────────────────────────────────────────────────────────

        QueueEntry storage entry = _queue[proposalId];

        if (entry.eta == 0)       revert NotQueued(proposalId);
        if (entry.executed)       revert AlreadyExecuted(proposalId);
        if (entry.cancelled)      revert AlreadyCancelled(proposalId);

        // Time window: must be after eta and before eta + grace period
        if (block.timestamp < entry.eta) {
            revert TooEarly(proposalId, entry.eta, uint64(block.timestamp));
        }
        uint64 deadline = entry.eta + uint64(GRACE_PERIOD);
        if (block.timestamp > deadline) {
            revert GracePeriodExpired(proposalId, deadline);
        }

        // Verify that the actions passed in match what was originally hashed
        bytes32 providedHash = ProposalLib.hashActions(actions);
        if (entry.actionsHash != providedHash) {
            revert ActionsHashMismatch(entry.actionsHash, providedHash);
        }

        // EFFECTS — write state BEFORE external calls to prevent reentrancy bypass
        entry.executed = true;

        // Guard against re-entry at the execution level specifically
        require(!_executing, "TimelockEngine: execution in progress");
        _executing = true;

        // INTERACTIONS ─────────────────────────────────────────────────────────

        uint256 count = actions.length;
        for (uint256 i; i < count; ) {
            IProposalSystem.Action calldata action = actions[i];

            (bool success, bytes memory returnData) = action.target.call{
                value: action.value
            }(action.data);

            if (!success) {
                revert ExecutionFailed(proposalId, i, returnData);
            }

            unchecked { ++i; }
        }

        _executing = false;

        emit Executed(proposalId, count);
    }

    /// @inheritdoc ITimelockEngine
    function cancel(bytes32 proposalId) external override nonReentrant onlyAdmin {
        QueueEntry storage entry = _queue[proposalId];

        if (entry.eta == 0)   revert NotQueued(proposalId);
        if (entry.executed)   revert AlreadyExecuted(proposalId);
        if (entry.cancelled)  revert AlreadyCancelled(proposalId);

        entry.cancelled = true;

        emit Cancelled(proposalId);
    }

    /// @inheritdoc ITimelockEngine
    function getEntry(bytes32 proposalId) external view override returns (QueueEntry memory) {
        return _queue[proposalId];
    }

    /// @inheritdoc ITimelockEngine
    function isQueued(bytes32 proposalId) external view override returns (bool) {
        QueueEntry storage e = _queue[proposalId];
        return e.eta != 0 && !e.executed && !e.cancelled;
    }

    /// @inheritdoc ITimelockEngine
    function getDelay() external view override returns (uint256) {
        return _delay;
    }

    /// @inheritdoc ITimelockEngine
    function getGracePeriod() external view override returns (uint256) {
        return GRACE_PERIOD;
    }

    /// @inheritdoc ITimelockEngine
    function setDelay(uint256 newDelay) external override onlyAdmin {
        if (newDelay < MIN_DELAY || newDelay > MAX_DELAY) {
            revert DelayOutOfRange(newDelay, MIN_DELAY, MAX_DELAY);
        }
        emit DelayUpdated(_delay, newDelay);
        _delay = newDelay;
    }

    receive() external payable {}
}
