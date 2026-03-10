// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IProposalSystem } from "./IProposalSystem.sol";

/// @title ITimelockEngine
/// @notice Hash-queue-based execution engine with reentrancy and replay protection
/// @dev Resistant to: reentrancy bypass, tx replacement, timestamp manipulation, proposal replay
interface ITimelockEngine {

    // ─── Structs ─────────────────────────────────────────────────────────────

    /// @notice Entry in the execution queue
    struct QueueEntry {
        bytes32   proposalId;
        bytes32   actionsHash;  // keccak256(abi.encode(actions)) – guards against tampering
        uint64    eta;          // earliest execution timestamp
        bool      executed;
        bool      cancelled;
    }

    // ─── Events ──────────────────────────────────────────────────────────────

    event Queued(bytes32 indexed proposalId, bytes32 actionsHash, uint64 eta);
    event Executed(bytes32 indexed proposalId, uint256 actionsCount);
    event Cancelled(bytes32 indexed proposalId);
    event DelayUpdated(uint256 oldDelay, uint256 newDelay);

    // ─── Errors ──────────────────────────────────────────────────────────────

    error NotQueued(bytes32 proposalId);
    error AlreadyQueued(bytes32 proposalId);
    error AlreadyExecuted(bytes32 proposalId);
    error AlreadyCancelled(bytes32 proposalId);
    error TooEarly(bytes32 proposalId, uint64 eta, uint64 current);
    error GracePeriodExpired(bytes32 proposalId, uint64 deadline);
    error ActionsHashMismatch(bytes32 expected, bytes32 provided);
    error DelayOutOfRange(uint256 given, uint256 min, uint256 max);
    error ExecutionFailed(bytes32 proposalId, uint256 actionIndex, bytes returnData);

    // ─── Core ─────────────────────────────────────────────────────────────────

    /// @notice Enqueue a proposal for delayed execution
    /// @return eta The earliest timestamp at which execution may proceed
    function enqueue(
        bytes32                     proposalId,
        IProposalSystem.Action[] memory actions
    ) external returns (uint64 eta);

    /// @notice Execute a queued proposal once its eta has passed
    function execute(
        bytes32                     proposalId,
        IProposalSystem.Action[] memory actions
    ) external payable;

    /// @notice Cancel a queued proposal before execution
    function cancel(bytes32 proposalId) external;

    // ─── Views ────────────────────────────────────────────────────────────────

    function getEntry(bytes32 proposalId) external view returns (QueueEntry memory);
    function isQueued(bytes32 proposalId) external view returns (bool);
    function getDelay() external view returns (uint256);
    function getGracePeriod() external view returns (uint256);

    // ─── Admin ────────────────────────────────────────────────────────────────

    function setDelay(uint256 newDelay) external;
}
