// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IGovernanceGuard
/// @notice Economic attack mitigation layer for the ARES treasury
/// @dev Defends against: flash-loan governance attacks, treasury drain, proposal griefing
interface IGovernanceGuard {

    // ─── Structs ─────────────────────────────────────────────────────────────

    /// @notice Tracks rolling drain window per token
    struct DrainWindow {
        uint256 amountDrained;
        uint64  windowStart;
    }

    // ─── Events ──────────────────────────────────────────────────────────────

    event DrainRecorded(address indexed token, uint256 amount, uint256 windowTotal);
    event DrainLimitUpdated(address indexed token, uint256 newLimit);
    event ProposalStakeDeposited(address indexed proposer, uint256 amount);
    event ProposalStakeSlashed(address indexed proposer, bytes32 indexed proposalId, uint256 amount);
    event ProposalStakeRefunded(address indexed proposer, bytes32 indexed proposalId, uint256 amount);
    event SnapshotRecorded(address indexed account, uint256 blockNumber, uint256 votingPower);

    // ─── Errors ──────────────────────────────────────────────────────────────

    error DrainLimitExceeded(address token, uint256 requested, uint256 remaining);
    error InsufficientStake(uint256 provided, uint256 required);
    error CooldownActive(address proposer, uint64 availableAt);
    error SnapshotInFuture(uint256 snapshotBlock, uint256 currentBlock);
    error VotingPowerNotSufficient(address account, uint256 power, uint256 required);

    // ─── Core ─────────────────────────────────────────────────────────────────

    /// @notice Record a treasury outflow — reverts if 24h drain cap exceeded
    /// @param token   Token being transferred (address(0) for ETH)
    /// @param amount  Amount being transferred
    function recordDrain(address token, uint256 amount) external;

    /// @notice Validate and record that a proposer has posted sufficient stake
    // function validateProposerStake(address proposer, bytes32 proposalId) external;
    function validateProposerStake(address proposer, bytes32 proposalId) external payable;

    /// @notice Slash stake of a proposer whose proposal was cancelled as malicious
    function slashStake(address proposer, bytes32 proposalId) external;

    /// @notice Refund stake after a proposal is executed or legitimately cancelled
    function refundStake(address proposer, bytes32 proposalId) external;

    /// @notice Validate that `account` had sufficient voting power at `snapshotBlock`
    /// @dev Uses historical snapshot — immune to flash loans
    function validateVotingPower(
        address account,
        uint256 snapshotBlock,
        uint256 requiredPower
    ) external view;

    // ─── Views ────────────────────────────────────────────────────────────────

    /// @notice Returns how much of the drain cap has been consumed in the current window
    function drainedInWindow(address token) external view returns (uint256);

    /// @notice Returns remaining drain allowance for a token in the current window
    function remainingDrainAllowance(address token) external view returns (uint256);

    /// @notice Returns the stake amount posted by a proposer for a given proposal
    function stakeOf(address proposer, bytes32 proposalId) external view returns (uint256);

    /// @notice Returns the next timestamp when a proposer can submit another proposal
    function nextProposalTime(address proposer) external view returns (uint64);

    // ─── Admin ────────────────────────────────────────────────────────────────

    function setDrainLimit(address token, uint256 limit) external;
    function setRequiredStake(uint256 amount) external;
    function setProposalCooldown(uint64 duration) external;
}
