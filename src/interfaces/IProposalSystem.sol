// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IProposalSystem
/// @notice Interface for the ARES treasury proposal lifecycle manager
/// @dev Proposals follow a strict state machine: DRAFT → ACTIVE → APPROVED → QUEUED → EXECUTED | CANCELLED | EXPIRED
interface IProposalSystem {
    // ─── Enums ───────────────────────────────────────────────────────────────

    /// @notice All possible states a proposal can occupy
    enum ProposalState {
        NONE, // 0 – does not exist
        DRAFT, // 1 – submitted, in commit phase (cannot be approved yet)
        ACTIVE, // 2 – commit phase passed, accepting approvals
        APPROVED, // 3 – threshold met, ready to queue
        QUEUED, // 4 – entered the timelock
        EXECUTED, // 5 – successfully run
        CANCELLED, // 6 – cancelled by proposer or guardian
        EXPIRED // 7 – timelock grace window lapsed
    }

    // ─── Structs ─────────────────────────────────────────────────────────────

    /// @notice A single executable action bundled inside a proposal
    struct Action {
        address target;
        uint256 value;
        bytes data;
    }

    /// @notice Full proposal record stored on-chain
    struct Proposal {
        bytes32 id;
        address proposer;
        Action[] actions;
        uint64 createdAt; // block timestamp at submission
        uint64 activeAt; // timestamp when commit phase ends
        uint64 queuedAt; // timestamp when queued into timelock
        uint256 snapshotBlock; // block number for voting-power snapshot
        ProposalState state;
        bytes32 descriptionHash;
    }

    // ─── Events ──────────────────────────────────────────────────────────────

    event ProposalCreated(
        bytes32 indexed id,
        address indexed proposer,
        uint256 snapshotBlock
    );
    event ProposalActivated(bytes32 indexed id);
    event ProposalApproved(bytes32 indexed id);
    event ProposalQueued(bytes32 indexed id, uint64 eta);
    event ProposalExecuted(bytes32 indexed id);
    event ProposalCancelled(bytes32 indexed id, address indexed by);
    event ProposalExpired(bytes32 indexed id);

    // ─── Errors ──────────────────────────────────────────────────────────────

    error InvalidState(
        bytes32 id,
        ProposalState current,
        ProposalState required
    );
    error CommitPhaseActive(bytes32 id, uint64 activeAt);
    error ProposalAlreadyExists(bytes32 id);
    error UnauthorizedCanceller(address caller);
    error EmptyActionSet();
    error TooManyActions(uint256 given, uint256 max);

    // ─── Core functions ───────────────────────────────────────────────────────

    /// @notice Submit a new proposal (enters DRAFT / commit phase)
    // function propose(
    //     Action[] calldata actions,
    //     string  calldata  description
    // ) external returns (bytes32 proposalId);
    function propose(
        Action[] calldata actions,
        string calldata description
    ) external payable returns (bytes32 proposalId);

    /// @notice Advance a proposal from DRAFT → ACTIVE once commit delay has passed
    function activate(bytes32 proposalId) external;

    /// @notice Mark proposal as APPROVED after sufficient authorizations collected
    function approve(bytes32 proposalId) external;

    /// @notice Move an APPROVED proposal into the timelock queue
    function queue(bytes32 proposalId) external returns (uint64 eta);

    /// @notice Execute a QUEUED proposal after its timelock has expired
    function execute(bytes32 proposalId) external payable;

    /// @notice Cancel a proposal (proposer or guardian only)
    function cancel(bytes32 proposalId) external;

    // ─── Views ───────────────────────────────────────────────────────────────

    function getProposal(
        bytes32 proposalId
    ) external view returns (Proposal memory);

    function getState(bytes32 proposalId) external view returns (ProposalState);

    function hashProposal(
        Action[] calldata actions,
        bytes32 descriptionHash
    ) external pure returns (bytes32);
}
