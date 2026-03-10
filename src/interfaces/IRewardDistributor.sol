// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IRewardDistributor
/// @notice Gas-efficient Merkle-based reward distribution with bitmap double-claim prevention
interface IRewardDistributor {

    // ─── Structs ─────────────────────────────────────────────────────────────

    /// @notice A pending root update (subject to its own timelock)
    struct PendingRoot {
        bytes32 root;
        uint64  validAt;    // when this root becomes active
        uint256 totalAmount;
        string  ipfsUri;    // off-chain leaf data
    }

    // ─── Events ──────────────────────────────────────────────────────────────

    event RootProposed(bytes32 indexed root, uint64 validAt, uint256 totalAmount);
    event RootActivated(bytes32 indexed root);
    event RootCancelled(bytes32 indexed root);
    event Claimed(address indexed account, uint256 index, address token, uint256 amount);
    event EmergencyPause(address indexed by);
    event EmergencyUnpause(address indexed by);

    // ─── Errors ──────────────────────────────────────────────────────────────

    error AlreadyClaimed(address account, uint256 index);
    error InvalidProof(address account, uint256 index);
    error NoActiveRoot();
    error RootNotReady(uint64 validAt, uint64 current);
    error NoPendingRoot();
    error DistributorPaused();
    error ZeroAmount();
    error InvalidToken();

    // ─── Core ─────────────────────────────────────────────────────────────────

    /// @notice Propose a new Merkle root (enters timelock before becoming active)
    function proposeRoot(
        bytes32 root,
        uint256 totalAmount,
        address token,
        string  calldata ipfsUri
    ) external;

    /// @notice Activate a proposed root after its timelock has passed
    function activateRoot() external;

    /// @notice Cancel a pending root before it becomes active
    function cancelPendingRoot() external;

    /// @notice Claim tokens for a given account and index
    /// @param index     Position in the Merkle tree (used for bitmap dedup)
    /// @param account   Recipient address
    /// @param amount    Token amount to claim
    /// @param proof     Merkle proof for this leaf
    function claim(
        uint256       index,
        address       account,
        uint256       amount,
        bytes32[] calldata proof
    ) external;

    // ─── Views ────────────────────────────────────────────────────────────────

    function isClaimed(uint256 index) external view returns (bool);
    function getActiveRoot() external view returns (bytes32);
    function getPendingRoot() external view returns (PendingRoot memory);
    function isPaused() external view returns (bool);
}
