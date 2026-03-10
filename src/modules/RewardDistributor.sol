// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IRewardDistributor } from "../interfaces/IRewardDistributor.sol";
import { MerkleLib }          from "../libraries/MerkleLib.sol";

interface IERC20Transfer {
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @title RewardDistributor
/// @notice Gas-efficient Merkle-based reward distribution for thousands of contributors
///
/// @dev Security properties:
///
///   DOUBLE CLAIM PREVENTION:
///     Claims are tracked in a bitmap (one bit per index). Setting and reading
///     the bit are atomic — the bitmap is updated in the same storage write as
///     the claim, before the token transfer (checks-effects-interactions).
///
///   ROOT MANIPULATION:
///     A proposed root enters a ROOT_UPDATE_DELAY (48 hours) before it can be
///     activated. This window allows governance to observe and cancel a malicious
///     root before any claims are processed against it.
///     Only one pending root at a time is allowed to prevent queue stuffing.
///
///   UPGRADE SAFETY:
///     When a root is updated, old claims are still tracked in the bitmap.
///     Indices are global and monotonically increasing across roots, so a
///     claimant who claimed under root N cannot claim the same index under root N+1.
///     If a legitimate recipient missed a prior distribution, they must be included
///     under a new index in the updated root.
///
///   REENTRANCY:
///     Bitmap is updated (setClaimed) BEFORE the ERC-20 transfer call.
///     Standard checks-effects-interactions ordering.
///
///   EMERGENCY PAUSE:
///     The admin can pause all claims in case of a critical vulnerability,
///     buying time for a fix without needing an upgrade.
contract RewardDistributor is IRewardDistributor {

    using MerkleLib for mapping(uint256 => uint256);

    // ─── Constants ────────────────────────────────────────────────────────────

    uint256 public constant ROOT_UPDATE_DELAY = 48 hours;

    // ─── State ────────────────────────────────────────────────────────────────

    address private _admin;
    bool    private _paused;
    bool    private _locked; // reentrancy guard

    // Active Merkle root — claims are verified against this
    bytes32 private _activeRoot;
    address private _activeToken;

    // Pending root (in timelock)
    PendingRoot private _pendingRoot;
    address     private _pendingToken;
    bool        private _hasPendingRoot;

    // Bitmap: wordIndex → bitmask of claimed indices
    // Each uint256 tracks 256 indices; index i → word i/256, bit i%256
    mapping(uint256 => uint256) private _claimedBitmap;

    // ─── Constructor ──────────────────────────────────────────────────────────

    constructor(address admin_) {
        require(admin_ != address(0), "RewardDistributor: zero admin");
        _admin = admin_;
    }

    // ─── Modifiers ────────────────────────────────────────────────────────────

    modifier onlyAdmin() {
        require(msg.sender == _admin, "RewardDistributor: not admin");
        _;
    }

    modifier notPaused() {
        if (_paused) revert DistributorPaused();
        _;
    }

    modifier nonReentrant() {
        require(!_locked, "RewardDistributor: reentrant call");
        _locked = true;
        _;
        _locked = false;
    }

    // ─── IRewardDistributor implementation ────────────────────────────────────

    /// @inheritdoc IRewardDistributor
    function proposeRoot(
        bytes32 root,
        uint256 totalAmount,
        address token,
        string calldata ipfsUri
    ) external override onlyAdmin {
        require(root != bytes32(0), "RewardDistributor: zero root");
        if (totalAmount == 0) revert ZeroAmount();
        if (token == address(0)) revert InvalidToken();

        uint64 validAt = uint64(block.timestamp + ROOT_UPDATE_DELAY);

        _pendingRoot  = PendingRoot({
            root:        root,
            validAt:     validAt,
            totalAmount: totalAmount,
            ipfsUri:     ipfsUri
        });
        _pendingToken     = token;
        _hasPendingRoot   = true;

        emit RootProposed(root, validAt, totalAmount);
    }

    /// @inheritdoc IRewardDistributor
    function activateRoot() external override {
        if (!_hasPendingRoot) revert NoPendingRoot();

        PendingRoot memory pending = _pendingRoot;

        if (block.timestamp < pending.validAt) {
            revert RootNotReady(pending.validAt, uint64(block.timestamp));
        }

        _activeRoot   = pending.root;
        _activeToken  = _pendingToken;
        _hasPendingRoot = false;

        // Clear pending storage to save gas on future reads
        delete _pendingRoot;
        delete _pendingToken;

        emit RootActivated(pending.root);
    }

    /// @inheritdoc IRewardDistributor
    function cancelPendingRoot() external override onlyAdmin {
        if (!_hasPendingRoot) revert NoPendingRoot();

        bytes32 root = _pendingRoot.root;
        _hasPendingRoot = false;
        delete _pendingRoot;
        delete _pendingToken;

        emit RootCancelled(root);
    }

    /// @inheritdoc IRewardDistributor
    function claim(
        uint256       index,
        address       account,
        uint256       amount,
        bytes32[] calldata proof
    ) external override notPaused nonReentrant {
        // CHECKS ──────────────────────────────────────────────────────────────

        if (_activeRoot == bytes32(0)) revert NoActiveRoot();
        if (amount == 0) revert ZeroAmount();

        // Double-claim check
        if (MerkleLib.isClaimed(_claimedBitmap, index)) {
            revert AlreadyClaimed(account, index);
        }

        // Verify the Merkle proof
        bytes32 leaf = MerkleLib.leafHash(index, account, _activeToken, amount);
        if (!MerkleLib.verify(_activeRoot, leaf, proof)) {
            revert InvalidProof(account, index);
        }

        // EFFECTS — update state before transfer ──────────────────────────────

        // This is the double-claim guard: marks the index as spent
        MerkleLib.setClaimed(_claimedBitmap, index);

        // INTERACTIONS ─────────────────────────────────────────────────────────

        bool ok = IERC20Transfer(_activeToken).transfer(account, amount);
        require(ok, "RewardDistributor: transfer failed");

        emit Claimed(account, index, _activeToken, amount);
    }

    // ─── Views ────────────────────────────────────────────────────────────────

    /// @inheritdoc IRewardDistributor
    function isClaimed(uint256 index) external view override returns (bool) {
        return MerkleLib.isClaimed(_claimedBitmap, index);
    }

    /// @inheritdoc IRewardDistributor
    function getActiveRoot() external view override returns (bytes32) {
        return _activeRoot;
    }

    /// @inheritdoc IRewardDistributor
    function getPendingRoot() external view override returns (PendingRoot memory) {
        return _pendingRoot;
    }

    /// @inheritdoc IRewardDistributor
    function isPaused() external view override returns (bool) {
        return _paused;
    }

    // ─── Admin ────────────────────────────────────────────────────────────────

    function pause() external onlyAdmin {
        _paused = true;
        emit EmergencyPause(msg.sender);
    }

    function unpause() external onlyAdmin {
        _paused = false;
        emit EmergencyUnpause(msg.sender);
    }
}
