// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MerkleLib
/// @notice Merkle proof verification and O(1) bitmap double-claim prevention
/// @dev
///   The leaf format is:  keccak256(abi.encodePacked(index, account, token, amount))
///   Double-hashing the leaf (as done in some implementations) is NOT used here because
///   we use a custom leaf format that already prevents second-preimage attacks by including
///   the index. An attacker cannot present a valid intermediate node as a leaf because the
///   index would not correspond to a valid claimed position.
///
///   Bitmap design: each uint256 tracks 256 claim indices. Index i lives in:
///     word  = i / 256
///     bit   = i % 256
///   Setting and checking use bitwise AND/OR on the appropriate word.
library MerkleLib {

    // ─── Proof Verification ───────────────────────────────────────────────────

    /// @notice Verify a Merkle proof against a root
    /// @param root    The Merkle root to verify against
    /// @param leaf    The leaf hash (pre-computed by caller using `leafHash`)
    /// @param proof   Sibling hashes from leaf to root
    /// @return valid  True if proof is valid
    function verify(
        bytes32   root,
        bytes32   leaf,
        bytes32[] calldata proof
    ) internal pure returns (bool valid) {
        bytes32 computed = leaf;

        for (uint256 i; i < proof.length; ) {
            bytes32 sibling = proof[i];
            // Canonical pair ordering: smaller value goes on the left.
            // This ensures a unique path for each leaf regardless of tree shape.
            if (computed <= sibling) {
                computed = keccak256(abi.encodePacked(computed, sibling));
            } else {
                computed = keccak256(abi.encodePacked(sibling, computed));
            }
            unchecked { ++i; }
        }

        valid = (computed == root);
    }

    /// @notice Compute the leaf hash for a given claim
    /// @param index   Claim index (provides second-preimage resistance)
    /// @param account Recipient address
    /// @param token   Token contract address
    /// @param amount  Token amount
    function leafHash(
        uint256 index,
        address account,
        address token,
        uint256 amount
    ) internal pure returns (bytes32) {
        // Tight packing is deliberate: index makes every leaf unique
        return keccak256(abi.encodePacked(index, account, token, amount));
    }

    // ─── Bitmap Double-Claim Prevention ──────────────────────────────────────

    /// @notice Check whether claim at `index` has already been processed
    /// @param bitmap  Storage mapping: word index → bitmask
    /// @param index   The global claim index
    function isClaimed(
        mapping(uint256 => uint256) storage bitmap,
        uint256 index
    ) internal view returns (bool) {
        uint256 wordIndex = index >> 8;          // index / 256
        uint256 bitIndex  = index & 0xff;        // index % 256
        uint256 mask      = 1 << bitIndex;
        return (bitmap[wordIndex] & mask) != 0;
    }

    /// @notice Mark claim at `index` as processed
    /// @dev Reverts if already claimed (double-claim guard)
    function setClaimed(
        mapping(uint256 => uint256) storage bitmap,
        uint256 index
    ) internal {
        uint256 wordIndex = index >> 8;
        uint256 bitIndex  = index & 0xff;
        uint256 mask      = 1 << bitIndex;

        // Revert if already set — this is the double-claim guard
        require((bitmap[wordIndex] & mask) == 0, "MerkleLib: already claimed");

        bitmap[wordIndex] |= mask;
    }
}
