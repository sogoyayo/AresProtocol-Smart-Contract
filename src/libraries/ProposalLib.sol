// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IProposalSystem } from "../interfaces/IProposalSystem.sol";

/// @title ProposalLib
/// @notice Utilities for proposal ID computation and state transition validation
/// @dev Proposal IDs are deterministic hashes of their content.
///      This means identical proposals produce identical IDs — which is intentional:
///      if a proposal is cancelled and re-submitted unchanged, it gets the same ID and
///      the old execution record blocks it (preventing proposal replay across epochs).
///      To re-propose the same actions legitimately, the proposer must change the
///      description (e.g. add a version or salt) which changes the descriptionHash.
library ProposalLib {

    /// @notice Compute the canonical proposal ID
    /// @dev ID = keccak256(abi.encode(actions, descriptionHash))
    ///      The descriptionHash is included to prevent two proposals with identical
    ///      actions but different intent from colliding.
    function computeId(
        IProposalSystem.Action[] calldata actions,
        bytes32 descriptionHash
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(_encodeActionsCalldata(actions), descriptionHash));
    }

    /// @notice Compute the hash of an actions array (used by TimelockEngine to verify integrity)
    function hashActions(
        IProposalSystem.Action[] memory actions
    ) internal pure returns (bytes32) {
        return keccak256(_encodeActionsMemory(actions));
    }

    /// @notice Verify that a state transition is legal
    /// @dev Reverts with InvalidState if the transition is not allowed
    function assertTransition(
        bytes32 id,
        IProposalSystem.ProposalState current,
        IProposalSystem.ProposalState required
    ) internal pure {
        if (current != required) {
            revert IProposalSystem.InvalidState(id, current, required);
        }
    }

    // ─── Private ─────────────────────────────────────────────────────────────

    /// @dev ABI-encode a calldata actions array into bytes for hashing
    function _encodeActionsCalldata(
        IProposalSystem.Action[] calldata actions
    ) private pure returns (bytes memory) {
        bytes memory encoded;
        for (uint256 i; i < actions.length; ) {
            encoded = abi.encodePacked(
                encoded,
                abi.encode(actions[i].target, actions[i].value, actions[i].data)
            );
            unchecked { ++i; }
        }
        return encoded;
    }

    /// @dev ABI-encode a memory actions array into bytes for hashing
    function _encodeActionsMemory(
        IProposalSystem.Action[] memory actions
    ) private pure returns (bytes memory) {
        bytes memory encoded;
        for (uint256 i; i < actions.length; ) {
            encoded = abi.encodePacked(
                encoded,
                abi.encode(actions[i].target, actions[i].value, actions[i].data)
            );
            unchecked { ++i; }
        }
        return encoded;
    }
}
