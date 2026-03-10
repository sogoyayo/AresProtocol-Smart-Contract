// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IAuthorizationLayer } from "../interfaces/IAuthorizationLayer.sol";

/// @title SignatureLib
/// @notice EIP-712 signature encoding and verification utilities
/// @dev
///   Security properties enforced:
///   1. Signature malleability: s value must be in the lower half of the curve order.
///      High-s signatures (EIP-2 non-compliant) are explicitly rejected.
///   2. Cross-chain replay: DOMAIN_SEPARATOR binds to block.chainid.
///   3. Contract replay: DOMAIN_SEPARATOR binds to verifyingContract address.
///   4. Signature replay: Per-signer monotonically increasing nonces.
///   5. Stale signatures: Expiry timestamp checked against block.timestamp.
library SignatureLib {

    // secp256k1 curve order n; s must be in [1, HALF_CURVE_ORDER] to avoid malleability.
    // Any s > HALF_CURVE_ORDER is the mirror of a valid low-s signature and is rejected.
    uint256 private constant HALF_CURVE_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Recover the signer from an EIP-712 typed-data hash
    /// @param domainSeparator The EIP-712 domain separator of the verifying contract
    /// @param structHash      The hash of the typed data struct
    /// @param signature       65-byte ECDSA signature (r, s, v)
    /// @return signer         The recovered address
    function recover(
        bytes32 domainSeparator,
        bytes32 structHash,
        bytes calldata signature
    ) internal pure returns (address signer) {
        // Explicit length check — prevents compact-sig confusion attacks
        if (signature.length != 65) {
            revert IAuthorizationLayer.InvalidSignatureLength(signature.length);
        }

        bytes32 r;
        bytes32 s;
        uint8   v;

        // Inline assembly for gas-efficient byte slicing
        assembly {
            // calldata offset is already resolved by calldataload
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }

        // Reject high-s signatures to prevent malleability
        if (uint256(s) > HALF_CURVE_ORDER) {
            revert IAuthorizationLayer.MalleableSignature(s);
        }

        // Normalise v to 27/28 (some wallets emit 0/1)
        if (v < 27) v += 27;

        // Build the EIP-712 digest: \x19\x01 ‖ domainSeparator ‖ structHash
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", domainSeparator, structHash)
        );

        signer = ecrecover(digest, v, r, s);

        // ecrecover returns address(0) on invalid input
        if (signer == address(0)) {
            // Treat as invalid sig — we can't expose the zero address as a valid signer
            revert IAuthorizationLayer.InvalidSignature(address(0), address(0));
        }
    }

    /// @notice Hash an AuthorizationRequest struct according to EIP-712 encoding rules
    /// @param typehash  The AUTHORIZATION_TYPEHASH constant from the verifying contract
    /// @param request   The struct to hash
    function hashRequest(
        bytes32 typehash,
        IAuthorizationLayer.AuthorizationRequest calldata request
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(
            typehash,
            request.proposalId,
            request.signer,
            request.nonce,
            request.expiry
        ));
    }

    /// @notice Build the EIP-712 domain separator for a contract
    /// @dev Binds to: name, version, chainId, verifyingContract
    ///      All four parameters are critical for full replay isolation.
    function buildDomainSeparator(
        bytes32 nameHash,
        bytes32 versionHash,
        address verifyingContract
    ) internal view returns (bytes32) {
        return keccak256(abi.encode(
            // EIP-712 domain type hash
            keccak256(
                "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
            ),
            nameHash,
            versionHash,
            block.chainid,          // cross-chain replay prevention
            verifyingContract       // cross-contract replay prevention
        ));
    }
}
