// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IAuthorizationLayer
/// @notice EIP-712 multisig authorization with full replay protection
/// @dev Prevents: signature replay, cross-chain replay, domain collisions, malleable sigs
interface IAuthorizationLayer {

    // ─── Structs ─────────────────────────────────────────────────────────────

    /// @notice The typed data payload signers must sign
    /// @dev Bound to proposalId + expiry + signer nonce to prevent any replay vector
    struct AuthorizationRequest {
        bytes32 proposalId;
        address signer;
        uint256 nonce;      // per-signer nonce, monotonically increasing
        uint64  expiry;     // unix timestamp after which sig is invalid
    }

    // ─── Events ──────────────────────────────────────────────────────────────

    event AuthorizerAdded(address indexed authorizer);
    event AuthorizerRemoved(address indexed authorizer);
    event ThresholdUpdated(uint256 newThreshold);
    event ProposalAuthorized(bytes32 indexed proposalId, address indexed signer, uint256 nonce);
    event ProposalAuthorizationRevoked(bytes32 indexed proposalId, address indexed signer);

    // ─── Errors ──────────────────────────────────────────────────────────────

    error InvalidSignature(address recovered, address expected);
    error SignatureExpired(uint64 expiry, uint64 current);
    error NonceAlreadyUsed(address signer, uint256 nonce);
    error AlreadyAuthorized(bytes32 proposalId, address signer);
    error NotAnAuthorizer(address caller);
    error ThresholdNotMet(uint256 have, uint256 need);
    error MalleableSignature(bytes32 s);
    error InvalidSignatureLength(uint256 length);

    // ─── Core ─────────────────────────────────────────────────────────────────

    /// @notice Submit a signed authorization for a proposal
    /// @param request   The authorization payload (must match what was signed)
    /// @param signature The 65-byte ECDSA signature over the EIP-712 hash
    function authorize(AuthorizationRequest calldata request, bytes calldata signature) external;

    /// @notice Revoke a previously submitted authorization
    function revokeAuthorization(bytes32 proposalId) external;

    /// @notice Check whether threshold is met for a given proposal
    function isAuthorized(bytes32 proposalId) external view returns (bool);

    /// @notice How many authorizations a proposal currently has
    function authorizationCount(bytes32 proposalId) external view returns (uint256);

    /// @notice Current nonce for a signer (next expected nonce)
    function nonces(address signer) external view returns (uint256);

    /// @notice EIP-712 domain separator (chain-bound)
    function DOMAIN_SEPARATOR() external view returns (bytes32);

    /// @notice EIP-712 type hash for AuthorizationRequest
    function AUTHORIZATION_TYPEHASH() external view returns (bytes32);

    // ─── Admin ────────────────────────────────────────────────────────────────

    function addAuthorizer(address authorizer) external;
    function removeAuthorizer(address authorizer) external;
    function setThreshold(uint256 threshold) external;
    function isAuthorizer(address account) external view returns (bool);
    function getThreshold() external view returns (uint256);
}
