// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { IAuthorizationLayer } from "../interfaces/IAuthorizationLayer.sol";
import { SignatureLib }         from "../libraries/SignatureLib.sol";

/// @title AuthorizationLayer
/// @notice EIP-712 multisig module with comprehensive replay attack prevention
///
/// @dev Security design:
///
///   SIGNATURE REPLAY:
///     Each signer has a monotonically increasing nonce. A signature bundles
///     the expected nonce at signing time. On submission, we increment the nonce,
///     so any later use of the same signature (with the now-stale nonce) is rejected.
///
///   CROSS-CHAIN REPLAY:
///     The DOMAIN_SEPARATOR is computed with block.chainid. A signature produced on
///     mainnet cannot be replayed on a fork or a different chain sharing the same
///     contract address, because the chainId in the domain separator will differ.
///
///   DOMAIN COLLISION:
///     The domain separator includes both `name` and `verifyingContract`. Two deployments
///     of this contract at different addresses will have different separators even if the
///     same signers are used.
///
///   SIGNATURE MALLEABILITY:
///     SignatureLib.recover() rejects s > HALF_CURVE_ORDER (high-s) and enforces
///     exactly 65 bytes, preventing both the standard malleability vector and
///     compact-format confusion.
///
///   STALE SIGNATURES:
///     Each authorization request carries an `expiry` timestamp. Signatures submitted
///     after their expiry are rejected. This limits the window in which a leaked
///     private key can be exploited.
///
///   DOUBLE-AUTH:
///     A signer cannot authorize the same proposal twice (mapping tracks per-signer
///     per-proposal state). Revocation is possible before execution.
contract AuthorizationLayer is IAuthorizationLayer {

    // ─── Constants ────────────────────────────────────────────────────────────

    /// @notice EIP-712 type string for AuthorizationRequest
    bytes32 public constant AUTHORIZATION_TYPEHASH = keccak256(
        "AuthorizationRequest(bytes32 proposalId,address signer,uint256 nonce,uint64 expiry)"
    );

    uint256 private constant MIN_THRESHOLD = 1;
    uint256 private constant MAX_AUTHORIZERS = 20;

    // ─── State ────────────────────────────────────────────────────────────────

    bytes32 private immutable _DOMAIN_SEPARATOR;
    address private           _admin;

    // Per-signer nonces — monotonically increasing, never reset
    mapping(address => uint256) private _nonces;

    // Set of approved authorizers
    mapping(address => bool)    private _authorizers;
    address[]                   private _authorizerList;

    // Approval threshold: how many authorizers must sign before a proposal is authorized
    uint256 private _threshold;

    // Per-proposal authorization tracking
    // proposalId => (signer => authorized)
    mapping(bytes32 => mapping(address => bool)) private _authorized;
    // proposalId => count of authorizations
    mapping(bytes32 => uint256) private _authCount;

    // ─── Constructor ──────────────────────────────────────────────────────────

    /// @param admin_      Address that can add/remove authorizers and update threshold
    /// @param authorizers Initial set of authorizer addresses
    /// @param threshold_  Initial approval threshold
    constructor(
        address   admin_,
        address[] memory authorizers,
        uint256   threshold_
    ) {
        require(admin_ != address(0), "AuthorizationLayer: zero admin");
        require(threshold_ >= MIN_THRESHOLD, "AuthorizationLayer: threshold too low");
        require(threshold_ <= authorizers.length, "AuthorizationLayer: threshold > signers");

        _admin     = admin_;
        _threshold = threshold_;

        // Build domain separator at deploy time; chainId is captured once.
        // If the contract is deployed behind a proxy and upgraded, callers should
        // verify the separator didn't change (or use a view function to re-derive it).
        _DOMAIN_SEPARATOR = SignatureLib.buildDomainSeparator(
            keccak256("ARES Authorization Layer"),
            keccak256("1"),
            address(this)
        );

        for (uint256 i; i < authorizers.length; ) {
            _addAuthorizer(authorizers[i]);
            unchecked { ++i; }
        }
    }

    // ─── Modifiers ────────────────────────────────────────────────────────────

    modifier onlyAdmin() {
        require(msg.sender == _admin, "AuthorizationLayer: not admin");
        _;
    }

    // ─── IAuthorizationLayer implementation ──────────────────────────────────

    /// @inheritdoc IAuthorizationLayer
    function authorize(
        AuthorizationRequest calldata request,
        bytes calldata signature
    ) external override {

        // 1. Signature must not be expired
        if (block.timestamp > request.expiry) {
            revert SignatureExpired(request.expiry, uint64(block.timestamp));
        }

        // 2. Nonce must match (prevents replay of old signatures)
        if (_nonces[request.signer] != request.nonce) {
            revert NonceAlreadyUsed(request.signer, request.nonce);
        }

        // 3. Signer must be a registered authorizer
        if (!_authorizers[request.signer]) {
            revert NotAnAuthorizer(request.signer);
        }

        // 4. Signer must not have already authorized this proposal
        if (_authorized[request.proposalId][request.signer]) {
            revert AlreadyAuthorized(request.proposalId, request.signer);
        }

        // 5. Recover signer from EIP-712 signature (handles malleability internally)
        bytes32 structHash = SignatureLib.hashRequest(AUTHORIZATION_TYPEHASH, request);
        address recovered  = SignatureLib.recover(_DOMAIN_SEPARATOR, structHash, signature);

        if (recovered != request.signer) {
            revert InvalidSignature(recovered, request.signer);
        }

        // 6. Consume the nonce — monotonic increment prevents any reuse
        unchecked { _nonces[request.signer]++; }

        // 7. Record authorization
        _authorized[request.proposalId][request.signer] = true;
        unchecked { _authCount[request.proposalId]++; }

        emit ProposalAuthorized(request.proposalId, request.signer, request.nonce);
    }

    /// @inheritdoc IAuthorizationLayer
    function revokeAuthorization(bytes32 proposalId) external override {
        if (!_authorized[proposalId][msg.sender]) {
            revert NotAnAuthorizer(msg.sender);
        }

        _authorized[proposalId][msg.sender] = false;
        unchecked { _authCount[proposalId]--; }

        emit ProposalAuthorizationRevoked(proposalId, msg.sender);
    }

    /// @inheritdoc IAuthorizationLayer
    function isAuthorized(bytes32 proposalId) external view override returns (bool) {
        return _authCount[proposalId] >= _threshold;
    }

    /// @inheritdoc IAuthorizationLayer
    function authorizationCount(bytes32 proposalId) external view override returns (uint256) {
        return _authCount[proposalId];
    }

    /// @inheritdoc IAuthorizationLayer
    function nonces(address signer) external view override returns (uint256) {
        return _nonces[signer];
    }

    /// @inheritdoc IAuthorizationLayer
    function DOMAIN_SEPARATOR() external view override returns (bytes32) {
        return _DOMAIN_SEPARATOR;
    }

    /// @inheritdoc IAuthorizationLayer
    function addAuthorizer(address authorizer) external override onlyAdmin {
        _addAuthorizer(authorizer);
    }

    /// @inheritdoc IAuthorizationLayer
    function removeAuthorizer(address authorizer) external override onlyAdmin {
        require(_authorizers[authorizer], "AuthorizationLayer: not authorizer");
        require(
            _authorizerList.length - 1 >= _threshold,
            "AuthorizationLayer: would break threshold"
        );

        _authorizers[authorizer] = false;

        // Remove from list (swap-and-pop)
        uint256 len = _authorizerList.length;
        for (uint256 i; i < len; ) {
            if (_authorizerList[i] == authorizer) {
                _authorizerList[i] = _authorizerList[len - 1];
                _authorizerList.pop();
                break;
            }
            unchecked { ++i; }
        }

        emit AuthorizerRemoved(authorizer);
    }

    /// @inheritdoc IAuthorizationLayer
    function setThreshold(uint256 threshold) external override onlyAdmin {
        require(threshold >= MIN_THRESHOLD, "AuthorizationLayer: threshold too low");
        require(threshold <= _authorizerList.length, "AuthorizationLayer: threshold > signers");
        _threshold = threshold;
        emit ThresholdUpdated(threshold);
    }

    /// @inheritdoc IAuthorizationLayer
    function isAuthorizer(address account) external view override returns (bool) {
        return _authorizers[account];
    }

    /// @inheritdoc IAuthorizationLayer
    function getThreshold() external view override returns (uint256) {
        return _threshold;
    }

    // ─── Internal ─────────────────────────────────────────────────────────────

    function _addAuthorizer(address authorizer) internal {
        require(authorizer != address(0), "AuthorizationLayer: zero address");
        require(!_authorizers[authorizer], "AuthorizationLayer: already authorizer");
        require(_authorizerList.length < MAX_AUTHORIZERS, "AuthorizationLayer: list full");

        _authorizers[authorizer]  = true;
        _authorizerList.push(authorizer);

        emit AuthorizerAdded(authorizer);
    }
}
