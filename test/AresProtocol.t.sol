// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "forge-std/console2.sol";

import { AuthorizationLayer } from "../src/modules/AuthorizationLayer.sol";
import { TimelockEngine }     from "../src/modules/TimelockEngine.sol";
import { RewardDistributor }  from "../src/modules/RewardDistributor.sol";
import { GovernanceGuard }    from "../src/modules/GovernanceGuard.sol";
import { AresTreasury }       from "../src/core/AresTreasury.sol";
import { IProposalSystem }    from "../src/interfaces/IProposalSystem.sol";
import { IAuthorizationLayer } from "../src/interfaces/IAuthorizationLayer.sol";
import { MerkleLib }           from "../src/libraries/MerkleLib.sol";
import { MockERC20 }           from "./mocks/MockERC20.sol";
import { MaliciousReentrant }  from "./mocks/MaliciousReentrant.sol";

/// @title AresProtocolTest
/// @notice Comprehensive test suite: functional tests + ≥8 negative/exploit tests
contract AresProtocolTest is Test {

    // ─── Actors ───────────────────────────────────────────────────────────────

    address internal governance  = address(0xAA01);
    address internal guardian    = address(0xAA02);
    address internal proposer    = address(0xAA03);
    address internal recipient   = address(0xAA04);
    address internal attacker    = address(0xAA05);

    // Authorizer private keys (for EIP-712 signing)
    uint256 internal auth1Pk = 0x1111;
    uint256 internal auth2Pk = 0x2222;
    uint256 internal auth3Pk = 0x3333;
    address internal auth1;
    address internal auth2;
    address internal auth3;

    // ─── Contracts ────────────────────────────────────────────────────────────

    AuthorizationLayer internal authLayer;
    TimelockEngine     internal timelockEngine;
    RewardDistributor  internal distributor;
    GovernanceGuard    internal govGuard;
    AresTreasury       internal treasury;
    MockERC20          internal token;
    MaliciousReentrant internal malicious;

    // ─── Constants ────────────────────────────────────────────────────────────

    uint256 internal constant REQUIRED_STAKE = 0.1 ether;
    uint64  internal constant COOLDOWN       = 1 hours;
    uint256 internal constant TIMELOCK_DELAY = 2 days;

    // ─── Setup ────────────────────────────────────────────────────────────────

    function setUp() public {
        auth1 = vm.addr(auth1Pk);
        auth2 = vm.addr(auth2Pk);
        auth3 = vm.addr(auth3Pk);

        // Fund actors
        vm.deal(proposer,  10 ether);
        vm.deal(attacker,  10 ether);
        vm.deal(governance, 5 ether);

        // Deploy token
        token = new MockERC20();

        // Deploy modules
        address[] memory authorizers = new address[](3);
        authorizers[0] = auth1;
        authorizers[1] = auth2;
        authorizers[2] = auth3;

        authLayer = new AuthorizationLayer(governance, authorizers, 2); // 2-of-3

        timelockEngine = new TimelockEngine(
            address(0), // admin set to treasury after deployment
            TIMELOCK_DELAY
        );

        distributor = new RewardDistributor(governance);

        govGuard = new GovernanceGuard(
            governance,
            address(0), // no voting token for simplicity
            REQUIRED_STAKE,
            COOLDOWN
        );

        // Deploy treasury (needs module addresses)
        // We deploy with governance as the timelock admin temporarily
        TimelockEngine tempTimelock = new TimelockEngine(governance, TIMELOCK_DELAY);
        GovernanceGuard tempGuard   = new GovernanceGuard(
            governance,
            address(0),
            REQUIRED_STAKE,
            COOLDOWN
        );

        treasury = new AresTreasury(
            governance,
            guardian,
            address(authLayer),
            address(tempTimelock),
            address(tempGuard)
        );

        // Wire guard protocol address
        vm.prank(governance);
        tempGuard.setProtocolCore(address(treasury));

        // Re-point for convenience in tests
        timelockEngine = tempTimelock;
        govGuard       = tempGuard;

        malicious = new MaliciousReentrant();

        // Fund the treasury for ETH proposals
        vm.deal(address(timelockEngine), 5 ether);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  FUNCTIONAL TESTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Test 1 — Full proposal lifecycle: propose → activate → approve → queue → execute
    function test_ProposalLifecycle_HappyPath() public {
        // 1. Propose
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0.5 ether);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Send 0.5 ETH to contributor");

        assertEq(uint256(treasury.getState(id)), uint256(IProposalSystem.ProposalState.DRAFT));

        // 2. Activate (after commit delay)
        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id);
        assertEq(uint256(treasury.getState(id)), uint256(IProposalSystem.ProposalState.ACTIVE));

        // 3. Authorize with 2-of-3 signers
        _authorizeProposal(id, auth1Pk, auth1);
        _authorizeProposal(id, auth2Pk, auth2);

        // 4. Approve (threshold met)
        treasury.approve(id);
        assertEq(uint256(treasury.getState(id)), uint256(IProposalSystem.ProposalState.APPROVED));

        // 5. Queue into timelock
        vm.prank(governance);
        uint64 eta = treasury.queue(id);
        assertEq(uint256(treasury.getState(id)), uint256(IProposalSystem.ProposalState.QUEUED));
        assertGt(eta, uint64(block.timestamp));

        // 6. Execute after timelock delay
        vm.warp(eta + 1);
        vm.deal(address(timelockEngine), 5 ether); // ensure timelock has ETH

        uint256 recipientBefore = recipient.balance;

        vm.prank(governance);
        treasury.execute{ value: 0 }(id);

        assertEq(uint256(treasury.getState(id)), uint256(IProposalSystem.ProposalState.EXECUTED));
        assertEq(recipient.balance, recipientBefore + 0.5 ether);
    }

    /// @notice Test 2 — Signature verification with correct EIP-712 data
    function test_SignatureVerification_Valid() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0.1 ether);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Test sig");

        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id);

        // Build EIP-712 signed authorization for auth1
        uint256 currentNonce = authLayer.nonces(auth1);
        bytes32 structHash = keccak256(abi.encode(
            authLayer.AUTHORIZATION_TYPEHASH(),
            id,
            auth1,
            currentNonce,
            uint64(block.timestamp + 1 hours)
        ));
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01",
            authLayer.DOMAIN_SEPARATOR(),
            structHash
        ));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(auth1Pk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        IAuthorizationLayer.AuthorizationRequest memory req = IAuthorizationLayer.AuthorizationRequest({
            proposalId: id,
            signer:     auth1,
            nonce:      currentNonce,
            expiry:     uint64(block.timestamp + 1 hours)
        });

        authLayer.authorize(req, sig);
        assertEq(authLayer.authorizationCount(id), 1);
        assertEq(authLayer.nonces(auth1), currentNonce + 1);
    }

    /// @notice Test 3 — Timelock delay is enforced (cannot execute before eta)
    function test_TimelockDelay_Enforced() public {
        (bytes32 id, uint64 eta) = _createQueuedProposal();

        // Try to execute BEFORE eta — should revert
        vm.warp(eta - 1);
        vm.prank(governance);
        vm.expectRevert(
            abi.encodeWithSelector(
                ITimelockEngine.TooEarly.selector,
                id,
                eta,
                uint64(block.timestamp)
            )
        );
        treasury.execute(id);
    }

    /// @notice Test 4 — Merkle reward claiming (happy path)
    function test_RewardClaim_ValidProof() public {
        // Build a minimal 2-leaf Merkle tree
        // Leaf 0: recipient claims 100 tokens
        // Leaf 1: some other address claims 200 tokens

        address otherAddr = address(0xBEEF);
        uint256 amount0   = 100 ether;
        uint256 amount1   = 200 ether;

        bytes32 leaf0 = MerkleLib.leafHash(0, recipient, address(token), amount0);
        bytes32 leaf1 = MerkleLib.leafHash(1, otherAddr, address(token), amount1);

        // Build root: canonical pair ordering
        bytes32 root;
        bytes32[] memory proof0 = new bytes32[](1);
        if (leaf0 <= leaf1) {
            root = keccak256(abi.encodePacked(leaf0, leaf1));
            proof0[0] = leaf1;
        } else {
            root = keccak256(abi.encodePacked(leaf1, leaf0));
            proof0[0] = leaf1;
        }

        // Fund distributor
        token.mint(address(distributor), 300 ether);

        // Propose and activate root
        vm.prank(governance);
        distributor.proposeRoot(root, 300 ether, address(token), "ipfs://test");

        vm.warp(block.timestamp + distributor.ROOT_UPDATE_DELAY() + 1);
        distributor.activateRoot();

        assertEq(distributor.getActiveRoot(), root);

        // Claim
        uint256 before = token.balanceOf(recipient);
        distributor.claim(0, recipient, amount0, proof0);
        assertEq(token.balanceOf(recipient), before + amount0);

        // Verify bitmap was set
        assertTrue(distributor.isClaimed(0));
    }

    /// @notice Test 5 — GovernanceGuard drain limit enforcement
    function test_DrainLimit_Enforced() public {
        vm.prank(governance);
        govGuard.setDrainLimit(address(0), 1 ether); // max 1 ETH per 24h

        // First drain: 0.8 ETH — should succeed
        vm.prank(address(treasury));
        govGuard.recordDrain(address(0), 0.8 ether);

        // Second drain: 0.5 ETH — would exceed limit
        vm.prank(address(treasury));
        vm.expectRevert(
            abi.encodeWithSelector(
                IGovernanceGuard.DrainLimitExceeded.selector,
                address(0),
                0.5 ether,
                0.2 ether  // remaining
            )
        );
        govGuard.recordDrain(address(0), 0.5 ether);
    }

    /// @notice Test 6 — Proposer stake is refunded on legitimate execution
    function test_StakeRefunded_OnExecution() public {
        uint256 balanceBefore = proposer.balance;

        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Stake refund test");

        // Proposer's balance decreased by stake
        assertEq(proposer.balance, balanceBefore - REQUIRED_STAKE);

        // Progress through full lifecycle
        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id);
        _authorizeProposal(id, auth1Pk, auth1);
        _authorizeProposal(id, auth2Pk, auth2);
        treasury.approve(id);

        vm.prank(governance);
        uint64 eta = treasury.queue(id);

        vm.warp(eta + 1);
        vm.prank(governance);
        treasury.execute(id);

        // Stake should be fully refunded
        assertEq(proposer.balance, balanceBefore);
    }

    /// @notice Test 7 — Proposal cancellation by proposer (legitimate)
    function test_Cancel_ByProposer_RefundsStake() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "To be cancelled");

        uint256 balanceBefore = proposer.balance;

        vm.prank(proposer);
        treasury.cancel(id);

        assertEq(uint256(treasury.getState(id)), uint256(IProposalSystem.ProposalState.CANCELLED));
        assertEq(proposer.balance, balanceBefore + REQUIRED_STAKE);
    }

    /// @notice Test 8 — Guardian can cancel and slashes stake
    function test_Cancel_ByGuardian_SlashesStake() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Malicious proposal");

        uint256 guardianBalanceBefore = governance.balance; // stake goes to admin

        vm.prank(guardian);
        treasury.cancel(id);

        assertEq(uint256(treasury.getState(id)), uint256(IProposalSystem.ProposalState.CANCELLED));
        // Governance (admin) should receive the slashed stake
        assertGt(governance.balance, guardianBalanceBefore);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  NEGATIVE / EXPLOIT TESTS  (≥ 8 required)
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice EXPLOIT-1 — Reentrancy attack during execution is blocked
    function test_Exploit_Reentrancy_Blocked() public {
        // Arm the malicious contract: when it receives ETH, it will try to re-execute
        bytes memory attackCalldata = abi.encodeWithSignature("execute(bytes32)", bytes32(0));
        malicious.arm(address(timelockEngine), attackCalldata);

        // Create a proposal that sends ETH to the malicious contract
        IProposalSystem.Action[] memory actions = new IProposalSystem.Action[](1);
        actions[0] = IProposalSystem.Action({
            target: address(malicious),
            value:  0.1 ether,
            data:   ""
        });

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Reentrancy attack");

        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id);
        _authorizeProposal(id, auth1Pk, auth1);
        _authorizeProposal(id, auth2Pk, auth2);
        treasury.approve(id);

        vm.prank(governance);
        uint64 eta = treasury.queue(id);
        vm.warp(eta + 1);

        vm.deal(address(timelockEngine), 5 ether);

        // The reentrant call inside malicious.receive() will hit the _locked guard
        // Execution should SUCCEED (the external call goes through) but reentrancy is blocked
        vm.prank(governance);
        treasury.execute(id); // Should not revert — reentrancy guard catches the inner attempt

        // Verify call count was blocked (reentrancy was attempted but the second call reverted)
        // The outer execute succeeds; the inner reentrant attempt is blocked
        assertEq(malicious.callCount(), 1); // tried once, was blocked on repeat
    }

    /// @notice EXPLOIT-2 — Signature replay attack fails (nonce consumed)
    function test_Exploit_SignatureReplay_Blocked() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0.1 ether);

        vm.prank(proposer);
        bytes32 id1 = treasury.propose{ value: REQUIRED_STAKE }(actions, "Proposal one");

        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id1);

        uint256 nonce = authLayer.nonces(auth1);
        bytes memory sig = _buildSig(id1, auth1Pk, auth1, nonce);

        IAuthorizationLayer.AuthorizationRequest memory req = IAuthorizationLayer.AuthorizationRequest({
            proposalId: id1,
            signer:     auth1,
            nonce:      nonce,
            expiry:     uint64(block.timestamp + 1 hours)
        });

        // First use: succeeds
        authLayer.authorize(req, sig);

        // Second use (replay): must revert with NonceAlreadyUsed
        vm.expectRevert(
            abi.encodeWithSelector(
                IAuthorizationLayer.NonceAlreadyUsed.selector,
                auth1,
                nonce
            )
        );
        authLayer.authorize(req, sig);
    }

    /// @notice EXPLOIT-3 — Double claim attempt on Merkle distributor
    function test_Exploit_DoubleClaim_Blocked() public {
        // Setup: single-leaf tree
        uint256 amount = 50 ether;
        bytes32 leaf   = MerkleLib.leafHash(0, recipient, address(token), amount);
        bytes32 root   = leaf; // trivial single-node tree

        bytes32[] memory emptyProof = new bytes32[](0);

        token.mint(address(distributor), 100 ether);

        vm.prank(governance);
        distributor.proposeRoot(root, amount, address(token), "ipfs://test2");
        vm.warp(block.timestamp + distributor.ROOT_UPDATE_DELAY() + 1);
        distributor.activateRoot();

        // First claim: succeeds
        distributor.claim(0, recipient, amount, emptyProof);

        // Second claim: must revert
        vm.expectRevert(
            abi.encodeWithSelector(
                IRewardDistributor.AlreadyClaimed.selector,
                recipient,
                0
            )
        );
        distributor.claim(0, recipient, amount, emptyProof);
    }

    /// @notice EXPLOIT-4 — Invalid (forged) Merkle proof rejected
    function test_Exploit_InvalidMerkleProof_Rejected() public {
        uint256 amount     = 100 ether;
        bytes32 realLeaf   = MerkleLib.leafHash(0, recipient, address(token), amount);
        bytes32 fakeLeaf   = keccak256("attacker_leaf");
        // Build root from real leaf
        bytes32 root = keccak256(abi.encodePacked(realLeaf, fakeLeaf));

        // Attacker tries to claim with a proof constructed for the wrong leaf
        bytes32[] memory badProof = new bytes32[](1);
        badProof[0] = realLeaf; // wrong sibling

        token.mint(address(distributor), 1000 ether);
        vm.prank(governance);
        distributor.proposeRoot(root, amount, address(token), "ipfs://test3");
        vm.warp(block.timestamp + distributor.ROOT_UPDATE_DELAY() + 1);
        distributor.activateRoot();

        // Attempt claim with invalid proof
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(
                IRewardDistributor.InvalidProof.selector,
                attacker,
                0
            )
        );
        distributor.claim(0, attacker, 999 ether, badProof);
    }

    /// @notice EXPLOIT-5 — Premature execution (before timelock) reverts
    function test_Exploit_PrematureExecution_Blocked() public {
        (bytes32 id, uint64 eta) = _createQueuedProposal();

        // Attempt execution 1 second before eta
        vm.warp(eta - 1);
        vm.prank(governance);
        vm.expectRevert(
            abi.encodeWithSelector(
                ITimelockEngine.TooEarly.selector,
                id,
                eta,
                uint64(block.timestamp)
            )
        );
        treasury.execute(id);
    }

    /// @notice EXPLOIT-6 — Proposal replay (re-submitting a cancelled proposal)
    function test_Exploit_ProposalReplay_Blocked() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0.1 ether);

        // Submit and cancel
        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Replay test proposal");
        vm.prank(proposer);
        treasury.cancel(id);

        assertEq(uint256(treasury.getState(id)), uint256(IProposalSystem.ProposalState.CANCELLED));

        // Try to re-propose same proposal (same ID) — must revert
        vm.warp(block.timestamp + COOLDOWN + 1); // bypass cooldown
        vm.prank(proposer);
        vm.expectRevert(
            abi.encodeWithSelector(
                IProposalSystem.ProposalAlreadyExists.selector,
                id
            )
        );
        treasury.propose{ value: REQUIRED_STAKE }(actions, "Replay test proposal");
    }

    /// @notice EXPLOIT-7 — Signature with invalid signer (not an authorizer)
    function test_Exploit_UnauthorizedSigner_Rejected() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0.1 ether);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Unauthorized sig test");
        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id);

        // attacker is NOT a registered authorizer
        uint256 attackerPk = 0x9999;
        address attackerAddr = vm.addr(attackerPk);

        uint256 nonce = authLayer.nonces(attackerAddr);
        bytes memory sig = _buildSig(id, attackerPk, attackerAddr, nonce);

        IAuthorizationLayer.AuthorizationRequest memory req = IAuthorizationLayer.AuthorizationRequest({
            proposalId: id,
            signer:     attackerAddr,
            nonce:      nonce,
            expiry:     uint64(block.timestamp + 1 hours)
        });

        vm.expectRevert(
            abi.encodeWithSelector(
                IAuthorizationLayer.NotAnAuthorizer.selector,
                attackerAddr
            )
        );
        authLayer.authorize(req, sig);
    }

    /// @notice EXPLOIT-8 — Malleable signature (high-s) rejected
    function test_Exploit_MalleableSignature_Rejected() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0.1 ether);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Malleability test");
        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id);

        uint256 nonce = authLayer.nonces(auth1);
        bytes32 structHash = keccak256(abi.encode(
            authLayer.AUTHORIZATION_TYPEHASH(),
            id,
            auth1,
            nonce,
            uint64(block.timestamp + 1 hours)
        ));
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01",
            authLayer.DOMAIN_SEPARATOR(),
            structHash
        ));

        (, bytes32 r, bytes32 s) = vm.sign(auth1Pk, digest);

        // Flip s to the high half (malleable equivalent)
        // n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        bytes32 curveN = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 highS = bytes32(uint256(curveN) - uint256(s));

        bytes memory malleableSig = abi.encodePacked(r, highS, uint8(28));

        IAuthorizationLayer.AuthorizationRequest memory req = IAuthorizationLayer.AuthorizationRequest({
            proposalId: id,
            signer:     auth1,
            nonce:      nonce,
            expiry:     uint64(block.timestamp + 1 hours)
        });

        vm.expectRevert(
            abi.encodeWithSelector(
                IAuthorizationLayer.MalleableSignature.selector,
                highS
            )
        );
        authLayer.authorize(req, malleableSig);
    }

    /// @notice EXPLOIT-9 — Proposer cooldown prevents spam
    function test_Exploit_ProposerCooldown_Enforced() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0);

        // First proposal: succeeds
        vm.prank(proposer);
        treasury.propose{ value: REQUIRED_STAKE }(actions, "Proposal spam 1");

        // Second proposal immediately: should revert (cooldown active)
        vm.prank(proposer);
        vm.expectRevert(); // CooldownActive
        treasury.propose{ value: REQUIRED_STAKE }(actions, "Proposal spam 2 - different desc");
    }

    /// @notice EXPLOIT-10 — Commit phase cannot be bypassed (activate too early)
    function test_Exploit_CommitPhaseBypass_Blocked() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Commit bypass test");

        // Try to activate immediately — should revert
        vm.expectRevert(
            abi.encodeWithSelector(
                IProposalSystem.CommitPhaseActive.selector,
                id,
                treasury.getProposal(id).activeAt
            )
        );
        treasury.activate(id);
    }

    /// @notice EXPLOIT-11 — Expired signature rejected
    function test_Exploit_ExpiredSignature_Rejected() public {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0);

        vm.prank(proposer);
        bytes32 id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Expiry test");
        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id);

        uint256 nonce  = authLayer.nonces(auth1);
        uint64  expiry = uint64(block.timestamp - 1); // already expired

        bytes32 structHash = keccak256(abi.encode(
            authLayer.AUTHORIZATION_TYPEHASH(),
            id,
            auth1,
            nonce,
            expiry
        ));
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01",
            authLayer.DOMAIN_SEPARATOR(),
            structHash
        ));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(auth1Pk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        IAuthorizationLayer.AuthorizationRequest memory req = IAuthorizationLayer.AuthorizationRequest({
            proposalId: id,
            signer:     auth1,
            nonce:      nonce,
            expiry:     expiry
        });

        vm.expectRevert(
            abi.encodeWithSelector(
                IAuthorizationLayer.SignatureExpired.selector,
                expiry,
                uint64(block.timestamp)
            )
        );
        authLayer.authorize(req, sig);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    //  HELPERS
    // ═══════════════════════════════════════════════════════════════════════════

    function _singleEthTransfer(address to, uint256 amount)
        internal
        pure
        returns (IProposalSystem.Action[] memory actions)
    {
        actions = new IProposalSystem.Action[](1);
        actions[0] = IProposalSystem.Action({ target: to, value: amount, data: "" });
    }

    function _authorizeProposal(bytes32 id, uint256 pk, address signer) internal {
        uint256 nonce  = authLayer.nonces(signer);
        uint64  expiry = uint64(block.timestamp + 1 hours);

        bytes32 structHash = keccak256(abi.encode(
            authLayer.AUTHORIZATION_TYPEHASH(),
            id,
            signer,
            nonce,
            expiry
        ));
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01",
            authLayer.DOMAIN_SEPARATOR(),
            structHash
        ));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        IAuthorizationLayer.AuthorizationRequest memory req = IAuthorizationLayer.AuthorizationRequest({
            proposalId: id,
            signer:     signer,
            nonce:      nonce,
            expiry:     expiry
        });
        authLayer.authorize(req, sig);
    }

    function _buildSig(bytes32 id, uint256 pk, address signer, uint256 nonce)
        internal
        view
        returns (bytes memory)
    {
        bytes32 structHash = keccak256(abi.encode(
            authLayer.AUTHORIZATION_TYPEHASH(),
            id,
            signer,
            nonce,
            uint64(block.timestamp + 1 hours)
        ));
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01",
            authLayer.DOMAIN_SEPARATOR(),
            structHash
        ));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _createQueuedProposal() internal returns (bytes32 id, uint64 eta) {
        IProposalSystem.Action[] memory actions = _singleEthTransfer(recipient, 0);

        vm.prank(proposer);
        id = treasury.propose{ value: REQUIRED_STAKE }(actions, "Queue test proposal");

        vm.warp(block.timestamp + 1 days + 1);
        treasury.activate(id);

        _authorizeProposal(id, auth1Pk, auth1);
        _authorizeProposal(id, auth2Pk, auth2);

        treasury.approve(id);

        vm.prank(governance);
        eta = treasury.queue(id);
    }
}

// Bring IRewardDistributor into scope for test error selectors
interface IRewardDistributor {
    error AlreadyClaimed(address account, uint256 index);
    error InvalidProof(address account, uint256 index);
    error NoActiveRoot();
    error DistributorPaused();
}
