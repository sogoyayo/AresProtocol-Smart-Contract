// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import { AuthorizationLayer } from "../src/modules/AuthorizationLayer.sol";
import { TimelockEngine }     from "../src/modules/TimelockEngine.sol";
import { RewardDistributor }  from "../src/modules/RewardDistributor.sol";
import { GovernanceGuard }    from "../src/modules/GovernanceGuard.sol";
import { AresTreasury }       from "../src/core/AresTreasury.sol";

/// @notice Deployment script for the ARES Protocol
/// @dev Run with:
///   forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --verify
contract DeployAresProtocol is Script {

    // ─── Configuration — override with environment variables ─────────────────

    address constant GOVERNANCE    = address(0); // TODO: set multisig address
    address constant GUARDIAN      = address(0); // TODO: set guardian address
    address constant GOV_TOKEN     = address(0); // TODO: set voting token (or address(0))
    uint256 constant REQUIRED_STAKE = 0.1 ether;
    uint64  constant PROPOSAL_COOLDOWN = 1 hours;
    uint256 constant TIMELOCK_DELAY = 2 days;

    function run() external {
        // Load deployer key from environment
        uint256 deployerKey = vm.envUint("PRIVATE_KEY");
        address deployer    = vm.addr(deployerKey);

        console2.log("Deploying ARES Protocol from:", deployer);

        vm.startBroadcast(deployerKey);

        // ── 1. Authorization Layer ────────────────────────────────────────────

        // Authorizers loaded from environment (space-separated addresses)
        // For demonstration, use the deployer as single authorizer
        address[] memory authorizers = new address[](1);
        authorizers[0] = deployer;

        AuthorizationLayer authLayer = new AuthorizationLayer(
            GOVERNANCE == address(0) ? deployer : GOVERNANCE,
            authorizers,
            1 // threshold
        );
        console2.log("AuthorizationLayer:", address(authLayer));

        // ── 2. Timelock Engine ────────────────────────────────────────────────

        // Admin is temporarily deployer; transferred to treasury after deployment
        TimelockEngine timelock = new TimelockEngine(
            deployer,
            TIMELOCK_DELAY
        );
        console2.log("TimelockEngine:", address(timelock));

        // ── 3. Governance Guard ───────────────────────────────────────────────

        GovernanceGuard guard = new GovernanceGuard(
            GOVERNANCE == address(0) ? deployer : GOVERNANCE,
            GOV_TOKEN,
            REQUIRED_STAKE,
            PROPOSAL_COOLDOWN
        );
        console2.log("GovernanceGuard:", address(guard));

        // ── 4. Reward Distributor ─────────────────────────────────────────────

        RewardDistributor distributor = new RewardDistributor(
            GOVERNANCE == address(0) ? deployer : GOVERNANCE
        );
        console2.log("RewardDistributor:", address(distributor));

        // ── 5. Treasury Core ──────────────────────────────────────────────────

        AresTreasury treasury = new AresTreasury(
            GOVERNANCE == address(0) ? deployer : GOVERNANCE,
            GUARDIAN   == address(0) ? deployer : GUARDIAN,
            address(authLayer),
            address(timelock),
            address(guard)
        );
        console2.log("AresTreasury:", address(treasury));

        // ── 6. Wire modules ───────────────────────────────────────────────────

        // Tell GovernanceGuard which address is the protocol core
        guard.setProtocolCore(address(treasury));
        console2.log("GovernanceGuard protocol core set to treasury");

        // Note: TimelockEngine admin should be transferred to treasury
        // In production, add: timelock.transferAdmin(address(treasury));

        vm.stopBroadcast();

        // ── Deployment Summary ─────────────────────────────────────────────────
        console2.log("\n=== ARES Protocol Deployment Complete ===");
        console2.log("AuthorizationLayer : ", address(authLayer));
        console2.log("TimelockEngine     : ", address(timelock));
        console2.log("GovernanceGuard    : ", address(guard));
        console2.log("RewardDistributor  : ", address(distributor));
        console2.log("AresTreasury       : ", address(treasury));
    }
}
