// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice A malicious contract that attempts reentrancy during execute()
contract MaliciousReentrant {
    address public target;
    bytes   public attackCalldata;
    uint256 public callCount;
    bool    public attackArmed;

    event ReentrancyAttempted(uint256 callCount);

    function arm(address _target, bytes calldata _calldata) external {
        target         = _target;
        attackCalldata = _calldata;
        attackArmed    = true;
        callCount      = 0;
    }

    // When called during execution, attempt to re-enter the caller
    receive() external payable {
        if (attackArmed && callCount < 3) {
            callCount++;
            emit ReentrancyAttempted(callCount);
            // Attempt to call back into the treasury/timelock
            (bool ok,) = target.call(attackCalldata);
            // We don't revert even if the attack fails — we just record it
            (ok); // silence unused warning
        }
    }

    fallback() external payable {
        if (attackArmed && callCount < 3) {
            callCount++;
            emit ReentrancyAttempted(callCount);
            (bool ok,) = target.call(attackCalldata);
            (ok);
        }
    }
}

/// @notice A contract that always reverts on receive (for griefing tests)
contract RevertOnReceive {
    receive() external payable {
        revert("RevertOnReceive: rejected");
    }
}
