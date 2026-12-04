// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SaferWithdraw} from "../src/UnsafeExamples.sol";

/// @dev Drives random deposits and withdrawals from a fixed set of users and
///      tracks the total credit it expects the contract to hold.
contract SaferWithdrawHandler is Test {
    SaferWithdraw public immutable target;
    address[] public actors;
    uint256 public ghostTotalCredit;
    uint256 public ghostTotalWithdrawn;

    constructor(SaferWithdraw target_) {
        target = target_;
        actors.push(makeAddr("alice"));
        actors.push(makeAddr("bob"));
        actors.push(makeAddr("carol"));
    }

    function actorCount() external view returns (uint256) {
        return actors.length;
    }

    function deposit(uint256 actorSeed, uint256 amount) external {
        address actor = actors[actorSeed % actors.length];
        amount = bound(amount, 1, 100 ether);
        vm.deal(actor, actor.balance + amount);

        vm.prank(actor);
        target.deposit{value: amount}();
        ghostTotalCredit += amount;
    }

    function withdraw(uint256 actorSeed) external {
        address actor = actors[actorSeed % actors.length];
        uint256 amount = target.credit(actor);
        if (amount == 0) return;

        vm.prank(actor);
        target.withdraw();
        ghostTotalCredit -= amount;
        ghostTotalWithdrawn += amount;
    }
}

contract SaferWithdrawInvariantTest is Test {
    SaferWithdraw internal target;
    SaferWithdrawHandler internal handler;

    function setUp() public {
        target = new SaferWithdraw();
        handler = new SaferWithdrawHandler(target);
        targetContract(address(handler));
    }

    /// @notice Solvency: the contract always holds exactly the ETH it owes.
    function invariant_balanceEqualsTotalCredit() public view {
        assertEq(address(target).balance, handler.ghostTotalCredit());
    }

    /// @notice The per-user credits add up to the tracked total.
    function invariant_creditsSumToTotal() public view {
        uint256 sum;
        for (uint256 i; i < handler.actorCount(); ++i) {
            sum += target.credit(handler.actors(i));
        }
        assertEq(sum, handler.ghostTotalCredit());
    }
}
