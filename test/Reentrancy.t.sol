// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {
    UnsafeWithdraw,
    UnsafeWithdrawCheckedSubtraction,
    GuardedWithdraw,
    SaferWithdraw
} from "../src/UnsafeExamples.sol";

/// @dev Deposits, withdraws, then re-enters `withdraw` from `receive` while the
///      target still holds at least one more ether.
contract ReentrantReceiver {
    address payable public immutable target;
    bool public reentryBlocked;
    uint256 public receiveCount;

    constructor(address payable target_) {
        target = target_;
    }

    function attack() external payable {
        (bool deposited,) = target.call{value: msg.value}(abi.encodeWithSignature("deposit()"));
        require(deposited, "deposit failed");

        (bool withdrawn,) = target.call(abi.encodeWithSignature("withdraw()"));
        require(withdrawn, "initial withdrawal failed");
    }

    receive() external payable {
        receiveCount += 1;

        if (address(target).balance >= 1 ether) {
            (bool success,) = target.call(abi.encodeWithSignature("withdraw()"));
            if (!success) {
                reentryBlocked = true;
            }
        }
    }
}

/// @dev A depositor whose `receive` always reverts, to exercise the failed-send path.
contract RejectingReceiver {
    function depositTo(SaferWithdraw target) external payable {
        target.deposit{value: msg.value}();
    }

    function withdrawFrom(SaferWithdraw target) external {
        target.withdraw();
    }

    receive() external payable {
        revert("no ETH accepted");
    }
}

/// @dev Re-enters once from `receive` and records the revert data, so a test
///      can check the exact error the guard raised.
contract GuardProbe {
    GuardedWithdraw public immutable target;
    bytes public innerError;
    bool private entered;

    constructor(GuardedWithdraw target_) {
        target = target_;
    }

    function depositTo() external payable {
        target.deposit{value: msg.value}();
    }

    function withdrawAndRecordInnerError() external {
        target.withdraw();
    }

    receive() external payable {
        if (entered) return;
        entered = true;
        try target.withdraw() {}
        catch (bytes memory reason) {
            innerError = reason;
        }
    }
}

contract SoliditySecurityLabTest is Test {
    event Withdrawn(address indexed account, uint256 amount);

    receive() external payable {}

    function setUp() public {
        vm.deal(address(this), 100 ether);
    }

    // --- Reentrancy demonstrations ---

    function testUnsafeWithdrawCanBeDrainedByReentrancy() public {
        UnsafeWithdraw target = new UnsafeWithdraw();
        target.deposit{value: 5 ether}();

        ReentrantReceiver attacker = new ReentrantReceiver(payable(address(target)));
        attacker.attack{value: 1 ether}();

        assertEq(address(target).balance, 0, "target should be drained");
        assertEq(address(attacker).balance, 6 ether, "attacker payout mismatch");
        assertEq(target.credit(address(attacker)), 0, "credit should clear after attack");
        // One initial withdrawal plus five re-entrant ones.
        assertEq(attacker.receiveCount(), 6, "unexpected callback count");
    }

    /// @dev Same bug as above, but `credit -= amount` underflows while the calls
    ///      unwind. With 6 nested payouts the outermost frame underflows, so the
    ///      whole attack reverts and nothing is stolen.
    function testCheckedSubtractionAccidentallyStopsTheDrain() public {
        UnsafeWithdrawCheckedSubtraction target = new UnsafeWithdrawCheckedSubtraction();
        target.deposit{value: 5 ether}();

        ReentrantReceiver attacker = new ReentrantReceiver(payable(address(target)));
        vm.expectRevert(bytes("initial withdrawal failed"));
        attacker.attack{value: 1 ether}();

        assertEq(address(target).balance, 5 ether, "victim funds should remain");
        assertEq(address(attacker).balance, 0, "attacker should gain nothing");
    }

    function testSaferWithdrawBlocksReentrancy() public {
        SaferWithdraw target = new SaferWithdraw();
        target.deposit{value: 5 ether}();

        ReentrantReceiver attacker = new ReentrantReceiver(payable(address(target)));
        attacker.attack{value: 1 ether}();

        assertEq(address(target).balance, 5 ether, "target funds should remain");
        assertEq(address(attacker).balance, 1 ether, "attacker should receive one payout");
        assertEq(target.credit(address(attacker)), 0, "credit should be zero");
        assertTrue(attacker.reentryBlocked(), "reentry attempt was not blocked");
    }

    // --- GuardedWithdraw ---

    /// @dev The late state update is still there, but the lock makes the nested
    ///      `withdraw` revert with `Reentrancy()`. The attacker's `receive`
    ///      ignores that failure, so only the legitimate first payout happens.
    function testGuardBlocksReentrancyDespiteLateUpdate() public {
        GuardedWithdraw target = new GuardedWithdraw();
        target.deposit{value: 5 ether}();

        ReentrantReceiver attacker = new ReentrantReceiver(payable(address(target)));
        attacker.attack{value: 1 ether}();

        assertEq(address(target).balance, 5 ether, "target funds should remain");
        assertEq(address(attacker).balance, 1 ether, "attacker should receive one payout");
        assertEq(target.credit(address(attacker)), 0, "credit should be zero");
        assertTrue(attacker.reentryBlocked(), "reentry attempt was not blocked");
    }

    function testGuardRevertsWithReentrancyError() public {
        GuardedWithdraw target = new GuardedWithdraw();
        GuardProbe probe = new GuardProbe(target);
        probe.depositTo{value: 1 ether}();

        probe.withdrawAndRecordInnerError();

        assertEq(probe.innerError(), abi.encodeWithSelector(GuardedWithdraw.Reentrancy.selector));
    }

    /// @dev The lock is released at the end of each call, so a second
    ///      withdrawal in the same transaction is allowed.
    function testGuardUnlocksBetweenCallsInSameTransaction() public {
        GuardedWithdraw target = new GuardedWithdraw();

        target.deposit{value: 1 ether}();
        target.withdraw();
        target.deposit{value: 2 ether}();
        target.withdraw();

        assertEq(target.credit(address(this)), 0);
        assertEq(address(target).balance, 0);
    }

    // --- SaferWithdraw behaviour ---

    function testSaferWithdrawReturnsDepositedEther() public {
        SaferWithdraw target = new SaferWithdraw();
        target.deposit{value: 2 ether}();
        assertEq(target.credit(address(this)), 2 ether, "deposit not credited");

        uint256 before = address(this).balance;
        vm.expectEmit(true, false, false, true, address(target));
        emit Withdrawn(address(this), 2 ether);
        target.withdraw();

        assertEq(address(this).balance - before, 2 ether, "payout mismatch");
        assertEq(address(target).balance, 0, "target should have no remaining funds");
        assertEq(target.credit(address(this)), 0, "credit should be zero");
    }

    function testSaferWithdrawRejectsEmptyCredit() public {
        SaferWithdraw target = new SaferWithdraw();
        vm.expectRevert(SaferWithdraw.NothingToWithdraw.selector);
        target.withdraw();
    }

    function testSaferWithdrawRejectsSecondWithdrawal() public {
        SaferWithdraw target = new SaferWithdraw();
        target.deposit{value: 1 ether}();
        target.withdraw();

        vm.expectRevert(SaferWithdraw.NothingToWithdraw.selector);
        target.withdraw();
    }

    function testSendFailureRevertsAndKeepsCredit() public {
        SaferWithdraw target = new SaferWithdraw();
        RejectingReceiver user = new RejectingReceiver();
        user.depositTo{value: 1 ether}(target);

        vm.expectRevert(SaferWithdraw.SendFailed.selector);
        user.withdrawFrom(target);

        // The revert undoes the credit reset, so the user can retry later.
        assertEq(target.credit(address(user)), 1 ether, "credit should be restored");
        assertEq(address(target).balance, 1 ether, "funds should stay in target");
    }

    function testDirectEtherTransferIsRejected() public {
        SaferWithdraw target = new SaferWithdraw();
        (bool ok,) = address(target).call{value: 1 ether}("");
        assertFalse(ok, "plain ETH should be rejected, it would be uncredited");
        assertEq(address(target).balance, 0);
    }

    function testWithdrawDoesNotTouchOtherUsers() public {
        SaferWithdraw target = new SaferWithdraw();
        address alice = makeAddr("alice");
        address bob = makeAddr("bob");
        vm.deal(alice, 3 ether);
        vm.deal(bob, 4 ether);

        vm.prank(alice);
        target.deposit{value: 3 ether}();
        vm.prank(bob);
        target.deposit{value: 4 ether}();

        vm.prank(alice);
        target.withdraw();

        assertEq(alice.balance, 3 ether);
        assertEq(target.credit(bob), 4 ether, "bob's credit changed");
        assertEq(address(target).balance, 4 ether);
    }

    // --- Fuzz ---

    function testFuzzDepositThenWithdrawRoundTrips(uint96 amount) public {
        vm.assume(amount > 0);
        SaferWithdraw target = new SaferWithdraw();
        address user = makeAddr("user");
        vm.deal(user, amount);

        vm.startPrank(user);
        target.deposit{value: amount}();
        target.withdraw();
        vm.stopPrank();

        assertEq(user.balance, amount, "user should get back exactly what was deposited");
        assertEq(target.credit(user), 0);
        assertEq(address(target).balance, 0);
    }
}
