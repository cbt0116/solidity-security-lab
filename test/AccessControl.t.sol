// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {TreasuryVulnerable, TreasurySafer} from "../src/AccessControl.sol";

interface ISweepable {
    function sweep(address to) external;
}

/// @dev Poses as something harmless, such as an airdrop claim. When the
///      treasury owner calls it, it calls `sweep` on the owner's treasury.
contract PhishingClaim {
    ISweepable public immutable treasury;
    address public immutable attacker;
    bool public sweepBlocked;

    constructor(ISweepable treasury_, address attacker_) {
        treasury = treasury_;
        attacker = attacker_;
    }

    function claimAirdrop() external {
        try treasury.sweep(attacker) {}
        catch {
            sweepBlocked = true;
        }
    }
}

contract AccessControlTest is Test {
    address internal owner = makeAddr("owner");
    address internal attacker = makeAddr("attacker");
    address internal newOwner = makeAddr("newOwner");

    function _fundedVulnerable() internal returns (TreasuryVulnerable t) {
        t = new TreasuryVulnerable();
        t.initialize(owner);
        vm.deal(address(t), 10 ether);
    }

    function _fundedSafer() internal returns (TreasurySafer t) {
        vm.prank(owner);
        t = new TreasurySafer();
        vm.deal(address(t), 10 ether);
    }

    function testAnyoneCanReinitializeAndTakeOver() public {
        TreasuryVulnerable t = _fundedVulnerable();

        vm.startPrank(attacker, attacker);
        t.initialize(attacker);
        t.sweep(attacker);
        vm.stopPrank();

        assertEq(t.owner(), attacker, "attacker is owner");
        assertEq(attacker.balance, 10 ether, "attacker swept treasury");
    }

    function testTxOriginLetsPhishingContractSweep() public {
        TreasuryVulnerable t = _fundedVulnerable();
        PhishingClaim phish = new PhishingClaim(ISweepable(address(t)), attacker);

        // The owner calls what looks like an airdrop. tx.origin is the owner,
        // so the treasury's check passes even though the caller is `phish`.
        vm.prank(owner, owner);
        phish.claimAirdrop();

        assertFalse(phish.sweepBlocked());
        assertEq(attacker.balance, 10 ether, "attacker swept treasury");
        assertEq(t.owner(), owner, "owner never changed");
    }

    function testSaferBlocksPhishingContract() public {
        TreasurySafer t = _fundedSafer();
        PhishingClaim phish = new PhishingClaim(ISweepable(address(t)), attacker);

        vm.prank(owner, owner);
        phish.claimAirdrop();

        // msg.sender inside `sweep` is `phish`, not the owner.
        assertTrue(phish.sweepBlocked());
        assertEq(address(t).balance, 10 ether, "treasury intact");
    }

    function testSaferRejectsNonOwnerSweep() public {
        TreasurySafer t = _fundedSafer();

        vm.prank(attacker);
        vm.expectRevert(TreasurySafer.NotOwner.selector);
        t.sweep(attacker);
    }

    function testSaferOwnerCanSweep() public {
        TreasurySafer t = _fundedSafer();

        vm.prank(owner);
        t.sweep(owner);

        assertEq(owner.balance, 10 ether);
    }

    function testTwoStepOwnershipTransfer() public {
        TreasurySafer t = _fundedSafer();

        vm.prank(owner);
        t.transferOwnership(newOwner);
        assertEq(t.owner(), owner, "nomination alone changes nothing");

        vm.prank(newOwner);
        t.acceptOwnership();
        assertEq(t.owner(), newOwner);
        assertEq(t.pendingOwner(), address(0));

        vm.prank(owner);
        vm.expectRevert(TreasurySafer.NotOwner.selector);
        t.sweep(owner);
    }

    function testOnlyPendingOwnerCanAccept() public {
        TreasurySafer t = _fundedSafer();

        vm.prank(owner);
        t.transferOwnership(newOwner);

        vm.prank(attacker);
        vm.expectRevert(TreasurySafer.NotPendingOwner.selector);
        t.acceptOwnership();
    }

    function testNonOwnerCannotNominate() public {
        TreasurySafer t = _fundedSafer();

        vm.prank(attacker);
        vm.expectRevert(TreasurySafer.NotOwner.selector);
        t.transferOwnership(attacker);
    }
}
