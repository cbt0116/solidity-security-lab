// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {SignatureReplayVulnerable, SignatureReplaySafer} from "../src/SignatureReplay.sol";

contract SignatureReplayTest is Test {
    /// @dev secp256k1 curve order, used to build the malleable twin of a signature.
    uint256 internal constant ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 internal signerKey;
    address internal signerAddr;
    address internal alice = makeAddr("alice");

    function setUp() public {
        (signerAddr, signerKey) = makeAddrAndKey("signer");
        vm.deal(address(this), 100 ether);
    }

    function _signVulnerable(address to, uint256 amount) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 digest =
            keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", keccak256(abi.encodePacked(to, amount))));
        return vm.sign(signerKey, digest);
    }

    function _signSafer(SignatureReplaySafer target, address to, uint256 amount, uint256 deadline)
        internal
        view
        returns (uint8 v, bytes32 r, bytes32 s)
    {
        return vm.sign(signerKey, target.claimDigest(to, amount, target.nonces(to), deadline));
    }

    function testVoucherCanBeReplayedToDrain() public {
        SignatureReplayVulnerable target = new SignatureReplayVulnerable{value: 5 ether}(signerAddr);
        (uint8 v, bytes32 r, bytes32 s) = _signVulnerable(alice, 1 ether);

        // One 1 ETH voucher, claimed five times.
        for (uint256 i; i < 5; ++i) {
            target.claim(alice, 1 ether, v, r, s);
        }

        assertEq(alice.balance, 5 ether, "alice claimed 5x");
        assertEq(address(target).balance, 0, "vault drained");
    }

    function testVoucherReplaysOnAnotherDeployment() public {
        SignatureReplayVulnerable first = new SignatureReplayVulnerable{value: 1 ether}(signerAddr);
        SignatureReplayVulnerable second = new SignatureReplayVulnerable{value: 1 ether}(signerAddr);
        (uint8 v, bytes32 r, bytes32 s) = _signVulnerable(alice, 1 ether);

        first.claim(alice, 1 ether, v, r, s);
        // The voucher was meant for `first`, but nothing in it says so.
        second.claim(alice, 1 ether, v, r, s);

        assertEq(alice.balance, 2 ether);
    }

    function testSaferClaimPaysOnce() public {
        SignatureReplaySafer target = new SignatureReplaySafer{value: 5 ether}(signerAddr);
        uint256 deadline = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signSafer(target, alice, 1 ether, deadline);

        vm.expectEmit(address(target));
        emit SignatureReplaySafer.Claimed(alice, 1 ether, 0);
        target.claim(alice, 1 ether, deadline, v, r, s);

        assertEq(alice.balance, 1 ether);
        assertEq(target.nonces(alice), 1);

        // The nonce moved on, so the same signature no longer matches.
        vm.expectRevert(SignatureReplaySafer.InvalidSignature.selector);
        target.claim(alice, 1 ether, deadline, v, r, s);
        assertEq(address(target).balance, 4 ether, "vault keeps the rest");
    }

    function testSaferRejectsVoucherForAnotherDeployment() public {
        SignatureReplaySafer first = new SignatureReplaySafer{value: 1 ether}(signerAddr);
        SignatureReplaySafer second = new SignatureReplaySafer{value: 1 ether}(signerAddr);
        uint256 deadline = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signSafer(first, alice, 1 ether, deadline);

        vm.expectRevert(SignatureReplaySafer.InvalidSignature.selector);
        second.claim(alice, 1 ether, deadline, v, r, s);
    }

    function testSaferRejectsVoucherFromAnotherChain() public {
        SignatureReplaySafer target = new SignatureReplaySafer{value: 1 ether}(signerAddr);
        uint256 deadline = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signSafer(target, alice, 1 ether, deadline);

        // Same contract address, different chain (for example after a fork).
        vm.chainId(block.chainid + 1);
        vm.expectRevert(SignatureReplaySafer.InvalidSignature.selector);
        target.claim(alice, 1 ether, deadline, v, r, s);
    }

    function testSaferRejectsExpiredVoucher() public {
        SignatureReplaySafer target = new SignatureReplaySafer{value: 1 ether}(signerAddr);
        uint256 deadline = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signSafer(target, alice, 1 ether, deadline);

        vm.warp(deadline + 1);
        vm.expectRevert(SignatureReplaySafer.Expired.selector);
        target.claim(alice, 1 ether, deadline, v, r, s);
    }

    function testSaferRejectsMalleableSignature() public {
        SignatureReplaySafer target = new SignatureReplaySafer{value: 1 ether}(signerAddr);
        uint256 deadline = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signSafer(target, alice, 1 ether, deadline);

        // (r, n - s, flipped v) recovers the same signer: a second valid-looking signature.
        bytes32 highS = bytes32(ORDER - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        assertEq(
            ecrecover(target.claimDigest(alice, 1 ether, 0, deadline), flippedV, r, highS),
            signerAddr,
            "twin recovers the signer"
        );

        vm.expectRevert(SignatureReplaySafer.InvalidSignature.selector);
        target.claim(alice, 1 ether, deadline, flippedV, r, highS);
    }

    function testSaferRejectsTamperedAmount() public {
        SignatureReplaySafer target = new SignatureReplaySafer{value: 5 ether}(signerAddr);
        uint256 deadline = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signSafer(target, alice, 1 ether, deadline);

        vm.expectRevert(SignatureReplaySafer.InvalidSignature.selector);
        target.claim(alice, 5 ether, deadline, v, r, s);
    }
}
