// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title TreasuryVulnerable
/// @notice Deliberately vulnerable teaching example. Never deploy.
/// @dev Holds ETH that only the owner should be able to sweep. It has two
///      separate access-control mistakes:
///      1. `initialize` sets the owner but never records that it has run, so
///         anyone can call it again and make themselves owner. This is the
///         bug behind the 2017 Parity multisig hacks.
///      2. `sweep` checks `tx.origin` instead of `msg.sender`. If the owner
///         calls any malicious contract, that contract can call `sweep` and
///         the check still passes, because `tx.origin` is the owner.
contract TreasuryVulnerable {
    error NotOwner();
    error SendFailed();

    event OwnerSet(address indexed owner);
    event Swept(address indexed to, uint256 amount);

    address public owner;

    receive() external payable {}

    /// @dev Meant to be called once, right after deployment. Nothing enforces that.
    function initialize(address owner_) external {
        owner = owner_;
        emit OwnerSet(owner_);
    }

    function sweep(address to) external {
        if (tx.origin != owner) revert NotOwner(); // Wrong: should be msg.sender.
        uint256 amount = address(this).balance;
        emit Swept(to, amount);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }
}

/// @title TreasurySafer
/// @notice Same treasury, with the access-control mistakes fixed.
/// @dev - The owner is set in the constructor, so there is no window where
///        anyone else can claim it. (Proxies, which can't use constructors,
///        need an initializer that can run only once.)
///      - `onlyOwner` checks `msg.sender`, the account that actually called
///        this contract.
///      - Ownership moves in two steps: the owner nominates, and the new
///        owner must accept. A typo in the address can't lock the treasury.
///      Teaching aid, not an audited template.
contract TreasurySafer {
    error NotOwner();
    error NotPendingOwner();
    error SendFailed();

    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event Swept(address indexed to, uint256 amount);

    address public owner;
    address public pendingOwner;

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor() {
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    receive() external payable {}

    function sweep(address to) external onlyOwner {
        uint256 amount = address(this).balance;
        emit Swept(to, amount);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }

    function transferOwnership(address newOwner) external onlyOwner {
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }
}
