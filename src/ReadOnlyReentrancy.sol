// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal interface the exchange uses to price and move vault shares.
interface IShareVault {
    function pricePerShare() external view returns (uint256);
    function transferShares(address to, uint256 amount) external;
}

/// @dev Shared share accounting for both vaults. Shares are priced as
///      `address(this).balance / totalShares`, scaled by 1e18.
abstract contract ShareVaultBase is IShareVault {
    error Reentrancy();
    error InsufficientShares();
    error SendFailed();

    event Deposited(address indexed account, uint256 assets, uint256 shares);
    event Withdrawn(address indexed account, uint256 assets, uint256 shares);
    event SharesTransferred(address indexed from, address indexed to, uint256 amount);

    bytes32 private constant LOCK_SLOT = keccak256("ShareVault.lock");

    mapping(address => uint256) public shares;
    uint256 public totalShares;

    modifier nonReentrant() {
        bytes32 slot = LOCK_SLOT;
        bool locked;
        assembly {
            locked := tload(slot)
        }
        if (locked) revert Reentrancy();
        assembly {
            tstore(slot, 1)
        }
        _;
        assembly {
            tstore(slot, 0)
        }
    }

    function deposit() external payable nonReentrant {
        uint256 assetsBefore = address(this).balance - msg.value;
        uint256 minted = totalShares == 0 ? msg.value : msg.value * totalShares / assetsBefore;
        shares[msg.sender] += minted;
        totalShares += minted;
        emit Deposited(msg.sender, msg.value, minted);
    }

    /// @notice Price of one share in wei, scaled by 1e18. Not locked: view
    ///         functions are what other protocols read.
    function pricePerShare() public view returns (uint256) {
        if (totalShares == 0) return 1e18;
        return address(this).balance * 1e18 / totalShares;
    }

    /// @dev Only moves balances between accounts; it never leaves the share
    ///      accounting half-updated, so it does not need the lock.
    function transferShares(address to, uint256 amount) external {
        if (shares[msg.sender] < amount) revert InsufficientShares();
        shares[msg.sender] -= amount;
        shares[to] += amount;
        emit SharesTransferred(msg.sender, to, amount);
    }

    function _send(address to, uint256 amount) internal {
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SendFailed();
    }
}

/// @title ReadOnlyVulnerableVault
/// @notice Deliberately vulnerable teaching example. Never deploy.
/// @dev `withdraw` is locked and the caller's own shares are burned before the
///      payout, so the vault itself cannot be drained. But `totalShares` is
///      only reduced after the payout. While the ETH is being sent, the balance
///      has already dropped and `totalShares` has not, so `pricePerShare()`
///      reads too low. A view function can't be protected by the lock, so any
///      protocol that reads the price during that window gets a wrong value.
contract ReadOnlyVulnerableVault is ShareVaultBase {
    function withdraw(uint256 amount) external nonReentrant {
        if (shares[msg.sender] < amount) revert InsufficientShares();
        uint256 assets = amount * address(this).balance / totalShares;

        shares[msg.sender] -= amount;
        _send(msg.sender, assets);
        totalShares -= amount; // Too late: the price was wrong during `_send`.

        emit Withdrawn(msg.sender, assets, amount);
    }
}

/// @title ReadOnlySaferVault
/// @notice Same vault with every state update finished before the payout.
/// @dev During the external call both the balance and `totalShares` have
///      dropped, so `pricePerShare()` is consistent. An alternative fix is to
///      make the view revert while the lock is held.
///      Teaching aid, not an audited template.
contract ReadOnlySaferVault is ShareVaultBase {
    function withdraw(uint256 amount) external nonReentrant {
        if (shares[msg.sender] < amount) revert InsufficientShares();
        uint256 assets = amount * address(this).balance / totalShares;

        shares[msg.sender] -= amount;
        totalShares -= amount;
        emit Withdrawn(msg.sender, assets, amount);

        _send(msg.sender, assets);
    }
}

/// @title ShareExchange
/// @notice A separate protocol that sells its vault shares for ETH at the
///         vault's own `pricePerShare()`. It has no bug of its own; it trusts
///         a price that can be read while the vault is mid-update.
contract ShareExchange {
    error WrongPayment();

    IShareVault public immutable vault;

    constructor(IShareVault vault_) {
        vault = vault_;
    }

    /// @notice Buy `amount` vault shares from the exchange's inventory.
    function buyShares(uint256 amount) external payable {
        uint256 cost = amount * vault.pricePerShare() / 1e18;
        if (msg.value != cost) revert WrongPayment();
        vault.transferShares(msg.sender, amount);
    }
}
