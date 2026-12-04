// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CrossFunctionVulnerable
/// @notice Deliberately vulnerable teaching example. Never deploy.
/// @dev `withdraw` has a reentrancy lock, but `transfer` does not, and both
///      read `credit`. During the ETH payout the caller still has its credit,
///      so it can re-enter through `transfer` (not `withdraw`) and move that
///      credit to an accomplice before `withdraw` zeroes it. The same ETH is
///      then paid out twice. Locking only one function does not help when
///      another function shares the state.
contract CrossFunctionVulnerable {
    error Reentrancy();
    error InsufficientCredit();
    error SendFailed();

    event Deposited(address indexed account, uint256 amount);
    event Transferred(address indexed from, address indexed to, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    bytes32 private constant LOCK_SLOT = keccak256("CrossFunctionVulnerable.lock");

    mapping(address => uint256) public credit;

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

    function deposit() external payable {
        credit[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /// @dev Not locked. Safe on its own, but it reads state that `withdraw`
    ///      leaves stale during its external call.
    function transfer(address to, uint256 amount) external {
        if (credit[msg.sender] < amount) revert InsufficientCredit();
        credit[msg.sender] -= amount;
        credit[to] += amount;
        emit Transferred(msg.sender, to, amount);
    }

    function withdraw() external nonReentrant {
        uint256 amount = credit[msg.sender];
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert SendFailed();
        credit[msg.sender] = 0; // Too late: `transfer` already saw the old value.
        emit Withdrawn(msg.sender, amount);
    }
}

/// @title CrossFunctionSafer
/// @notice Same functions, with `withdraw` using checks-effects-interactions.
/// @dev Zeroing the credit before the payout means every function, locked or
///      not, sees the updated state during the external call. Putting all
///      state-changing functions behind one shared lock would also work.
///      Teaching aid, not an audited template.
contract CrossFunctionSafer {
    error NothingToWithdraw();
    error InsufficientCredit();
    error SendFailed();

    event Deposited(address indexed account, uint256 amount);
    event Transferred(address indexed from, address indexed to, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    mapping(address => uint256) public credit;

    function deposit() external payable {
        credit[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function transfer(address to, uint256 amount) external {
        if (credit[msg.sender] < amount) revert InsufficientCredit();
        credit[msg.sender] -= amount;
        credit[to] += amount;
        emit Transferred(msg.sender, to, amount);
    }

    function withdraw() external {
        // Checks
        uint256 amount = credit[msg.sender];
        if (amount == 0) revert NothingToWithdraw();

        // Effects
        credit[msg.sender] = 0;
        emit Withdrawn(msg.sender, amount);

        // Interactions
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert SendFailed();
    }
}
