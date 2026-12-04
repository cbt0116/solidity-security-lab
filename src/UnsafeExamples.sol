// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title UnsafeWithdraw
/// @notice Deliberately vulnerable teaching example. Never deploy.
/// @dev Sends ETH before clearing credit, so a receiver can re-enter `withdraw`.
///      The credit is reset with `= 0`, which never underflows; this is what
///      lets the drain succeed under Solidity 0.8 checked arithmetic.
///      Compare with `UnsafeWithdrawCheckedSubtraction`.
contract UnsafeWithdraw {
    error SendFailed();

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    mapping(address => uint256) public credit;

    function deposit() external payable {
        credit[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw() external {
        uint256 amount = credit[msg.sender];
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert SendFailed();
        credit[msg.sender] = 0; // State update occurs too late.
        emit Withdrawn(msg.sender, amount);
    }
}

/// @title UnsafeWithdrawCheckedSubtraction
/// @notice Same late state update as `UnsafeWithdraw`, but subtracts the amount.
/// @dev Teaching example. Never deploy. While the nested calls unwind, each
///      frame subtracts `amount` again, so one frame underflows and reverts under
///      Solidity 0.8 checked arithmetic, rolling back every payout below it. The
///      attacker ends up with no more than its own deposit. This is an accident
///      of arithmetic, not a defence: the ordering bug is still present.
contract UnsafeWithdrawCheckedSubtraction {
    error SendFailed();

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    mapping(address => uint256) public credit;

    function deposit() external payable {
        credit[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw() external {
        uint256 amount = credit[msg.sender];
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert SendFailed();
        credit[msg.sender] -= amount; // Late, but underflows on re-entry.
        emit Withdrawn(msg.sender, amount);
    }
}

/// @title GuardedWithdraw
/// @notice Keeps the late state update from `UnsafeWithdraw` but adds a
///         reentrancy lock, to show the lock blocks the drain on its own.
/// @dev Teaching example. Production code should use both the lock and
///      checks-effects-interactions ordering. The lock lives in transient
///      storage (EIP-1153, Cancun and later): it is cleared automatically when
///      the transaction ends, and `tstore`/`tload` cost about 100 gas each,
///      versus thousands for a regular storage lock.
contract GuardedWithdraw {
    error Reentrancy();
    error SendFailed();

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    /// @dev Transient storage slot for the lock: keccak256("GuardedWithdraw.lock").
    bytes32 private constant LOCK_SLOT = keccak256("GuardedWithdraw.lock");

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
        // Unlock so later calls in the same transaction can enter. Transient
        // storage only resets on its own at the end of the transaction.
        assembly {
            tstore(slot, 0)
        }
    }

    function deposit() external payable {
        credit[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function withdraw() external nonReentrant {
        uint256 amount = credit[msg.sender];
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert SendFailed();
        credit[msg.sender] = 0; // Late, but the lock stops re-entry.
        emit Withdrawn(msg.sender, amount);
    }
}

/// @title SaferWithdraw
/// @notice Pull-payment withdrawal using checks-effects-interactions ordering.
/// @dev Teaching aid, not an audited template. There is no `receive` function:
///      ETH can only enter through `deposit`, so every wei held is credited to
///      someone. (ETH forced in by `selfdestruct` or as a block reward can still
///      make the balance exceed the total credit.)
contract SaferWithdraw {
    error NothingToWithdraw();
    error SendFailed();

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    mapping(address => uint256) public credit;

    function deposit() external payable {
        credit[msg.sender] += msg.value;
        emit Deposited(msg.sender, msg.value);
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
