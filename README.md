# Solidity Security Lab

A small Foundry-based learning repository demonstrating a classic Solidity withdrawal reentrancy vulnerability and a basic mitigation using the checks-effects-interactions (CEI) pattern.

[![test](https://github.com/cbt0116/solidity-security-lab/actions/workflows/test.yml/badge.svg)](https://github.com/cbt0116/solidity-security-lab/actions/workflows/test.yml)

The repository contains four withdrawal contracts in `src/UnsafeExamples.sol`, a cross-function reentrancy example in `src/CrossFunctionReentrancy.sol`, a read-only reentrancy example in `src/ReadOnlyReentrancy.sol`, a signature replay example in `src/SignatureReplay.sol`, an access-control example in `src/AccessControl.sol`, local attacker contracts with unit and fuzz tests in `test/`, and invariant tests in `test/SaferWithdraw.invariant.t.sol`.

> **Local education only.** Do not deploy these examples or send real funds to them. This repository is not an audit, security tool, or production-ready vault.

## Learning objectives

- Understand why external calls can transfer control to another contract.
- Recognize the reentrancy risk created by updating accounting after an external call.
- Compare an unsafe withdrawal flow with a CEI-style state update.
- Write and run Solidity tests with Foundry.
- Observe how a malicious receiver can recursively call a withdrawal function.

## Contracts

### `UnsafeWithdraw`

This is an intentionally vulnerable teaching example. Its `withdraw()` function sends ETH to the caller before clearing the caller's recorded credit. A recipient contract can re-enter while that credit is still available.

### `UnsafeWithdrawCheckedSubtraction`

This has the same late state update, but it writes `credit[msg.sender] -= amount` instead of `credit[msg.sender] = 0`. That one-line difference changes the outcome under Solidity 0.8 checked arithmetic. See [Why `= 0` matters](#why--0-matters).

### `GuardedWithdraw`

This keeps the late state update from `UnsafeWithdraw` on purpose, and adds a `nonReentrant` lock to `withdraw()`. The lock alone is enough to stop the drain: the nested call reverts with `Reentrancy()`.

The lock is held in transient storage (EIP-1153, available since the Cancun upgrade) using `tstore` and `tload`. Transient storage is cleared automatically when the transaction ends, and each access costs about 100 gas, compared with thousands for a lock in regular storage. The modifier still unlocks at the end of each call, so a second call later in the same transaction can enter.

In the gas report, `withdraw` costs 35,468 gas on `GuardedWithdraw` against a median of 35,080 on `SaferWithdraw`, so the lock adds about 400 gas.

The ordering is left wrong only to show what the lock does on its own. Production code should use both: correct ordering protects the function's own logic, and the lock also covers paths the ordering doesn't, such as another function re-entered while state is half-updated. Solidity 0.8.24 prints a warning (2394) for any use of transient storage; the warning text itself notes that a lock cleared at the end of each call is safe.

### `SaferWithdraw`

This example checks that the caller has a positive credit, clears the credit, emits `Withdrawn`, and only then makes the external call. If the transfer fails, the transaction reverts with `SendFailed()`, and the credit reset is undone with it.

It has no `receive()` function, so plain ETH transfers are rejected. ETH can only enter through `deposit()`, so every wei the contract holds is owed to a depositor. The invariant tests check exactly that.

This demonstrates CEI for this simple withdrawal path. It is not a complete security guarantee; real contracts need broader threat modeling, testing, and review. A reentrancy guard may also be appropriate depending on the full contract design and its external-call paths.

## Reentrancy demonstration

The test helper `ReentrantReceiver` deposits one ether and calls `withdraw()`. When it receives ETH, its `receive()` function attempts another withdrawal while the target has enough ETH for another one-ether payout.

The tests demonstrate the intended contrast:

- Against `UnsafeWithdraw`, the receiver can repeatedly withdraw using the uncleared credit and drain the target's five-ether test balance in addition to its own one-ether deposit.
- Against `SaferWithdraw`, the first withdrawal clears the receiver's credit before the callback. The recursive withdrawal therefore reverts, and the target's five-ether balance remains.

These are controlled local test scenarios, not instructions to attack a live contract.

### Why `= 0` matters

The drain of `UnsafeWithdraw` depends on how the credit is cleared. The attack nests six withdrawals, each paying 1 ETH. As the calls unwind, every frame runs the late state update:

- **`credit = 0`** (`UnsafeWithdraw`): writing zero never fails, so every frame succeeds and all six payouts stand. The target is drained.
- **`credit -= amount`** (`UnsafeWithdrawCheckedSubtraction`): the innermost frame takes the credit from 1 to 0, and the next frame tries to subtract 1 from 0. Solidity 0.8 reverts on underflow, which undoes that frame and every payout nested inside it. Frames alternate between succeeding and reverting on the way out. With six nested payouts the outermost frame reverts, so the whole attack fails and nothing is stolen.

The second version is **still buggy**. It's protected by an accident of arithmetic, not by design: code compiled before 0.8, code inside an `unchecked` block, or accounting that never subtracts would be drainable again. The real fix is the ordering in `SaferWithdraw`.

## Cross-function reentrancy

`src/CrossFunctionReentrancy.sol` shows why a lock on one function is not enough. Both contracts there have `deposit()`, `withdraw()` and a `transfer(to, amount)` function that moves credit between accounts.

- **`CrossFunctionVulnerable`**: `withdraw()` has a `nonReentrant` lock but still pays out before zeroing the credit, and `transfer()` has no lock. During the payout, the attacker re-enters through `transfer()` instead of `withdraw()`, so the lock never triggers. The attacker moves its not-yet-cleared 1 ETH credit to an accomplice, and then `withdraw()` zeroes the attacker's (now empty) credit. The accomplice withdraws 1 ETH too: one deposit, paid out twice, with the extra ETH taken from other depositors.
- **`CrossFunctionSafer`**: `withdraw()` zeroes the credit before paying out. During the payout every function sees the updated balance, so `transfer()` fails with `InsufficientCredit()`, with no lock needed. Putting every function that changes state behind one shared lock would also work.

The lesson: a lock protects the functions it's on. Correct ordering protects the state itself, from any function.

## Read-only reentrancy

`src/ReadOnlyReentrancy.sol` shows an attack where nothing in the vulnerable contract is ever written to wrongly. Instead, *another* protocol reads a wrong value from it.

- **`ReadOnlyVulnerableVault`** issues shares for ETH, priced by `pricePerShare() = balance / totalShares`. `withdraw()` has a `nonReentrant` lock and burns the caller's own shares before paying out, so the vault itself can't be drained. But it reduces `totalShares` only *after* the payout. While the ETH is being sent, the balance has dropped and `totalShares` hasn't, so the price reads too low.
- **`ShareExchange`** is a separate protocol that sells its vault shares at `pricePerShare()`. It has no bug of its own.
- **The attack:** the exchange holds 10 ETH of shares, and the attacker deposits 10 ETH. The attacker withdraws everything, and during the payout the price reads 0.5 instead of 1. The attacker buys all the exchange's shares for 5 ETH, then redeems them for 10 ETH once the vault is back to normal. The attacker ends with 15 ETH, and the exchange has lost 5 ETH.
- **Why the lock doesn't help:** `pricePerShare()` is a view function. It can't change state, so it isn't locked, and other protocols are exactly the ones calling it.
- **`ReadOnlySaferVault`** finishes all accounting before paying out, so the price is correct at every moment and the attacker gains nothing. Another fix is to make the view revert while the lock is held, so readers can't get a mid-update value.

This is the pattern behind real exploits that read Curve pool prices during an ETH payout.

## Signature replay

`src/SignatureReplay.sol` has two vaults that pay out ETH to anyone holding a voucher signed by a trusted `signer`. Signing off-chain saves the signer a transaction per payment, but a signature is just bytes: anyone who sees one can submit it again.

- **`SignatureReplayVulnerable`** signs only `(to, amount)`. It never records that a voucher was used, so one 1 ETH voucher can be claimed five times to drain a 5 ETH vault. The signature also says nothing about which contract or chain it's for, so it works on every other deployment that trusts the same signer.
- **`SignatureReplaySafer`** signs EIP-712 typed data and closes each gap:
  - A **per-recipient nonce** is part of the signed data and goes up on every claim, so each voucher works exactly once.
  - A **deadline** makes an unused voucher expire.
  - The **domain separator** includes the contract's address and `block.chainid`, so a voucher for one deployment, or for the same address on another chain, doesn't verify.
  - It rejects **high-s signatures**. For every valid signature `(v, r, s)` there is a twin `(v', r, n - s)` that recovers the same signer. This contract's nonce already stops that twin from being replayed, but code that marks used signatures by their hash would accept it as a new one. It also rejects a recovered zero address, which `ecrecover` returns for garbage input.
  - The nonce is bumped before the ETH is sent (CEI).

In production, OpenZeppelin's `ECDSA` and `EIP712` libraries handle the malleability and domain details.

## Access control

`src/AccessControl.sol` has a treasury holding ETH that only its owner should be able to sweep.

- **`TreasuryVulnerable`** has two separate mistakes:
  - **Re-callable initializer.** `initialize(owner)` sets the owner but never records that it has run. Anyone can call it again, make themselves owner, and sweep the treasury. An unprotected initializer is what let attackers take over the Parity multisig wallet library in 2017.
  - **`tx.origin` authorization.** `sweep()` checks `tx.origin == owner`. `tx.origin` is the account that started the transaction, not the contract or account that called `sweep()`. If the owner is tricked into calling a malicious contract (here, a fake airdrop claim), that contract can call `sweep()` and the check still passes.
- **`TreasurySafer`** fixes both and adds one more safeguard:
  - The owner is set in the **constructor**, so nobody else ever gets a chance to claim it. Proxy contracts can't use constructors, so they need an initializer that can run only once, such as OpenZeppelin's `Initializable`.
  - `onlyOwner` checks **`msg.sender`**, the direct caller, so a phishing contract is rejected.
  - **Two-step ownership transfer:** the owner nominates a new owner, who must then call `acceptOwnership()`. A mistyped address can't take over or lock the treasury, because that address will never accept.

## Requirements

- [Foundry](https://book.getfoundry.sh/) (Forge)
- Solidity 0.8.24 targeting the Cancun EVM version, both configured in `foundry.toml`
- [forge-std](https://github.com/foundry-rs/forge-std), included as a git submodule in `lib/`

## Setup

Clone the repository with its submodule:

```bash
git clone --recurse-submodules https://github.com/cbt0116/solidity-security-lab.git
cd solidity-security-lab
```

If you've already cloned it without submodules, run `git submodule update --init --recursive`.

Build the contracts and tests:

```bash
forge build
```

Run the test suite:

```bash
forge test -vv
```

## Tests included

| Test | What it checks |
|---|---|
| `testUnsafeWithdrawCanBeDrainedByReentrancy` | The malicious receiver drains the intentionally vulnerable contract with six nested withdrawals |
| `testCheckedSubtractionAccidentallyStopsTheDrain` | With `-= amount`, checked arithmetic makes the same attack revert, and the victim keeps its funds |
| `testGuardBlocksReentrancyDespiteLateUpdate` | The lock alone stops the drain, even though the credit is still cleared after the external call |
| `testGuardRevertsWithReentrancyError` | The nested call fails with exactly `Reentrancy()`, not some other error |
| `testGuardUnlocksBetweenCallsInSameTransaction` | The lock is released after each call, so two withdrawals in one transaction both work |
| `testSaferWithdrawBlocksReentrancy` | CEI prevents the receiver from withdrawing the same credit again |
| `testSaferWithdrawReturnsDepositedEther` | A normal deposit and withdrawal pays out correctly and emits `Withdrawn` |
| `testSaferWithdrawRejectsEmptyCredit` | A caller with no credit gets `NothingToWithdraw()` |
| `testSaferWithdrawRejectsSecondWithdrawal` | Withdrawing twice fails the second time with `NothingToWithdraw()` |
| `testSendFailureRevertsAndKeepsCredit` | If the recipient rejects ETH, the call reverts with `SendFailed()` and the credit is kept |
| `testDirectEtherTransferIsRejected` | Plain ETH sent to the contract is rejected instead of becoming stuck and uncredited |
| `testWithdrawDoesNotTouchOtherUsers` | One user's withdrawal leaves another user's credit unchanged |
| `testLockOnWithdrawOnlyStillAllowsDoubleSpend` | Re-entering through the unlocked `transfer()` lets one 1 ETH deposit be withdrawn twice |
| `testChecksEffectsInteractionsBlocksCrossFunctionReentrancy` | With correct ordering, the same attack's `transfer()` fails and the victim keeps all 5 ETH |
| `testSaferTransferMovesCredit` | A normal `transfer()` moves credit between accounts |
| `testSaferTransferRejectsInsufficientCredit` | Transferring more than you have fails with `InsufficientCredit()` |
| `testStalePriceLetsAttackerBuyHalfPrice` | During the payout the vault reports half the true price; the attacker turns 10 ETH into 15 ETH at the exchange's expense |
| `testConsistentStateKeepsPriceCorrect` | With all accounting done before the payout, the price stays correct and the attacker makes no profit |
| `testSaferVaultRoundTrip` | A normal deposit and withdrawal through the share vault |
| `testSaferVaultRejectsOverWithdraw` | Withdrawing more shares than you own fails with `InsufficientShares()` |
| `testExchangeRejectsWrongPayment` | The exchange refuses a payment that doesn't match the share price |
| `testVoucherCanBeReplayedToDrain` | One signed 1 ETH voucher is claimed five times and drains the vault |
| `testVoucherReplaysOnAnotherDeployment` | A voucher meant for one deployment also pays out on a second one with the same signer |
| `testSaferClaimPaysOnce` | A valid voucher pays once; resubmitting it fails with `InvalidSignature()` |
| `testSaferRejectsVoucherForAnotherDeployment` | A voucher signed for one deployment fails on another |
| `testSaferRejectsVoucherFromAnotherChain` | The same voucher fails after the chain ID changes |
| `testSaferRejectsExpiredVoucher` | A voucher used after its deadline fails with `Expired()` |
| `testSaferRejectsMalleableSignature` | The high-s twin of a valid signature recovers the signer but is still rejected |
| `testSaferRejectsTamperedAmount` | Changing the amount in a valid voucher makes it fail |
| `testAnyoneCanReinitializeAndTakeOver` | An attacker calls `initialize()` again, becomes owner and sweeps the 10 ETH treasury |
| `testTxOriginLetsPhishingContractSweep` | The owner calls a fake airdrop contract, which sweeps the treasury because `tx.origin` is still the owner |
| `testSaferBlocksPhishingContract` | With a `msg.sender` check, the same phishing call fails and the treasury keeps its ETH |
| `testSaferRejectsNonOwnerSweep` | A non-owner calling `sweep()` gets `NotOwner()` |
| `testSaferOwnerCanSweep` | The owner can sweep the treasury |
| `testTwoStepOwnershipTransfer` | Ownership changes only once the nominee accepts, and the old owner loses access |
| `testOnlyPendingOwnerCanAccept` | Anyone other than the nominee gets `NotPendingOwner()` when accepting |
| `testNonOwnerCannotNominate` | A non-owner can't start an ownership transfer |
| `testFuzzDepositThenWithdrawRoundTrips` | Fuzz test: for any amount, the user gets back exactly what they deposited |
| `invariant_balanceEqualsTotalCredit` | Invariant test: across random deposits and withdrawals from three users, the contract's balance always equals the total it owes |
| `invariant_creditsSumToTotal` | Invariant test: the per-user credits always add up to the tracked total |

The tests use Foundry cheatcodes such as `vm.deal` and `vm.prank` to fund and impersonate accounts locally. No live network or real funds are involved.

Every push and pull request runs `forge fmt --check`, `forge build` and `forge test` on GitHub Actions.

## Static analysis

[docs/slither.md](docs/slither.md) records a Slither 0.11.6 run over `src/` and reviews all 33 findings. Slither flags every intentionally vulnerable reentrancy contract and raises no reentrancy finding for `SaferWithdraw`, `CrossFunctionSafer` or `ReadOnlySaferVault`. It also reports a false positive on `GuardedWithdraw`, because it doesn't recognize a hand-written transient-storage lock. It misses the signature replay bug entirely, because it has no detector for reused signatures. It catches the `tx.origin` check in `TreasuryVulnerable`, but not its re-callable `initialize()`.

## Scope and limitations

The examples are deliberately minimal:

- They account only for ETH deposits and withdrawals.
- Apart from the access-control example, they do not include ownership, pausing, or emergency recovery.
- `SaferWithdraw` uses CEI but does not include a dedicated reentrancy-guard modifier.
- The fuzz and invariant tests cover this one withdrawal contract. They are not formal verification, and the invariant assumes no ETH is forced in through `selfdestruct` or block rewards.
- The repository includes one [Slither](docs/slither.md) run with each finding reviewed, but no independent security review.
- Other topics such as oracle manipulation, accounting assumptions, and denial of service are future learning topics, not implemented examples.

## Responsible use

The vulnerable contract is intentionally unsafe and must remain confined to local learning and testing environments. Do not deploy it to a public network or use it to hold real assets. Treat the safer example as a teaching aid, not as an audited template.

## Roadmap

- Explore oracle freshness and manipulation risks in isolated examples

## License

Released under the [MIT License](LICENSE).
