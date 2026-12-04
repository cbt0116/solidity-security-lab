# Slither static analysis

[Slither](https://github.com/crytic/slither) is a static analyzer for Solidity. This page records one run over `src/` and reviews every finding. The raw output is in [`slither-output.txt`](slither-output.txt).

## How it was run

| Item | Version |
|---|---|
| Slither | 0.11.6 |
| Solidity | 0.8.24 (`evm_version = "cancun"`) |
| Forge | 1.10.1 |

```bash
slither . --filter-paths "lib/|test/" --exclude-dependencies
```

`--filter-paths` leaves out forge-std and the test contracts, so only `src/` is analyzed. Slither ran 102 detectors on 15 contracts and reported 33 results.

## Summary

| Detector | Severity | Results | Verdict |
|---|---|---|---|
| `arbitrary-send-eth` | High | 1 | Intended |
| `reentrancy-eth` | High | 5 | 4 intended, 1 false positive |
| `erc20-interface` | Medium | 2 | False positive |
| `incorrect-equality` | Medium | 1 | False positive |
| `locked-ether` | Medium | 1 | Real, accepted for the demo |
| `tx-origin` | Medium | 1 | Intended |
| `missing-zero-check` | Low | 8 | 4 accepted, 4 worth fixing in real code |
| `reentrancy-events` | Low | 2 | Intended |
| `timestamp` | Low | 1 | Accepted |
| `low-level-calls` | Informational | 11 | Accepted |

**Not reported:** Slither raised no reentrancy finding for `SaferWithdraw`, `CrossFunctionSafer` or `ReadOnlySaferVault`, and no `tx-origin` or `arbitrary-send-eth` finding for `TreasurySafer`. All three finish their state updates before the external call, and the analyzer agrees with the tests that they are not vulnerable.

**Missed:** Slither raised nothing about the signature replay in `SignatureReplayVulnerable`. It has no detector for a signature that can be reused, so the bug that `testVoucherCanBeReplayedToDrain` exploits doesn't appear in this report at all. Static analysis finds some bug patterns; a clean result says nothing about the bugs it has no detector for.

It also missed the re-callable `initialize()` in `TreasuryVulnerable`, which lets anyone take ownership (`testAnyoneCanReinitializeAndTakeOver`). Slither's initializer detectors look for upgradeable-proxy patterns such as OpenZeppelin's `Initializable`, and this plain contract has none. It flagged the same `sweep()` for other reasons, but not for the takeover.

## Findings

### `arbitrary-send-eth`: ETH sent to a user-chosen address (High, 1 result)

**Intended.** `TreasuryVulnerable.sweep(to)` sends the whole balance to any `to`. Slither raises this when it can't find a `msg.sender` check guarding the send. The only check here is on `tx.origin`, which a phishing contract can pass (`testTxOriginLetsPhishingContractSweep`). `TreasurySafer.sweep` has the same send but is guarded by `onlyOwner` on `msg.sender`, so Slither doesn't flag it.

### `tx-origin`: `tx.origin` used for authorization (Medium, 1 result)

**Intended.** This is the phishing bug in `TreasuryVulnerable.sweep`. Slither identifies it exactly.

### `reentrancy-eth`: ETH sent before state is updated (High, 5 results)

| Contract | Verdict |
|---|---|
| `UnsafeWithdraw.withdraw()` | **Intended.** This is the vulnerability the repo demonstrates. `testUnsafeWithdrawCanBeDrainedByReentrancy` exploits it. |
| `UnsafeWithdrawCheckedSubtraction.withdraw()` | **Intended.** The ordering bug is still there; checked arithmetic only stops this particular attack by accident. Slither is right to flag it. |
| `CrossFunctionVulnerable.withdraw()` | **Intended.** Slither names `transfer(address,uint256)` as a function that can be used in a cross-function reentrancy, which is exactly the attack in `testLockOnWithdrawOnlyStillAllowsDoubleSpend`. The lock on `withdraw()` doesn't hide it. |
| `ReadOnlyVulnerableVault.withdraw(uint256)` | **Intended.** `totalShares` is reduced after the payout, and Slither lists `pricePerShare()` as a function that reads it, which is the read-only reentrancy that `testStalePriceLetsAttackerBuyHalfPrice` exploits. Slither has no detector specifically for read-only reentrancy; it catches this one because the late write and the view that reads it are in the same contract. It can't see that the real victim is a different protocol, `ShareExchange`. |
| `GuardedWithdraw.withdraw()` | **False positive.** The function is protected by a `nonReentrant` lock in transient storage, and `testGuardBlocksReentrancyDespiteLateUpdate` shows the drain fails. Slither doesn't recognize a hand-written `tload`/`tstore` lock, so it judges the function by its call order alone. In a real codebase you'd either fix the ordering (which removes the finding and is better anyway) or suppress it with a `// slither-disable-next-line reentrancy-eth` comment that explains why. |

### `erc20-interface`: incorrect ERC-20 interface (Medium, 2 results)

**False positive.** Both cross-function contracts have `transfer(address,uint256)` with no return value. Slither assumes any function with that signature is meant to be the ERC-20 `transfer`, which must return `bool`. These contracts are not tokens; `transfer` moves internal credit.

The finding still points at a real risk: a wallet or integration that sees `transfer(address,uint256)` may treat the contract as a token. Renaming the function to `transferCredit` would remove the ambiguity. The name was kept here so the example matches the textbook form of the attack.

### `incorrect-equality`: dangerous strict equality (Medium, 1 result)

**False positive.** `pricePerShare()` checks `totalShares == 0`. This detector warns about `==` comparisons on values an attacker can push to an exact number, most often `address(this).balance`, which anyone can change by forcing ETH in. `totalShares` only changes through `deposit()` and `withdraw()`, and the check exists only to avoid dividing by zero, so `==` is correct here.

### `locked-ether`: contract can receive ETH but never send it (Medium, 1 result)

**Real, accepted for the demo.** `ShareExchange.buyShares()` is payable, and the exchange has no way to withdraw the ETH it is paid. In these tests the exchange's ETH balance is only used to measure its loss. A real exchange would need an owner-only withdrawal function, which would also bring in access control. That's left out to keep the read-only example focused.

### `missing-zero-check`: address not checked against zero (Low, 8 results)

| Location | Verdict |
|---|---|
| `signer_` in both `SignatureReplay` constructors | **Worth fixing in real code.** If `signer` were deployed as `address(0)`, the vulnerable contract would accept any garbage signature, because `ecrecover` returns `address(0)` for invalid input. `SignatureReplaySafer` already rejects a zero recovered address, so a zero signer there would only make every claim fail. A constructor check costs nothing and catches a deployment mistake. It's left out to keep the examples short. |
| `owner_` in `TreasuryVulnerable.initialize` | **Worth fixing in real code**, though the real problem with this function is that anyone can call it again. |
| `newOwner` in `TreasurySafer.transferOwnership` | **Worth fixing in real code.** Nominating `address(0)` can't lose ownership, because nobody can accept as `address(0)`, but it does cancel a pending nomination silently. An explicit check, or a separate cancel function, makes the intent clear. |
| `to` in both treasury `sweep` functions | **Accepted.** Only the owner (or, in the vulnerable treasury, an attacker) chooses `to`. |
| `to` in both `claim` functions | **Accepted.** `to` is part of the signed voucher, so it's whatever the signer chose. A voucher for `address(0)` would burn ETH, but only if the signer signed one. |

### `timestamp`: `block.timestamp` used in a comparison (Low, 1 result)

**Accepted.** `SignatureReplaySafer` compares `block.timestamp` with the voucher's deadline. A block proposer can shift the timestamp only a few seconds, which doesn't matter for a deadline measured in minutes or hours.

### `reentrancy-events`: event emitted after the external call (Low, 2 results)

**Intended.** `UnsafeWithdraw` and `UnsafeWithdrawCheckedSubtraction` emit `Withdrawn` after paying out. When the call is re-entered, the nested `Withdrawn` events are emitted before the outer ones, so off-chain tools see them in a misleading order. Both contracts are vulnerable on purpose. The safer contracts emit before the call.

`GuardedWithdraw` also emits after the call but this detector didn't flag it. The lock means the event can't be reordered in practice, but this run doesn't show why Slither skipped it, so don't rely on the detector to catch every case.

### `low-level-calls`: use of `call` (Informational, 11 results)

**Accepted.** Every contract sends ETH with `call{value: amount}("")`: most to `msg.sender`, the share vaults through a shared `_send` helper, the signature vaults to the voucher's `to`, and the treasuries to the `to` chosen by the owner. This is the recommended way to send ETH: `transfer` and `send` forward only 2,300 gas, which breaks for smart-contract wallets and can break again if gas costs change, as they did in EIP-1884. Each call's return value is checked, and a failure reverts with `SendFailed()`.

## Reproducing

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install slither-analyzer==0.11.6
slither . --filter-paths "lib/|test/" --exclude-dependencies
```

Slither exits with a non-zero code when it reports findings, so it isn't part of the CI workflow: the vulnerable examples would always fail it.
