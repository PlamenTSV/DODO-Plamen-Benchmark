# Breadth Analysis Agent #4: Semi-Trusted Roles + Storage Layout Safety + Temporal Parameter Staleness

---

## Finding [AC-1]: Bot Can Steal Refunds Intended for Non-EVM Users (Bitcoin/Solana)

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5,6,7 | ✗4(N/A — no external dependency beyond gateway) | ✗8(single-step claim)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✓, R8:✗(single-step), R10:✓, R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle)]
**Severity**: High
**Location**: GatewayCrossChain.sol:L571-L590, GatewayTransferNative.sol:L661-L680

**Description**:
When `claimRefund()` is called for a refund whose `walletAddress.length != 20` (i.e., a Bitcoin or Solana address), the receiver defaults to `msg.sender`:

```solidity
function claimRefund(bytes32 externalId) external {
    RefundInfo storage refundInfo = refundInfos[externalId];

    address receiver = msg.sender;
    if(refundInfo.walletAddress.length == 20) {
        receiver = address(uint160(bytes20(refundInfo.walletAddress)));
    }
    require(bots[msg.sender] || msg.sender == receiver, "INVALID_CALLER");
    // ...
    TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount);
```

For non-20-byte wallet addresses (Bitcoin ~25-34 bytes, Solana 32 bytes), `receiver` stays as `msg.sender`. The access control check `msg.sender == receiver` is then trivially satisfied because `receiver = msg.sender`. This means **any address** can call `claimRefund()` for any non-EVM refund and receive the tokens to themselves on ZetaChain, rather than the intended Bitcoin/Solana recipient.

The bot system is documented as: "refund bots collect the tokens and process the refund manually." However, the current implementation does not restrict this to bots only for non-EVM refunds. Any random caller, not just authorized bots, can front-run the legitimate refund claim.

**Impact**:
Direct theft of refund tokens. Any user whose cross-chain transaction to Bitcoin or Solana reverts/aborts will have their refund tokens stolen by a front-running attacker who monitors `EddyCrossChainRefund` events and immediately calls `claimRefund()` with the emitted `externalId`. The attacker receives ZRC20 tokens on ZetaChain while the legitimate Bitcoin/Solana user receives nothing.

**Evidence**:
- GatewayCrossChain.sol:L574 — `address receiver = msg.sender;`
- GatewayCrossChain.sol:L575-L576 — only overrides receiver if `walletAddress.length == 20`
- GatewayCrossChain.sol:L578 — `require(bots[msg.sender] || msg.sender == receiver, "INVALID_CALLER")` — always true when receiver == msg.sender
- Same pattern at GatewayTransferNative.sol:L664-L668

### Postcondition Analysis (CONFIRMED)
**Postconditions Created**: Attacker receives refund tokens; refundInfos entry is deleted preventing legitimate claim
**Postcondition Types**: STATE, BALANCE
**Who Benefits**: Any external attacker monitoring refund events

---

## Finding [AC-2]: GatewayTransferNative.withdraw() is Public Without Access Control — Allows Anyone to Drain Contract Tokens

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5,6,7 | ✗4(N/A)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle)]
**Severity**: Critical
**Location**: GatewayTransferNative.sol:L286-L304

**Description**:
The `withdraw()` function in GatewayTransferNative is declared `public` with **no access control**, while the identical function in GatewayCrossChain is `internal`:

```solidity
// GatewayTransferNative.sol:L291
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) public {  // <--- PUBLIC, no modifier
    gateway.withdraw(
        sender,
        amount,
        outputToken,
        RevertOptions({...})
    );
}
```

Compare with GatewayCrossChain.sol:L277:
```solidity
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) internal {  // <--- INTERNAL
```

Any external caller can invoke `withdraw()` on GatewayTransferNative to call `gateway.withdraw()`, which withdraws ZRC20 tokens held by the contract to an arbitrary `sender` address on any supported chain. The `sender` parameter (bytes) specifies the recipient, and `amount` + `outputToken` are attacker-controlled.

The contract holds tokens during cross-chain operations (between `onCall` receiving tokens and completing the withdrawal), and may also hold refund tokens in `refundInfos`. An attacker can call `withdraw()` to drain any ZRC20 token balance.

**Impact**:
Critical fund loss. An attacker can drain all ZRC20 tokens held by the GatewayTransferNative contract by calling `withdraw()` with their own address as the recipient. This includes tokens temporarily held during cross-chain processing and tokens stored for pending refunds.

**Evidence**:
- GatewayTransferNative.sol:L291 — `function withdraw(...) public` — no access modifier
- GatewayCrossChain.sol:L277 — `function withdraw(...) internal` — correctly restricted
- The function calls `gateway.withdraw(sender, amount, outputToken, ...)` where all parameters are caller-controlled

### Postcondition Analysis (CONFIRMED)
**Postconditions Created**: Contract ZRC20 balance drained to attacker-specified address; pending refunds become unclaimable (tokens gone)
**Postcondition Types**: STATE, BALANCE
**Who Benefits**: Any external attacker

---

## Finding [AC-3]: Missing __gap Storage Variables in All UUPS Upgradeable Contracts

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role) | ✗7(uncertain — depends on future upgrade plans)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R13:✗(not design-related), R14:✗(no aggregate variables)]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L19, GatewaySend.sol:L14, GatewayTransferNative.sol:L20

**Description**:
All three contracts use UUPS upgradeable proxy pattern (via OpenZeppelin's `UUPSUpgradeable`) but none declare `__gap` storage variables. The standard OpenZeppelin practice for upgradeable contracts is to reserve storage slots using `uint256[50] private __gap;` to allow adding new state variables in future upgrades without colliding with child contract storage.

Current storage layout (GatewayCrossChain as example):
```
Slot 0: Initializable._initialized, _initializing
Slot 1: OwnableUpgradeable._owner
Slot 2-51: OwnableUpgradeable.__gap (50 slots)
Slot 52: UUPSUpgradeable.__gap (if present)
... then contract's own variables:
EddyTreasurySafe, DODORouteProxy, DODOApprove, refundInfos, bots, feePercent, slippage, gasLimit, gateway
```

If a future upgrade adds a new state variable between existing ones, it would overwrite subsequent storage slots, corrupting contract state.

**Impact**:
Future upgrades that add state variables to these contracts risk storage collision, which could corrupt critical state like `refundInfos`, `bots`, `feePercent`, `gateway`, etc. This is a well-known pattern risk for upgradeable contracts. The impact is conditional on a future upgrade being performed incorrectly.

**Evidence**:
- GatewayCrossChain.sol — no `__gap` declared anywhere in contract body
- GatewaySend.sol — no `__gap` declared
- GatewayTransferNative.sol — no `__gap` declared
- OpenZeppelin's own upgradeable contracts all include `__gap` (e.g., OwnableUpgradeable has `uint256[49] private __gap`)

---

## Finding [AC-4]: Missing gasLimit Setter in GatewayCrossChain — Immutable After Initialization

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R13:✗(not design-related), R14:✗(no aggregate variables)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol (entire contract — setter is absent)

**Description**:
GatewayCrossChain has a `gasLimit` state variable (set during `initialize()` at L125) that is used in all cross-chain gateway calls (`withdrawAndCall` at L259, `withdraw` at L293, `_handleEvmOrSolanaWithdraw` at L385). However, unlike GatewaySend (L96: `setGasLimit`) and GatewayTransferNative (L148: `setGasLimit`), GatewayCrossChain has **no `setGasLimit()` function**.

```solidity
// GatewaySend.sol:L96
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit;
}

// GatewayTransferNative.sol:L148
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit;
}

// GatewayCrossChain.sol — NO setGasLimit function exists
```

The `gasLimit` value is critical because:
1. It determines gas for cross-chain withdrawals via `CallOptions({ gasLimit: gasLimit })`
2. It determines gas for revert handling via `RevertOptions({ onRevertGasLimit: gasLimit })`
3. It affects gas fee calculations via `IZRC20.withdrawGasFeeWithGasLimit(gasLimit)`

If the initially set `gasLimit` becomes insufficient (e.g., due to destination chain gas price increases, network congestion changes, or protocol upgrades requiring more gas), GatewayCrossChain cannot be updated without a full contract upgrade.

**Impact**:
If `gasLimit` becomes inappropriate for the destination chain, all cross-chain swaps routed through GatewayCrossChain will either fail (gasLimit too low) or overpay for gas (gasLimit too high, leading to higher gas fees deducted from user output amounts). Fixing requires a full UUPS upgrade rather than a simple setter call.

**Evidence**:
- GatewayCrossChain.sol:L125 — `gasLimit = _gasLimit;` (set only in initialize)
- GatewayCrossChain.sol — no `setGasLimit` function (grep confirms absence)
- GatewaySend.sol:L96-L98 — has `setGasLimit`
- GatewayTransferNative.sol:L148-L150 — has `setGasLimit`
- GatewayCrossChain.sol:L259 — `gasLimit: gasLimit` in CallOptions
- GatewayCrossChain.sol:L385 — `IZRC20(decoded.targetZRC20).withdrawGasFeeWithGasLimit(gasLimit)` — gas fee amount depends on gasLimit value

### Postcondition Analysis (CONFIRMED)
**Postconditions Created**: Stale gasLimit cannot be updated; cross-chain operations may fail or be uneconomical
**Postcondition Types**: STATE
**Who Benefits**: No direct attacker benefit; operational risk for the protocol

---

## Finding [AC-5]: Missing slippage Setter in GatewayCrossChain and GatewayTransferNative — Immutable After Initialization

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R13:✗(not design-related), R14:✗(no aggregate variables)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L124 (initialize only), GatewayTransferNative.sol:L125 (initialize only)

**Description**:
The `slippage` state variable controls the tolerance for Uniswap V2 gas token swaps in `_swapAndSendERC20Tokens()`:

```solidity
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
```

Both GatewayCrossChain and GatewayTransferNative set `slippage` only during `initialize()` and provide **no setter function** to update it. Neither contract has a `setSlippage()` function.

The `slippage` parameter directly affects:
1. How much extra the user pays in target tokens to cover gas swap price movement
2. Susceptibility to sandwich attacks on the Uniswap V2 gas swap

If market conditions change (e.g., ZetaChain DEX liquidity changes, gas token volatility increases), the slippage cannot be adjusted without a full UUPS upgrade.

Additionally, there is no upper bound validation during `initialize()`. If `slippage` is set to an unreasonably high value (e.g., 500 = 50%), users would lose a significant portion of their output to slippage on the gas token swap. Conversely, if set too low, legitimate gas swaps would revert during volatile periods.

**Impact**:
Operational risk: inability to tune slippage tolerance without contract upgrade. If slippage is too high, users are exposed to sandwich attacks on the Uniswap V2 gas swap. If too low, cross-chain transactions revert during volatile periods when gas token prices fluctuate. Both GatewayCrossChain and GatewayTransferNative are affected identically.

**Evidence**:
- GatewayCrossChain.sol:L124 — `slippage = _slippage;` (initialize only)
- GatewayCrossChain.sol:L315 — `uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;`
- GatewayTransferNative.sol:L125 — `slippage = _slippage;` (initialize only)
- GatewayTransferNative.sol:L319 — same formula
- Neither contract has a `setSlippage()` function

---

## Finding [AC-6]: feePercent Has No Upper Bound — Owner Can Set to 100% or Higher

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role — owner is FULLY_TRUSTED)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R13:✗(not design-related), R14:✓]
**[ASSUMPTION-DEP: TRUSTED-ACTOR]**
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L142-L145, GatewayTransferNative.sol:L143-L146

**Description**:
The `setFeePercent()` function accepts any `uint256` value with no maximum bound:

```solidity
function setFeePercent(uint256 _feePercent) external onlyOwner {
    feePercent = _feePercent;
    emit FeePercentUpdated(_feePercent);
}
```

Fee calculation in `_handleFeeTransfer()`:
```solidity
platformFeesForTx = (amount * feePercent) / 1000;
```

If `feePercent >= 1000`, the platform fee equals or exceeds the full input amount, leaving zero or causing underflow for the subsequent swap. Since Solidity 0.8.x has overflow protection, setting `feePercent = 1000` would result in `amount -= platformFeesForTx` = 0, causing the swap to fail or produce zero output.

While the owner is FULLY_TRUSTED per the project's trust assumptions, the lack of a maximum bound is a defense-in-depth concern. A compromised owner key or governance error could extract 100% of user funds.

**Impact**:
If owner sets `feePercent >= 1000`: all user cross-chain swaps through GatewayCrossChain and GatewayTransferNative have 100%+ of their tokens taken as fees. Users receive zero output. If `feePercent` is set to a very large value, `(amount * feePercent) / 1000` could also overflow for large amounts, though this is less likely in practice.

**Evidence**:
- GatewayCrossChain.sol:L142-L145 — `setFeePercent` has no bounds check
- GatewayCrossChain.sol:L298 — `platformFeesForTx = (amount * feePercent) / 1000;`
- GatewayTransferNative.sol:L143-L146 — same setter, no bounds
- GatewayTransferNative.sol:L345 — same formula

### Postcondition Analysis (CONFIRMED)
**Postconditions Created**: All user funds taken as fee; users receive zero output on swaps
**Postcondition Types**: BALANCE
**Who Benefits**: Fee recipient (EddyTreasurySafe) controlled by owner

---

## Finding [AC-7]: Admin Setters Accept address(0) for Critical Protocol Addresses

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role — owner is FULLY_TRUSTED)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R13:✗(not design-related), R14:✗(no aggregate variables)]
**[ASSUMPTION-DEP: TRUSTED-ACTOR]**
**Severity**: Low
**Location**: GatewayCrossChain.sol:L132-L155, GatewaySend.sol:L86-L93, GatewayTransferNative.sol:L133-L159

**Description**:
All setter functions for critical addresses (`setDODORouteProxy`, `setDODOApprove`, `setGateway`, `setEddyTreasurySafe`) across all three contracts accept `address(0)` without validation:

```solidity
function setDODORouteProxy(address _dodoRouteProxy) external onlyOwner {
    DODORouteProxy = _dodoRouteProxy;  // No zero-address check
    emit DODORouteProxyUpdated(_dodoRouteProxy);
}
```

Setting any of these to `address(0)` would cause:
- `DODORouteProxy = address(0)`: All DODO swaps revert (call to address(0))
- `DODOApprove = address(0)`: Token approvals to address(0) — tokens cannot be pulled by DODO
- `gateway = address(0)`: `onlyGateway` modifier always reverts (no caller matches address(0)), all cross-chain operations blocked
- `EddyTreasurySafe = address(0)`: Platform fees sent to burn address (permanent loss)

**Impact**:
Accidental setting of any critical address to `address(0)` would brick the respective contract functionality (DODORouteProxy/DODOApprove: swaps fail; gateway: all cross-chain ops blocked; EddyTreasurySafe: fees permanently burned). Since owner is FULLY_TRUSTED, this is a defense-in-depth concern.

**Evidence**:
- GatewayCrossChain.sol:L132 — `setDODORouteProxy` no zero check
- GatewayCrossChain.sol:L137 — `setDODOApprove` no zero check
- GatewayCrossChain.sol:L147 — `setGateway` no zero check
- GatewayCrossChain.sol:L152 — `setEddyTreasurySafe` no zero check
- Same pattern in GatewaySend.sol and GatewayTransferNative.sol

---

## Finding [AC-8]: Missing Event Emissions on setBot and setGasLimit

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R13:✗(not design-related)]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L157-L159, GatewaySend.sol:L96-L98, GatewayTransferNative.sol:L148-L150, GatewayTransferNative.sol:L162-L164

**Description**:
Several admin setter functions do not emit events when state is changed:

1. `setBot()` in GatewayCrossChain.sol:L157-L159 and GatewayTransferNative.sol:L162-L164:
```solidity
function setBot(address bot, bool isAllowed) external onlyOwner {
    bots[bot] = isAllowed;
    // No event emitted
}
```

2. `setGasLimit()` in GatewaySend.sol:L96-L98 and GatewayTransferNative.sol:L148-L150:
```solidity
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit;
    // No event emitted
}
```

All other setters in the protocol emit events (e.g., `FeePercentUpdated`, `DODORouteProxyUpdated`, etc.).

**Impact**:
Off-chain monitoring systems and indexers cannot track bot authorization changes or gas limit updates. For `setBot`, this is particularly important because bots have the privileged ability to claim refunds on behalf of users — adding/removing bot authorization should be observable. For `setGasLimit`, gas limit changes affect the cost of all cross-chain operations.

**Evidence**:
- GatewayCrossChain.sol:L157-L159 — `setBot` has no event
- GatewayTransferNative.sol:L162-L164 — `setBot` has no event
- GatewaySend.sol:L96-L98 — `setGasLimit` has no event
- GatewayTransferNative.sol:L148-L150 — `setGasLimit` has no event
- Compare: `setFeePercent` emits `FeePercentUpdated`, `setDODORouteProxy` emits `DODORouteProxyUpdated`

---

## Finding [AC-9]: Cross-Chain Parameters (feePercent, slippage, gasLimit, DODORouteProxy) Can Change Between Transaction Submission and Execution

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5,6 | ✗4(N/A) | ✗8(✓ — this IS the staleness finding)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✓, R8:✓, R10:✓, R13:✗(not design-related), R14:✗(no aggregate variables)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L297-L300 (feePercent), L315 (slippage), L259 (gasLimit), L347 (DODORouteProxy); GatewayTransferNative.sol:L341-L347 (feePercent), L319 (slippage), L268 (gasLimit), L435 (DODORouteProxy)

**Description**:
Cross-chain swaps have an inherent time delay between when a user submits a transaction on the source chain and when it executes on ZetaChain (GatewayCrossChain/GatewayTransferNative). During this delay, the owner can change any of the following parameters that affect execution:

1. **feePercent**: User expects 0.5% fee, but owner increases to 5% before execution. User loses 10x more to fees.
2. **slippage**: Owner increases slippage tolerance, making the Uniswap gas swap more susceptible to sandwich attacks.
3. **gasLimit**: Owner changes gasLimit, altering the gas fee amount deducted from user output.
4. **DODORouteProxy/DODOApprove**: Owner changes the swap router, potentially to a malicious one.

There is no snapshot/commit-reveal mechanism. The cross-chain message encodes swap parameters but relies on current contract state for fee percentage, slippage, gas limit, and router addresses.

The owner is FULLY_TRUSTED, but the `EddyTreasurySafe` address is only SEMI_TRUSTED for fee collection. A parameter change between submission and execution creates an implicit trust escalation: users commit to a transaction under one set of parameters but execute under different ones, with no way to cancel after submission.

**Impact**:
Users may receive significantly less output than expected if protocol parameters change between cross-chain transaction submission (source chain) and execution (ZetaChain). There is no on-chain mechanism for users to set maximum acceptable fees or minimum acceptable output at the protocol level (only DODO's `minReturnAmount` covers the swap itself, not the protocol fee or gas fee calculations).

**Evidence**:
- GatewayCrossChain.sol:L461 — `_handleFeeTransfer(zrc20, amount)` uses current `feePercent` at execution time
- GatewayCrossChain.sol:L315 — `slippage * amountsQuote[0]) / 1000` uses current `slippage` at execution time
- GatewayCrossChain.sol:L259 — `gasLimit: gasLimit` in CallOptions uses current `gasLimit`
- GatewayCrossChain.sol:L347 — `IDODORouteProxy(DODORouteProxy).mixSwap(...)` uses current `DODORouteProxy`
- No parameter snapshot at submission time; no user-specified maximum fee parameter

---

## Finding [AC-10]: Missing DODOApprove Setter in GatewaySend — Cannot Update Without Upgrade

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R13:✗(not design-related), R14:✗(no aggregate variables)]
**Severity**: Low
**Location**: GatewaySend.sol (entire contract — setter absent)

**Description**:
GatewaySend has a `DODOApprove` state variable set in `initialize()` at L78, used in `_doMixSwap()` at L199:

```solidity
// GatewaySend.sol:L199
IERC20(params.fromToken).approve(DODOApprove, params.fromTokenAmount);
```

However, GatewaySend has **no `setDODOApprove()` function**, while both GatewayCrossChain (L137) and GatewayTransferNative (L138) have this setter.

If DODO's approval proxy address changes, GatewayCrossChain and GatewayTransferNative can update via their setter, but GatewaySend requires a full UUPS upgrade — a more complex and risky operation.

**Impact**:
Operational inconsistency: if DODO upgrades their approval contract, GatewaySend cannot update the address without a full contract upgrade, while the other two contracts can update via a simple setter call. This creates a maintenance burden and potential downtime for the source-chain swap functionality.

**Evidence**:
- GatewaySend.sol:L78 — `DODOApprove = _dodoApprove;` (initialize only)
- GatewaySend.sol:L199 — `IERC20(params.fromToken).approve(DODOApprove, ...)` (used in swaps)
- GatewaySend.sol — no `setDODOApprove` function exists
- GatewayCrossChain.sol:L137-L139 — has `setDODOApprove`
- GatewayTransferNative.sol:L138-L140 — has `setDODOApprove`

---

## Finding [AC-11]: UUPS _authorizeUpgrade Has Empty Body — No Implementation Validation or Timelock

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role — owner is FULLY_TRUSTED)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R13:✗(not design-related)]
**[ASSUMPTION-DEP: TRUSTED-ACTOR]**
**Severity**: Low
**Location**: GatewayCrossChain.sol:L99, GatewaySend.sol:L100, GatewayTransferNative.sol:L100

**Description**:
All three contracts have an empty `_authorizeUpgrade()` override with only an `onlyOwner` modifier:

```solidity
function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}
```

There is no validation that:
1. `newImplementation` is a valid contract (not EOA or address(0))
2. `newImplementation` has compatible storage layout
3. A timelock or delay period is enforced before the upgrade takes effect

The owner can instantly upgrade any contract to any implementation, including a malicious one that drains all funds. While the owner is FULLY_TRUSTED, best practice for UUPS is to include at minimum:
- A check that `newImplementation` is a contract (`newImplementation.code.length > 0`)
- Ideally a timelock for upgrades to allow users to exit before changes take effect

**Impact**:
A compromised owner key can instantly deploy and upgrade to a malicious implementation with no delay period for users to react. No validation prevents upgrading to an EOA or incompatible contract, which would brick the proxy permanently.

**Evidence**:
- GatewayCrossChain.sol:L99 — `function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}`
- GatewaySend.sol:L100 — same empty body
- GatewayTransferNative.sol:L100 — same empty body

---

## Chain Summary

| Finding | Severity | Location | Root Cause | Postcondition | Precondition |
|---------|----------|----------|------------|---------------|-------------|
| AC-1 | High | GCC:L571-590, GTN:L661-680 | claimRefund access control bypassed for non-EVM walletAddress (receiver defaults to msg.sender) | Attacker receives stolen refund tokens | Refund stored with non-20-byte walletAddress (Bitcoin/Solana revert) |
| AC-2 | Critical | GTN:L286-304 | withdraw() is public instead of internal — no access control | Contract ZRC20 tokens drained | Contract holds any ZRC20 token balance |
| AC-3 | Low | GCC:L19, GS:L14, GTN:L20 | Missing __gap storage variables | Future upgrade storage collision risk | Future upgrade adds state variables |
| AC-4 | Medium | GCC (absent setter) | Missing setGasLimit() in GatewayCrossChain | Stale gasLimit cannot be updated | Gas costs change on destination chains |
| AC-5 | Medium | GCC:L124, GTN:L125 | Missing setSlippage() in both ZetaChain contracts | Stale slippage cannot be updated | Market conditions change |
| AC-6 | Medium | GCC:L142-145, GTN:L143-146 | feePercent setter has no upper bound | All user funds taken as fee | Owner sets feePercent >= 1000 |
| AC-7 | Low | All contracts | Address setters accept address(0) | Contract functionality bricked | Owner accidentally sets zero address |
| AC-8 | Low | GCC:L157-159, GS:L96-98, GTN:L148-150, GTN:L162-164 | Missing events on setBot and setGasLimit | Off-chain monitoring blind to changes | Admin changes bot or gasLimit |
| AC-9 | Medium | GCC:L297-347, GTN:L319-435 | Parameters read at execution time, not snapshot at submission | Users receive less than expected | Owner changes params during cross-chain delay |
| AC-10 | Low | GS (absent setter) | Missing setDODOApprove() in GatewaySend | Cannot update DODOApprove without upgrade | DODO changes approval contract |
| AC-11 | Low | GCC:L99, GS:L100, GTN:L100 | Empty _authorizeUpgrade — no implementation validation | Instant upgrade to any implementation | Owner key compromised |
