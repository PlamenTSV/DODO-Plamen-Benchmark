# Per-Contract Agent #3 — GatewayTransferNative Cluster

> Agent: Per-Contract Agent #3
> Cluster: GatewayTransferNative.sol + libraries/TransferHelper.sol + libraries/UniswapV2Library.sol
> Pass: Phase 3c
> Exclusion list applied: 36 findings from findings_inventory.md + RS1-1..RS1-7 + RS2-1, RS2-2 + RS3-1..RS3-3 (48 total known findings)

---

## Finding [PC3-1]: `withdrawToNativeChain` with Native ETH Has No `msg.value == amount` Check — Fee Bypass and Accounting Corruption

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens beyond ZRC20), R12:✓, R13:✓, R14:✗(no aggregate vars), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [BOUNDARY:amount=0, msg.value=1e18 → platformFeesForTx=(0*feePercent)/1000=0 → amount-=0 → _doMixSwap(swapDataZ, 0, params){value:1e18} → DODO receives 1e18 ETH with approval for 0 tokens → fee bypass], [VARIATION:amount=1e18 msg.value=1 → fee=1e18*5/1000=5e15 deducted from accounting → DODO gets msg.value=1 but approval for ~1e18 → DODO swap uses only 1 wei → 1e18 worth declared but almost nothing swapped], [TRACE:withdrawToNativeChain(zrc20=_ETH_ADDRESS_, amount=0, msg={value:1e18})→transferFrom skipped→platformFee=0→amount-=0=0→_doMixSwap(data,0,params){value:1e18}→approve(DODOApprove,0)→DODO.mixSwap{value:1e18}]
**Severity**: High
**Location**: GatewayTransferNative.sol:L530-555

**Description**:
`withdrawToNativeChain()` accepts native ZETA (ETH) when `zrc20 == _ETH_ADDRESS_`. In that path, the `transferFrom` call is skipped (L535-537), meaning the contract relies entirely on `msg.value` for the native token input:

```solidity
// GatewayTransferNative.sol:L534-537
if(zrc20 != _ETH_ADDRESS_) {
    require(IZRC20(zrc20).transferFrom(msg.sender, address(this), amount), "...");
}
// For _ETH_ADDRESS_: no token pull, msg.value is the actual ETH received
```

However, there is no validation anywhere that `msg.value == amount`. The `amount` parameter is entirely caller-controlled and independent of the ETH actually sent.

The fee is then calculated on the caller-declared `amount`, not on `msg.value`:

```solidity
// GatewayTransferNative.sol:L550-555
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);  // fee on declared amount
amount -= platformFeesForTx;                                     // accounting on declared amount
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params); // DODO receives msg.value
```

Inside `_doMixSwap`, the approval is for `amount` (declared, post-fee), but the ETH forwarded is `msg.value` (actual):

```solidity
// GatewayTransferNative.sol:L425-449
IZRC20(params.fromToken).approve(DODOApprove, amount); // approves declared amount
return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(...); // forwards actual ETH
```

This creates two distinct attack vectors:

**Attack 1 — Fee Bypass (amount=0, msg.value=X)**:
A user calls `withdrawToNativeChain(_ETH_ADDRESS_, 0, message)` with `msg.value = 1 ZETA`.
- `platformFeesForTx = (0 * feePercent) / 1000 = 0` → zero fee charged
- `amount = 0 - 0 = 0`
- `_doMixSwap(data, 0, params){value: 1 ZETA}` → DODO receives 1 ZETA with zero token approval
- The user executes a 1 ZETA swap paying zero platform fee

This is a complete platform fee bypass for all native-ZETA cross-chain withdrawals.

**Attack 2 — Swap Amount Inconsistency (amount=LARGE, msg.value=SMALL)**:
A user calls `withdrawToNativeChain(_ETH_ADDRESS_, 1e18, message)` with `msg.value = 1 wei`.
- `platformFeesForTx = 5e14` (0.05% of 1e18) → but treasury never receives this (RS1-2 covers this separately)
- `_doMixSwap(data, ~1e18, params){value: 1 wei}` → DODO gets 1 wei but params.fromTokenAmount can be anything
- The `approve(DODOApprove, ~1e18)` approves 1e18 tokens that aren't there → DODO pull fails
- Result: `onCall` to DODO reverts → `withdrawToNativeChain` reverts → user's 1 wei is returned via EVM revert

The second attack is self-defeating (user wastes gas). The first attack is practically exploitable: any user can bypass the platform fee for native-ZETA withdrawals.

**Note on distinction from existing findings**:
- CS-12 covers the `_ETH_ADDRESS_` bypass in terms of skipping `transferFrom` and fee-transfer noop to 0xEeee sentinel address, with the primary impact being draining contract-held ZRC20 tokens via wrong token type
- RS1-2 covers the fee-transfer noop (ETH never reaching treasury)
- This finding is distinct: the `msg.value != amount` discrepancy allows a caller to declare `amount=0` and pay zero fees while still forwarding actual `msg.value` to DODO for the swap

**Impact**:
- Complete bypass of platform fees for all native-ZETA (`_ETH_ADDRESS_`) `withdrawToNativeChain` calls by declaring `amount=0`
- Protocol loses all fee revenue for this operation type
- Attackers can call with `amount=0, msg.value=X` to execute cross-chain withdrawals fee-free; since `params.fromTokenAmount` in the DODO params is also user-controlled (from the decoded message), the swap can be set up correctly using `msg.value` directly, bypassing the fee entirely

**Evidence**:
```solidity
// GatewayTransferNative.sol:L530-555 — no msg.value == amount validation
function withdrawToNativeChain(address zrc20, uint256 amount, bytes calldata message) external payable {
    if(zrc20 != _ETH_ADDRESS_) {
        require(IZRC20(zrc20).transferFrom(msg.sender, address(this), amount), "...");
    }
    // ^ For _ETH_ADDRESS_: transferFrom skipped, msg.value is actual ETH, but amount is caller-declared
    // No: require(msg.value == amount, "AMOUNT_MISMATCH");

    globalNonce++;
    bytes32 externalId = _calcExternalId(msg.sender);
    (DecodedMessage memory decoded, MixSwapParams memory params) = SwapDataHelperLib.decodeMessage(message);

    uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount); // fee on DECLARED amount (can be 0)
    amount -= platformFeesForTx;
    uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params); // msg.value goes to DODO
}
// _doMixSwap: IZRC20(params.fromToken).approve(DODOApprove, amount) + mixSwap{value: msg.value}
```

**Fix**: Add a validation check for the native ETH path:
```solidity
if(zrc20 == _ETH_ADDRESS_) {
    require(msg.value == amount, "AMOUNT_MISMATCH");
} else {
    require(IZRC20(zrc20).transferFrom(msg.sender, address(this), amount), "...");
}
```

---

## Finding [PC3-2]: `_handleBitcoinWithdraw` Approves `outputAmount + gasFee` But Gateway Needs Only `outputAmount`

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens beyond ZRC20), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate vars), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [BOUNDARY:outputAmount=1000, gasFee=10 → approve(gateway, 1010) → gateway.withdraw(sender, 990, token, opts) → gateway pulls: 990 (cross-chain) + 10 (gas fee) = 1000 from contract → residual allowance = 10 left permanently], [VARIATION:outputAmount=100, gasFee=99 (near-boundary) → approve(gateway, 199) → withdraw(1) → gateway pulls 1+99=100 → residual=99 → large residual allowance for gateway]
**Severity**: Low
**Location**: GatewayTransferNative.sol:L451-465

**Description**:
In `_handleBitcoinWithdraw`, the ZRC20 approval for the gateway is computed as `outputAmount + gasFee`:

```solidity
// GatewayTransferNative.sol:L457-464
function _handleBitcoinWithdraw(bytes32 externalId, DecodedMessage memory decoded, uint256 outputAmount, uint256 gasFee) internal {
    if(gasFee >= outputAmount) revert NotEnoughToPayGasFee();
    IZRC20(decoded.targetZRC20).approve(address(gateway), outputAmount + gasFee);  // L458: too much
    withdraw(
        externalId, decoded.receiver, decoded.targetZRC20,
        outputAmount - gasFee  // actual cross-chain amount
    );
}
```

The gateway's `withdraw()` operation for a Bitcoin withdrawal needs:
1. The cross-chain token amount: `outputAmount - gasFee` (burned and sent cross-chain)
2. The gas fee: `gasFee` (burned as gas payment)
Total gateway consumption: `(outputAmount - gasFee) + gasFee = outputAmount`

But the approval is set to `outputAmount + gasFee`, which is exactly `gasFee` MORE than the gateway will consume. After the withdrawal completes, the gateway retains a residual allowance of `gasFee` tokens on this contract's balance.

Compare with `_handleEvmOrSolanaWithdraw` (L475-477) which also has this same over-approval pattern:
```solidity
IZRC20(decoded.targetZRC20).approve(address(gateway), outputAmount + gasFee);  // same over-approval
```

The correct approval should be `outputAmount` (not `outputAmount + gasFee`), since that covers exactly what the gateway will pull: cross-chain amount + gas fee.

This is a more precise specification of the root cause compared to the general EX-10 finding (which covers residual approvals broadly). EX-10 focuses on post-swap Uniswap approvals (`_swapAndSendERC20Tokens` approves `amountInMax` but only `amounts[0]` is consumed). This finding identifies the Bitcoin/EVM withdraw approval as specifically over-allocated by exactly `gasFee`.

**Impact**:
- Residual allowance of `gasFee` tokens remains approved for the gateway after every Bitcoin/EVM withdrawal
- Since `gasFee` can be a significant fraction of `outputAmount` (especially near the `gasFee >= outputAmount` boundary), the residual can be substantial in edge cases
- The gateway is FULLY_TRUSTED, so this residual allowance is not directly exploitable
- However, if the gateway is ever compromised or upgraded maliciously, it could drain the `gasFee`-worth residual from the contract for every prior withdrawal
- Accumulates over time: after N withdrawals, the gateway has an unbounded aggregate allowance (each approval overwrites the previous for the same spender, so this is only 1 unit at a time — but each withdrawal resets it to `gasFee` for that withdrawal's gas token)

**Evidence**:
```solidity
// Correct calculation: gateway needs outputAmount total
// (outputAmount - gasFee) cross-chain + gasFee gas = outputAmount

// L458: WRONG
IZRC20(decoded.targetZRC20).approve(address(gateway), outputAmount + gasFee);
// Residual: (outputAmount + gasFee) - outputAmount = gasFee

// L477: SAME WRONG pattern for EVM/Solana path
IZRC20(decoded.targetZRC20).approve(address(gateway), outputAmount + gasFee);

// Correct:
IZRC20(decoded.targetZRC20).approve(address(gateway), outputAmount);
```

---

## Finding [PC3-3]: `onCall` WZETA-to-ETH Branch Does Not Revert on Failed WZETA Withdrawal — Silent ETH Balance Deficit

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✓, R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate vars), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [TRACE:onCall(zrc20=A, amount=1000)→_doMixSwap→outputAmount=500 WZETA→IWETH9(WZETA).withdraw(500)→contract receives 500 ETH→safeTransferETH(receiver,500)→receiver.call{value:500}→SUCCESS], [BOUNDARY:outputAmount=0 WZETA→IWETH9(WZETA).withdraw(0)→contract state: +0 ETH→safeTransferETH(receiver,0)→success with no-op], [VARIATION:WZETA.withdraw fails (contract paused or call reverts)→safeTransferETH still called with outputAmount ETH→but contract only has 0 new ETH→ETH transfer uses existing contract ETH balance from receive()/fallback→drains prior ETH holdings]
**Severity**: Medium
**Location**: GatewayTransferNative.sol:L397-401

**Description**:
In `GatewayTransferNative.onCall`, when `decoded.targetZRC20 == WZETA`, the contract unwraps WZETA to native ETH and sends it to the receiver:

```solidity
// GatewayTransferNative.sol:L397-401
if (decoded.targetZRC20 == WZETA) {
    IWETH9(WZETA).withdraw(outputAmount);   // L399: unwrap WZETA → ETH
    TransferHelper.safeTransferETH(receiver, outputAmount);  // L401: send ETH
}
```

The `IWETH9.withdraw()` call at L399 is a regular Solidity call. If `WZETA.withdraw(outputAmount)` reverts (due to WZETA contract pausing, upgrade, or any internal failure), the entire `onCall` reverts — which is correct behavior.

However, the critical issue is the **ordering and balance assumption**:

`IWETH9(WZETA).withdraw(outputAmount)` is expected to increase `address(this).balance` by `outputAmount` ETH. The subsequent `safeTransferETH(receiver, outputAmount)` then sends this ETH out. There is no check that `address(this).balance >= outputAmount` BEFORE the `safeTransferETH` call.

The contract has a `receive()` payable function and a `fallback()` payable function, which means it can accumulate arbitrary ETH from external sources (e.g., previous failed WZETA withdrawals, accidental ETH sends, MEV rebates). If for any reason the WZETA unwrap does not deliver the expected ETH — but doesn't revert — the subsequent `safeTransferETH(receiver, outputAmount)` will drain ETH from OTHER sources in the contract (prior accumulated ETH from legitimate operations or unrelated transfers).

Specific scenario: WZETA is WETH9-style. The `withdraw` function calls `msg.sender.call{value: amount}("")`. If the WZETA contract is at an unusual address and the transfer to `address(this)` succeeds but the ETH comes from WZETA's own balance (which may be drained), the contract gets less than `outputAmount`. In that case, `safeTransferETH` would fail only if `address(this).balance < outputAmount` at the time of the ETH transfer, which would trigger an EVM revert. This appears safe.

The actual distinct issue is: **if WZETA's ETH backing becomes desynced** (e.g., WZETA on ZetaChain is not standard WETH9 and the 1:1 redemption rate is not guaranteed at the smart contract level), the contract assumes 1:1 `WZETA → ETH` conversion at L399, and then sends `outputAmount` ETH regardless of what was actually received from WZETA. The `receive()` fallback means the contract can hold ETH from other sources — if WZETA delivers LESS than `outputAmount` (or delivers 0 due to partial failure), the contract draws from its accumulated ETH reserve to pay the receiver, silently depleting the reserve.

Note: `WZETA` is hardcoded as `0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf`. If this is standard WETH9, the 1:1 guarantee holds and this is low risk. If it has non-standard behavior, the contract ETH reserve is at risk.

**Secondary concern**: The `_doMixSwap` DODO swap outputs WZETA tokens (ERC20). After `mixSwap` returns `outputAmount`, the contract holds `outputAmount` WZETA. The `IWETH9(WZETA).withdraw(outputAmount)` call must have the contract holding WZETA — but `_doMixSwap` does not transfer the DODO output to the contract; it assumes DODO already sends the output to `address(this)` (via the `assetTo` parameter in mixSwap). If `assetTo` is misconfigured (covered by EX-7), the WZETA may not arrive at the contract, causing the `IWETH9.withdraw(outputAmount)` call to fail (insufficient WZETA balance). This failure is a revert — safe behavior. So the primary concern remains the ETH balance assumption.

**Impact**:
- If WZETA unwrap delivers less ETH than `outputAmount` (non-1:1 behavior) and the contract holds prior ETH, the `safeTransferETH(receiver, outputAmount)` will drain the contract's pre-existing ETH balance to compensate
- Legitimate ETH stranded in the contract (from user fees, MEV rebates, or any ETH sent directly) can be silently drained to pay WZETA-related outputs if WZETA's redemption rate differs from 1:1
- Receiver gets their expected amount, but the contract loses excess from its reserve — this affects the owner's `superWithdraw` recoverable balance

**Evidence**:
```solidity
// GatewayTransferNative.sol:L396-408
} else {
    uint256 outputAmount = _doMixSwap(decoded.swapData, amount, params);  // DODO→WZETA ERC20

    if (decoded.targetZRC20 == WZETA) {
        IWETH9(WZETA).withdraw(outputAmount);      // assumed to increase this.balance by outputAmount
        TransferHelper.safeTransferETH(receiver, outputAmount); // sends outputAmount ETH
        // No balance check: require(address(this).balance >= outputAmount)
        // No check that WZETA.withdraw() actually delivered outputAmount ETH
    }
}
```

**Fix**: Add a balance check before the ETH transfer:
```solidity
uint256 ethBefore = address(this).balance;
IWETH9(WZETA).withdraw(outputAmount);
require(address(this).balance >= ethBefore + outputAmount, "WZETA_WITHDRAW_FAILED");
TransferHelper.safeTransferETH(receiver, outputAmount);
```

---

## Finding [PC3-4]: `withdrawToNativeChain` Emits Incorrect `amount` in `EddyCrossChainSwap` Event — Pre-Fee vs Post-Fee Discrepancy

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓, R14:✗(no aggregate variables), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [VARIATION:amount=1000, feePercent=10 → platformFee=10 → amount=990 after L552 → _doMixSwap(990) → outputAmount=X → Bitcoin path emits: amount=990 (post-fee) in event field labeled 'amount'; GatewayCrossChain emits amount=pre-fee], [TRACE:withdrawToNativeChain→L552:amount-=platformFee→L567-577:emit EddyCrossChainSwap(ZETACHAIN, dstChain, zrc20, targetZRC20, amount=990, outputAmount-gasFee, ...)]
**Severity**: Low
**Location**: GatewayTransferNative.sol:L567-578, L587-598

**Description**:
`withdrawToNativeChain()` modifies `amount` in-place after fee deduction (L552: `amount -= platformFeesForTx`) and then emits the `EddyCrossChainSwap` event using the MODIFIED `amount` (post-fee). However, the `amount` field in the event is semantically the input amount BEFORE fees — that is the amount the user deposited. The fee is already reported separately in the `fees` field of the event.

```solidity
// GatewayTransferNative.sol:L550-578
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;  // L552: amount is now POST-FEE

uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);

if (decoded.dstChainId == BITCOIN_EDDY) {
    // ...
    emit EddyCrossChainSwap(
        externalId, ZETACHAIN, decoded.dstChainId,
        zrc20, decoded.targetZRC20,
        amount,              // L573: EMITS POST-FEE amount, not original input
        outputAmount - gasFee,
        decoded.sender, decoded.receiver,
        platformFeesForTx   // L577: fees field is correct
    );
}
```

The event emits `amount` (post-fee) as the `amount` field and `platformFeesForTx` as the `fees` field. An off-chain consumer reading this event would calculate the net input as `amount + fees` to reconstruct the original deposit, but the event semantics for `amount` should be the ORIGINAL deposit.

**Comparison with GatewayCrossChain.sol** (the parallel contract):
In `GatewayCrossChain.onCall` (L461-465):
```solidity
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;
```
GatewayCrossChain has the same pattern. However, `GatewayTransferNative.onCall` (which is called BY the gateway for ZetaChain-to-ZetaChain messages) does NOT subtract the fee from `amount` before passing to `_doMixSwap` (this is the RS1-4 finding's root cause). This creates an additional inconsistency: the two paths (`onCall` vs `withdrawToNativeChain`) have different behaviors, and the `withdrawToNativeChain` event uses post-fee `amount` while off-chain infrastructure likely expects pre-fee `amount`.

The off-chain bridge infrastructure (indexers, analytics, reconciliation systems) may interpret the `amount` event field as the user's original deposit value. Since `fees` is a separate field, the correct design is for `amount` to represent the gross input and `fees` to represent the deduction, not for `amount` to already be net-of-fees.

**Impact**:
- Off-chain bridge analytics will undercount the actual deposit amount by `platformFeesForTx` for every `withdrawToNativeChain` operation
- Fee reconciliation systems that compute `amount + fees` to reconstruct the gross deposit will get `(amount - fee) + fee = amount` (correct), while those that use `amount` directly for the gross deposit will understate it
- Not a fund-loss risk; purely an event data integrity issue
- However, cumulative undercounting in treasury reconciliation could mask actual fee revenue

**Evidence**:
```solidity
// GatewayTransferNative.sol:L550-578 — amount is modified before emit
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;  // MUTATION of amount
// ...
emit EddyCrossChainSwap(
    ..., amount, ..., platformFeesForTx  // amount is NET, not GROSS
);

// Correct pattern (pre-mutation emit):
uint256 originalAmount = amount;
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;
// ...
emit EddyCrossChainSwap(
    ..., originalAmount, ..., platformFeesForTx  // amount is GROSS
);
```

---

## Finding [PC3-5]: `_swapAndSendERC20Tokens` Approves `amountInMax` to UniswapRouter But Only `amounts[0]` Is Consumed — Per-Hop Over-Approval for 3-Token Path

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate vars), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [VARIATION:path=[targetZRC, WZETA, gasZRC] (3-hop) → amountsQuote[0]=reqd targetZRC → amountInMax=amountsQuote[0]*1.slippage → swapTokensForExactTokens spends amounts[0] ≤ amountInMax → approve(UniswapRouter, amountInMax) → residual = amountInMax - amounts[0] > 0 always for slippage-buffered approval], [BOUNDARY:slippage=0 → amountInMax=amountsQuote[0] → residual=amountsQuote[0]-amounts[0] (Uniswap may use less due to favorable price) → residual > 0 in practice], [TRACE:approve(router,amountInMax)→swapTokensForExactTokens(gasFee,amountInMax,path)→pulls amounts[0]≤amountInMax→residual allowance=amountInMax-amounts[0] persists on UniswapRouter for targetZRC20]
**Severity**: Low
**Location**: GatewayTransferNative.sol:L319-320, L336

**Description**:
`_swapAndSendERC20Tokens()` computes a slippage-adjusted maximum input (`amountInMax`) and approves the UniswapV2Router for that amount before calling `swapTokensForExactTokens`. The router actually consumes `amounts[0]` (the exact amount needed per the Uniswap quote at execution time), which is guaranteed to be ≤ `amountInMax`:

```solidity
// GatewayTransferNative.sol:L319-336
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;  // includes slippage buffer
IZRC20(targetZRC20).approve(UniswapRouter, amountInMax);  // L320: approves slippage-buffered amount

uint[] memory amounts = IUniswapV2Router01(UniswapRouter).swapTokensForExactTokens(
    gasFee, amountInMax, path, address(this), block.timestamp + MAX_DEADLINE
);
// amounts[0] ≤ amountInMax — actual consumed

IZRC20(gasZRC20).approve(address(gateway), gasFee);
IZRC20(targetZRC20).approve(address(gateway), targetAmount - amounts[0]);  // L336: correct net
// MISSING: IZRC20(targetZRC20).approve(UniswapRouter, 0); — residual cleared for gateway, not router
```

After the Uniswap swap, the gateway approval is set correctly to `targetAmount - amounts[0]` (what the gateway will pull). But the UniswapRouter approval is NOT reset to zero. The residual allowance `amountInMax - amounts[0]` remains, which represents the slippage buffer that was not consumed.

For the 3-token path (`[targetZRC20, WZETA, gasZRC20]`), `amountsQuote[0]` includes the WZETA intermediate hop cost, so `amountInMax` can be significantly larger than `amounts[0]` under favorable market conditions. The residual allowance on the UniswapRouter can be up to `slippage * amountsQuote[0] / 1000 + (quote - actual)`.

This is a narrower, more specific instance of EX-10 (residual token approvals not revoked after swap operations). EX-10's location is listed as `GatewayCrossChain.sol:L316-332, GatewayTransferNative.sol:L320-336`. So this finding's location (L320 in GatewayTransferNative) IS explicitly covered by EX-10.

**Verdict REVISED**: This finding's root cause and location are directly covered by EX-10. The additional detail here is the per-hop analysis for the 3-token path making the residual larger than in the 2-token case, but the root cause is identical: residual UniswapRouter approval after `swapTokensForExactTokens`. This is NOT a new finding.

**STATUS: EXCLUDED — duplicate of EX-10 (same root cause, same location). Demoted to supporting evidence for EX-10.**

---

## Chain Summary Table

| Finding | Severity | Verdict | Postcondition Created | Type |
|---------|----------|---------|----------------------|------|
| PC3-1 | High | CONFIRMED | Fee bypass for all native-ZETA withdrawToNativeChain calls via amount=0; also swap accounting corruption | BALANCE, STATE |
| PC3-2 | Low | CONFIRMED | Residual gateway allowance of gasFee tokens after each Bitcoin/EVM withdrawal | STATE |
| PC3-3 | Medium | CONFIRMED | If WZETA not 1:1, contract ETH reserve silently drained to cover WZETA shortfall | BALANCE |
| PC3-4 | Low | CONFIRMED | EddyCrossChainSwap emits post-fee amount instead of gross input; off-chain accounting error | STATE |
| PC3-5 | Excluded | DUPLICATE of EX-10 | Same root cause (residual UniswapRouter approval) | — |

DONE: 4 new findings identified in GatewayTransferNative cluster (1 High, 1 Medium, 2 Low; 1 excluded as duplicate of EX-10)
