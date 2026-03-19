# DEPTH ANALYSIS: Token Flow

> Agent: depth-token-flow
> Domain: Token entry/exit paths, donation attacks, type separation, fee/amount consistency
> Sources: GatewayCrossChain.sol, GatewaySend.sol, GatewayTransferNative.sol, TransferHelper.sol, SwapDataHelperLib.sol

---

## Target 1: CS-2 -- Public withdraw() in GatewayTransferNative

**Source Finding(s)**: CS-2 (primary), TF-1, EX-2, AC-2 (duplicates)
**Breadth Claim**: Anyone can call `GatewayTransferNative.withdraw()` to drain ZRC20 tokens held by the contract.

### Analysis

The `withdraw` function at GatewayTransferNative.sol:L286-304 is declared `public` with NO access control modifier:

```solidity
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) public {                          // <-- PUBLIC, no onlyOwner/onlyGateway
    gateway.withdraw(
        sender,                     // attacker-controlled: where tokens go
        amount,                     // attacker-controlled: how many tokens
        outputToken,                // attacker-controlled: which ZRC20
        RevertOptions({
            revertAddress: address(this),
            callOnRevert: true,
            abortAddress: address(0),
            revertMessage: bytes.concat(externalId, bytes20(sender)),
            onRevertGasLimit: gasLimit
        })
    );
}
```

**Token Entry Trace**: Tokens arrive in the contract via:
1. `onCall` -- gateway sends ZRC20 tokens as part of cross-chain message delivery
2. `withdrawToNativeChain` -- user's ZRC20 pulled via `transferFrom` at L536
3. `onRevert`/`onAbort` -- gateway returns tokens on failed cross-chain operations
4. Direct transfers (unsolicited) -- any ZRC20 sent directly to the contract

**Token Exit Trace**: The `withdraw()` function calls `gateway.withdraw(sender, amount, outputToken, ...)`. The gateway's `withdraw` function:
1. Requires `IZRC20(outputToken).transferFrom(msg.sender, ...)` -- the gateway pulls `amount` of `outputToken` from the calling contract
2. The tokens are then burned/bridged to the destination chain and sent to `sender`

**Key question**: Does the gateway require prior approval? YES -- at L458/L477 in other functions, the contract does `IZRC20(token).approve(address(gateway), amount)` before calling gateway functions. But in the public `withdraw()`, there is NO prior `approve` call.

However, examining the code flow more carefully:
- `_handleBitcoinWithdraw` at L458: `IZRC20(decoded.targetZRC20).approve(address(gateway), outputAmount + gasFee)` then calls `withdraw()`
- `_handleEvmOrSolanaWithdraw` at L477: `IZRC20(decoded.targetZRC20).approve(address(gateway), outputAmount + gasFee)` then calls `withdrawAndCall()`

The internal callers DO approve before calling the internal-flow paths. But an external attacker calling `withdraw()` directly would need the contract to already have outstanding approval to the gateway for the target token.

**Critical insight**: Residual approvals exist. `_handleBitcoinWithdraw` at L458 approves `outputAmount + gasFee`, but `withdraw()` at L459-464 only sends `outputAmount - gasFee`. The net residual approval = `outputAmount + gasFee - (outputAmount - gasFee) = 2 * gasFee`. Similarly, `_handleEvmOrSolanaWithdraw` at L477 approves `outputAmount + gasFee` in the same-gas-token branch. After `withdrawAndCall` at L490-497 sends `outputAmount - gasFee`, the residual is `2 * gasFee`.

**But more importantly**: Even without residual approvals, the ZRC20 contract balance itself is vulnerable. The `gateway.withdraw()` function on ZetaChain pulls tokens via `transferFrom`. If the contract has not approved the gateway, the call would revert. However, there may be cumulative residual approvals from prior successful operations.

[BOUNDARY: amount=0 -> gateway.withdraw(sender, 0, token, ...) -> zero-value withdrawal still succeeds, no tokens move, no exploit]
[BOUNDARY: amount=contract_balance -> requires approval >= contract_balance to gateway, which may or may not exist]
[TRACE: withdraw(externalId, attackerAddr, token, amount) -> gateway.withdraw(attackerAddr, amount, token, revertOpts) -> gateway calls IZRC20(token).transferFrom(GatewayTransferNative, gateway, amount) -> needs approval -> if approval exists, tokens sent to attackerAddr on destination chain]

**Devil's Advocate**: What would make this exploitable? The attack requires the contract to have outstanding approvals to the gateway. Each successful `_handleBitcoinWithdraw` leaves `2 * gasFee` residual approval. After N successful Bitcoin withdrawals, residual approval accumulates to `N * 2 * gasFee`. An attacker can drain up to this cumulative residual amount. With typical gas fees of ~0.001 ZRC20 equivalent, this accumulation may be slow, but over hundreds of transactions it becomes material.

**Chain Check**: This finding is self-sufficient -- no other finding creates the precondition; the public access is the root cause.

**Comparison with GatewayCrossChain**: The equivalent function in GatewayCrossChain.sol:L277 is declared `internal`, confirming this is an inconsistency/bug, not design intent.

### Real Constants
| Constant | Value | Source Line |
|----------|-------|-------------|
| _ETH_ADDRESS_ | 0xEeee...eEeE | GTN:L21 |
| WZETA | 0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf | GTN:L22 |
| gasLimit | configurable at init | GTN:L37 |

### Verdict
- [x] CONFIRMED: The `withdraw()` function is public with no access control. Any external caller can invoke it with arbitrary parameters. The attack is constrained by the contract's token balance AND outstanding approvals to the gateway, but residual approvals from legitimate operations accumulate over time, making partial drainage feasible. Even without residual approvals, this is a critical access control bug that should be `internal` as in GatewayCrossChain.

---

## Finding [DTF-1]: Public withdraw() enables permissionless token drainage via accumulated gateway approvals

**Verdict**: CONFIRMED
**Step Execution**: check1,2,3,5 | skip4(N/A) | check6,7
**Rules Applied**: [R4:skip(evidence clear), R5:skip(single entity), R6:skip(no role), R8:skip(single-step), R10:check, R11:skip(no external tokens), R12:check]
**Depth Evidence**: [BOUNDARY:amount=0 -> no-op; amount=balance -> constrained by approval], [TRACE:withdraw()->gateway.withdraw()->transferFrom needs approval->residual from _handleBitcoinWithdraw accumulates 2*gasFee per tx], [VARIATION:GCC.withdraw is internal vs GTN.withdraw is public -> inconsistency confirms bug]
**Severity**: Critical
**Location**: GatewayTransferNative.sol:L286-304
**Description**: `GatewayTransferNative.withdraw()` is `public` with no access control, while the identical function in GatewayCrossChain.sol:L277 is `internal`. Any external caller can invoke `withdraw(externalId, attackerAddr, token, amount)` to trigger `gateway.withdraw()`, which pulls ZRC20 tokens from the contract and sends them to the attacker's address on the destination chain. The attack is limited by the contract's outstanding ZRC20 approval to the gateway, which accumulates from residual approvals left by `_handleBitcoinWithdraw` (approves `outputAmount + gasFee`, consumes `outputAmount - gasFee`, leaving `2 * gasFee` residual per operation).
**Impact**: Over time, residual approvals accumulate. An attacker monitoring the contract can periodically drain accumulated residual approval amounts of any ZRC20 token the contract has approved to the gateway. With high transaction volume, this becomes a significant token loss vector. In a worst case where the contract holds tokens and has large outstanding approvals (e.g., after a failed batch that left large approvals), the entire contract balance for that token could be drained.

### Postcondition Analysis
**Postconditions Created**: ZRC20 tokens drained from contract to attacker address on destination chain; refundInfos entries become unbacked (TF-9 chain)
**Postcondition Types**: [BALANCE, STATE]
**Who Benefits**: Any external attacker

---

## Target 2: TF-6 -- _doMixSwap passes user-controlled fromTokenAmount

**Source Finding(s)**: TF-6, EX-1
**Breadth Claim**: `_doMixSwap` passes user-controlled `params.fromTokenAmount` to DODO's `mixSwap` instead of the actual post-fee amount, causing token stranding.

### Analysis

Looking at the `_doMixSwap` implementation in GatewayCrossChain.sol:L337-361 and GatewayTransferNative.sol:L425-449:

```solidity
function _doMixSwap(
    bytes memory swapData,
    uint256 amount,          // <-- actual amount passed by caller
    MixSwapParams memory params
) internal returns (uint256 outputAmount) {
    if (swapData.length == 0) {
        return amount;
    }

    IZRC20(params.fromToken).approve(DODOApprove, amount);  // approve actual amount
    return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(
        params.fromToken,
        params.toToken,
        params.fromTokenAmount,   // <-- USER-CONTROLLED from decoded message!
        params.expReturnAmount,
        params.minReturnAmount,
        params.mixAdapters,
        params.mixPairs,
        params.assetTo,
        params.directions,
        params.moreInfo,
        params.feeData,
        params.deadline
    );
}
```

The approval is for `amount` (the actual post-fee amount). But `params.fromTokenAmount` (the 3rd argument to `mixSwap`) is decoded from the cross-chain message and is user-controlled.

**DODO mixSwap behavior**: DODO's `mixSwap` uses `fromTokenAmount` to determine how many tokens to pull from the caller. DODO pulls `fromTokenAmount` tokens via `transferFrom` from the contract.

**Scenario 1**: `params.fromTokenAmount < amount` -- DODO pulls `fromTokenAmount` tokens but the contract approved `amount`. The difference `amount - fromTokenAmount` tokens remain in the contract with no accounting. These tokens are stranded unless recovered via `superWithdraw` (owner only).

**Scenario 2**: `params.fromTokenAmount > amount` -- DODO tries to pull more tokens than approved. The `transferFrom` will revert (insufficient allowance) if `fromTokenAmount > amount`, OR succeed if there are residual approvals from prior operations.

**Scenario 3**: `params.fromTokenAmount == 0` -- DODO pulls 0 tokens. The swap may still execute (DODO could use tokens already held), or more likely returns 0/reverts. The `amount` tokens remain stranded.

[BOUNDARY: fromTokenAmount=0 -> DODO pulls nothing, swap likely reverts or returns 0, amount tokens stranded in contract]
[VARIATION: fromTokenAmount < amount -> difference stranded; fromTokenAmount > amount -> revert due to insufficient approval (protective)]
[TRACE: GCC.onCall L461-465: amount -= platformFeesForTx; outputAmount = _doMixSwap(decoded.swapDataZ, amount, params); -> amount is post-fee, but params.fromTokenAmount is user-controlled from message -> DODO pulls fromTokenAmount, not amount]

In GatewayCrossChain.onCall (L460-465):
```solidity
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);
```

The `_doMixSwap` approves `amount` (post-fee) to DODOApprove. DODO pulls `fromTokenAmount`. If `fromTokenAmount` was encoded at the source chain based on the pre-fee amount (because the sender did not know the exact fee), then `fromTokenAmount > amount` and the swap reverts. If `fromTokenAmount` was estimated correctly by the front-end, it works. But there is NO on-chain enforcement that `fromTokenAmount == amount`.

### Real Constants
| Constant | Value | Source Line |
|----------|-------|-------------|
| feePercent | configurable (e.g., 5 = 0.5%) | GCC:L33 |
| DODOApprove | configurable address | GCC:L30 |
| DODORouteProxy | configurable address | GCC:L29 |

### Verdict
- [x] CONFIRMED: The mismatch between the approved `amount` (post-fee) and user-controlled `params.fromTokenAmount` is real. When `fromTokenAmount < amount`, the difference is stranded in the contract. When `fromTokenAmount > amount` (e.g., if user encodes pre-fee amount), the swap reverts. This is a systematic accounting inconsistency that leads to either token stranding or swap failures depending on the encoded value.

---

## Finding [DTF-2]: User-controlled fromTokenAmount in _doMixSwap causes token stranding or swap revert

**Verdict**: CONFIRMED
**Step Execution**: check1,2,3,5 | skip4(N/A)
**Rules Applied**: [R4:skip(evidence clear), R5:skip(single entity), R6:skip(no role), R8:check(multi-step cross-chain), R10:check, R11:skip]
**Depth Evidence**: [BOUNDARY:fromTokenAmount=0 -> 0 tokens pulled, amount stranded], [VARIATION:fromTokenAmount < amount -> difference stranded; fromTokenAmount > amount -> revert], [TRACE:onCall L461->_handleFeeTransfer->amount-=fee->_doMixSwap(amount)->approve(amount)->mixSwap(fromTokenAmount) -> fromTokenAmount != amount]
**Severity**: High
**Location**: GatewayCrossChain.sol:L337-361, GatewayTransferNative.sol:L425-449
**Description**: `_doMixSwap` approves `amount` (the actual post-fee token quantity) to DODOApprove but passes `params.fromTokenAmount` (user-controlled from the cross-chain message) to DODO's `mixSwap`. DODO uses `fromTokenAmount` to pull tokens. If `fromTokenAmount != amount`, tokens are either stranded (fromTokenAmount < amount) or the swap reverts (fromTokenAmount > amount). This mismatch is inherent because the sender on the source chain cannot predict the exact fee amount at execution time on ZetaChain.
**Impact**:
- When `fromTokenAmount < amount`: `amount - fromTokenAmount` tokens are permanently stranded in the contract. Only recoverable by owner via `superWithdraw`. Users lose the stranded portion.
- When `fromTokenAmount > amount`: The swap reverts, triggering the revert/refund path. User gets refund minus gas costs but cross-chain operation fails.
- Systematic issue affecting every cross-chain swap where the source-chain-encoded amount does not exactly match the post-fee amount on ZetaChain.

### Postcondition Analysis
**Postconditions Created**: Tokens stranded in contract (recoverable only by owner); failed swaps trigger refund path
**Postcondition Types**: [BALANCE, STATE]
**Who Benefits**: Owner (can sweep stranded tokens via superWithdraw) at user's expense

---

## Target 3: RS1-4 -- Missing fee subtraction before DODO swap in GatewayTransferNative.onCall

**Source Finding(s)**: RS1-4, SYNC_GAP_B4, BRANCH_ASYMMETRY_6
**Breadth Claim**: GatewayTransferNative.onCall swap branch does not subtract fee before passing amount to _doMixSwap.

### Analysis

GatewayTransferNative.sol onCall (L357-422):

```solidity
function onCall(...) external override onlyGateway {
    ...
    // Fee for platform
    uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount); // L370 - transfers fee to treasury
    address receiver = address(uint160(bytes20(decoded.receiver)));

    if (decoded.targetZRC20 == zrc20) {
        // same token -- CORRECTLY uses amount - platformFeesForTx
        TransferHelper.safeTransfer(decoded.targetZRC20, receiver, amount - platformFeesForTx); // L378
    } else {
        // Swap on DODO Router
        uint256 outputAmount = _doMixSwap(decoded.swapData, amount, params); // L395 - passes FULL amount!
        ...
    }
}
```

At L370, `_handleFeeTransfer(zrc20, amount)` transfers `platformFeesForTx` tokens from the contract to `EddyTreasurySafe`. After this call, the contract's balance of `zrc20` is `amount - platformFeesForTx`.

At L395, `_doMixSwap(decoded.swapData, amount, params)` is called with the FULL `amount` (not `amount - platformFeesForTx`). Inside `_doMixSwap` (L425-449):
```solidity
IZRC20(params.fromToken).approve(DODOApprove, amount); // approves FULL amount
return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(
    params.fromToken,
    params.toToken,
    params.fromTokenAmount,  // user-controlled
    ...
);
```

The approve is for `amount` (full pre-fee), but the contract only holds `amount - platformFeesForTx`. When DODO tries to pull tokens via `transferFrom`, if it tries to pull more than `amount - platformFeesForTx`, the transfer will revert.

**Contrast with same-token branch**: The same-token branch at L378 correctly uses `amount - platformFeesForTx`.

**Contrast with GatewayCrossChain.onCall** (L442-510):
```solidity
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount); // L461
amount -= platformFeesForTx;                                     // L462 -- SUBTRACTS FEE
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params); // L465 -- uses post-fee amount
```

GatewayCrossChain.onCall correctly decrements `amount` before passing to `_doMixSwap`. GatewayTransferNative.onCall does NOT decrement in the swap branch.

[TRACE: GTN.onCall L370: _handleFeeTransfer transfers fee from contract -> contract balance = amount - fee -> L395: _doMixSwap(swapData, amount, params) -> L434: approve(DODOApprove, amount) -> DODO tries transferFrom(contract, DODO, fromTokenAmount) -> if fromTokenAmount > amount-fee -> REVERT]
[VARIATION: feePercent=5 (0.5%), amount=1000 -> fee=5 -> contract has 995 -> _doMixSwap approves 1000 -> DODO pulls up to 1000 but only 995 available -> revert for any fromTokenAmount > 995]
[BOUNDARY: feePercent=0 -> fee=0 -> no mismatch -> swap succeeds. feePercent=100 (10%) -> fee=100 -> contract has 900 -> _doMixSwap passes 1000 -> always reverts]

**Devil's Advocate**: Could the swap still succeed? Only if `params.fromTokenAmount <= amount - platformFeesForTx`. Since `fromTokenAmount` is user-controlled, a sophisticated user COULD set it to account for the fee. But the approval at L434 is for the full `amount`, which exceeds the contract's balance. The approval itself succeeds (approvals are not balance-checked), but the subsequent `transferFrom` inside DODO will fail if it tries to pull more than the contract holds.

In practice, with any non-zero `feePercent`, the swap branch in GatewayTransferNative.onCall is systematically broken for any `fromTokenAmount > amount - fee`.

### Verdict
- [x] CONFIRMED: The swap branch in GatewayTransferNative.onCall passes the full pre-fee `amount` to `_doMixSwap` instead of `amount - platformFeesForTx`. With any non-zero feePercent, this causes DODO swaps to revert when `fromTokenAmount > amount - fee`, effectively DoSing the swap path. The same-token branch and GatewayCrossChain.onCall are correctly implemented, confirming this is an omission.

---

## Finding [DTF-3]: GatewayTransferNative.onCall swap branch passes pre-fee amount -- systematic DoS

**Verdict**: CONFIRMED
**Step Execution**: check1,2,3,5
**Rules Applied**: [R4:skip(evidence clear), R5:skip, R6:skip, R8:check(cross-chain multi-step), R10:check, R11:skip, R14:check(fee subtraction asymmetry)]
**Depth Evidence**: [TRACE:L370 fee sent -> L395 _doMixSwap(amount) not amount-fee -> DODO transferFrom reverts], [VARIATION:feePercent=0 -> no issue; feePercent=5 -> systematic revert], [BOUNDARY:feePercent=100(10%) -> fee=100 per 1000 -> always reverts]
**Severity**: High
**Location**: GatewayTransferNative.sol:L370-395
**Description**: In `GatewayTransferNative.onCall`, the swap branch (when `decoded.targetZRC20 != zrc20`) calls `_handleFeeTransfer(zrc20, amount)` at L370, which transfers `platformFeesForTx` tokens to treasury. Then at L395, `_doMixSwap(decoded.swapData, amount, params)` is called with the FULL `amount` (not reduced by fees). Inside `_doMixSwap`, the contract approves `amount` tokens to DODOApprove, but only holds `amount - platformFeesForTx`. When DODO attempts to pull tokens, if `fromTokenAmount > amount - fee`, the `transferFrom` reverts. Contrast with GatewayCrossChain.onCall:L462 which correctly does `amount -= platformFeesForTx` before the swap.
**Impact**: All cross-chain-to-ZetaChain swap operations through GatewayTransferNative where the target token differs from the input token will systematically revert when `feePercent > 0`. This effectively disables the swap functionality of GatewayTransferNative.onCall, forcing all such operations into the revert/refund path. Users lose gas costs on both chains and experience failed cross-chain operations.

### Postcondition Analysis
**Postconditions Created**: All swap-branch onCall operations revert; users' cross-chain swaps fail; refund path triggered
**Postcondition Types**: [STATE, BALANCE]
**Who Benefits**: No one -- systematic DoS

---

## Target 4: PC2-5 -- GatewaySend.onRevert uses safeTransfer for ETH refunds

**Source Finding(s)**: PC2-5
**Breadth Claim**: GatewaySend.onRevert uses `TransferHelper.safeTransfer` for ALL assets including native ETH (when `context.asset == _ETH_ADDRESS_`), causing ETH refunds to silently fail.

### Analysis

GatewaySend.sol onRevert (L393-404):

```solidity
function onRevert(RevertContext calldata context) external onlyGateway {
    bytes32 externalId = bytes32(context.revertMessage[0:32]);
    address sender = address(uint160(bytes20(context.revertMessage[32:])));
    TransferHelper.safeTransfer(context.asset, sender, context.amount);
    ...
}
```

TransferHelper.safeTransfer (L12-16):
```solidity
function safeTransfer(address token, address to, uint value) internal {
    (bool success, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, value));
    require(success && (data.length == 0 || abi.decode(data, (bool))), 'TransferHelper: TRANSFER_FAILED');
}
```

When `context.asset == _ETH_ADDRESS_` (0xEeee...eEeE), `safeTransfer` does:
```
_ETH_ADDRESS_.call(abi.encodeWithSelector(0xa9059cbb, sender, amount))
```

This is a `call` to address `0xEeee...eEeE`. On a standard EVM chain, this address has no code (it is an EOA). The behavior of `call` to an EOA with data:
- `success = true` (EVM always returns true for calls to addresses without code)
- `data.length = 0` (no return data)
- The `require` passes: `success(true) && (data.length == 0(true) || ...)` = `true`

So the `safeTransfer` call SUCCEEDS silently, but NO tokens are actually transferred. No ERC20 transfer occurs (because `_ETH_ADDRESS_` is not a contract), and no ETH is transferred (because `safeTransfer` does not use `{value: ...}`).

**The ETH refund is silently dropped.** The user's ETH is permanently lost.

[TRACE: onRevert -> context.asset = _ETH_ADDRESS_ -> safeTransfer(0xEeee..., sender, amount) -> call to EOA succeeds with empty return -> require passes -> function returns -> no tokens or ETH moved -> user receives nothing]
[BOUNDARY: amount=0 -> no-op, no loss. amount=any_nonzero -> entire amount silently lost]
[VARIATION: context.asset = real_ERC20 -> safeTransfer works correctly. context.asset = _ETH_ADDRESS_ -> silent no-op]

**When does this occur?** When a user calls `depositAndCall` with ETH (asset = _ETH_ADDRESS_), and the cross-chain operation reverts, the gateway calls `onRevert`. The `context.asset` will be `_ETH_ADDRESS_` if the original deposit was in ETH. The refund attempt silently fails.

**Contrast with GatewayCrossChain/GatewayTransferNative.onRevert**: These contracts also use `TransferHelper.safeTransfer(context.asset, receiver, context.amount)` at GCC:L524 and GTN:L614. HOWEVER, on ZetaChain, `context.asset` is always a ZRC20 address (ZetaChain wraps all cross-chain assets as ZRC20), so `_ETH_ADDRESS_` as an asset on ZetaChain is unlikely. But on EVM chains where GatewaySend operates, ETH deposits are common and `context.asset` CAN be `_ETH_ADDRESS_`.

**Devil's Advocate**: Is it possible that `context.asset` is never `_ETH_ADDRESS_` on the gateway? Looking at GatewaySend's deposit flow: `depositAndCall` with ETH calls `gateway.depositAndCall{value: amount}(...)`. The ZetaChain GatewayEVM may wrap ETH internally and set `context.asset` to the WETH address rather than `_ETH_ADDRESS_`. However, this depends on the ZetaChain GatewayEVM implementation, which is external. Without verifying the exact GatewayEVM behavior, the code as written handles `_ETH_ADDRESS_` incorrectly -- it should use `safeTransferETH` for the sentinel address.

**Evidence Quality**: [CODE] -- the code path is clear. [EXT-UNV] -- the exact value of `context.asset` depends on the ZetaChain GatewayEVM implementation.

### Verdict
- [x] CONTESTED: The code path is clearly broken when `context.asset == _ETH_ADDRESS_` -- `safeTransfer` on an EOA silently succeeds without transferring anything. The question is whether GatewayEVM ever sets `context.asset = _ETH_ADDRESS_` in revert contexts. Given the code does not handle this case and the protocol explicitly uses `_ETH_ADDRESS_` as a sentinel throughout (GatewaySend.sol:L15, L229, L257, L296, L354, L355, L369), the defensive assumption is that this path CAN be reached. The finding should be escalated for production verification of GatewayEVM behavior.

---

## Finding [DTF-4]: GatewaySend.onRevert silently drops ETH refunds via safeTransfer to sentinel address

**Verdict**: CONTESTED
**Step Execution**: check1,2,3,5 | ?4(depends on GatewayEVM behavior)
**Rules Applied**: [R4:check(adversarial assumption for external behavior), R5:skip, R6:skip, R8:check(cross-chain multi-step), R10:check, R11:check(_ETH_ADDRESS_ as external token type)]
**Depth Evidence**: [TRACE: onRevert -> safeTransfer(_ETH_ADDRESS_, sender, amount) -> call to EOA succeeds with empty return -> require passes -> no tokens moved -> silent loss], [VARIATION: context.asset = ERC20 -> works; context.asset = _ETH_ADDRESS_ -> silent no-op], [BOUNDARY: amount=any_nonzero -> entire amount lost silently]
**Severity**: High (if GatewayEVM sets context.asset = _ETH_ADDRESS_ for ETH deposits) / Medium (if GatewayEVM wraps to WETH)
**Location**: GatewaySend.sol:L393-396
**Description**: `GatewaySend.onRevert` uses `TransferHelper.safeTransfer(context.asset, sender, context.amount)` for all asset types. When `context.asset == _ETH_ADDRESS_` (0xEeee...eEeE), `safeTransfer` performs a `call` to this EOA address with ERC20 transfer selector data. On standard EVM chains, calls to EOAs with data succeed silently with empty return data, causing the `require` to pass without transferring any tokens or ETH. The user's refund is silently dropped. The contract should check `if (context.asset == _ETH_ADDRESS_) safeTransferETH(sender, context.amount)` else `safeTransfer(...)`.
**Impact**: All ETH-denominated cross-chain operations that revert result in permanent loss of user funds. The user receives no refund despite the revert handler executing successfully. There is no error signal and no refundInfos fallback in GatewaySend.

### Precondition Analysis
**Missing Precondition**: GatewayEVM must set `context.asset = _ETH_ADDRESS_` for ETH deposits in revert context
**Precondition Type**: EXTERNAL
**Why This Blocks**: If GatewayEVM converts to WETH internally, context.asset would be the WETH address, not the sentinel

### Postcondition Analysis
**Postconditions Created**: User's ETH permanently lost; no error emitted; onRevert handler completes silently
**Postcondition Types**: [BALANCE]
**Who Benefits**: No one -- permanent fund loss

---

## Target 5: PC3-1 -- Fee bypass via amount=0 in withdrawToNativeChain ETH path

**Source Finding(s)**: PC3-1, CS-12, RS1-2
**Breadth Claim**: `withdrawToNativeChain` with `zrc20 = _ETH_ADDRESS_` and `amount = 0` allows fee bypass.

### Analysis

GatewayTransferNative.sol `withdrawToNativeChain` (L530-600):

```solidity
function withdrawToNativeChain(
    address zrc20,
    uint256 amount,
    bytes calldata message
) external payable {
    if(zrc20 != _ETH_ADDRESS_) {                                           // L535
        require(IZRC20(zrc20).transferFrom(msg.sender, address(this), amount), ...);
    }
    // When zrc20 == _ETH_ADDRESS_: NO transferFrom, NO msg.value check!

    globalNonce++;
    bytes32 externalId = _calcExternalId(msg.sender);
    (DecodedMessage memory decoded, MixSwapParams memory params) = SwapDataHelperLib.decodeMessage(message);

    uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);         // L551
    amount -= platformFeesForTx;                                            // L552
    uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);  // L555
    ...
}
```

**ETH path analysis** (zrc20 == _ETH_ADDRESS_):

1. L535: `if(zrc20 != _ETH_ADDRESS_)` is FALSE, so no `transferFrom`. No tokens are pulled from the user.
2. There is NO `require(msg.value >= amount)` check for the ETH path.
3. L551: `_handleFeeTransfer(_ETH_ADDRESS_, amount)` is called.
   - Inside `_handleFeeTransfer` (L341-347): `platformFeesForTx = (amount * feePercent) / 1000; TransferHelper.safeTransfer(_ETH_ADDRESS_, EddyTreasurySafe, platformFeesForTx);`
   - `TransferHelper.safeTransfer(_ETH_ADDRESS_, EddyTreasurySafe, fee)` calls `_ETH_ADDRESS_.call(abi.encodeWithSelector(0xa9059cbb, treasury, fee))` which is a call to EOA 0xEeee... -- succeeds silently as shown in Target 4 analysis.
4. L552: `amount -= platformFeesForTx` -- if `amount = 0` and `feePercent = 5`, then `platformFeesForTx = 0`, so `amount` remains 0.
5. L555: `_doMixSwap(decoded.swapDataZ, 0, params)` -- if swapData is empty (no swap needed), returns 0.
6. Then the withdrawal path with `outputAmount = 0` proceeds.

**Fee bypass with amount=0, msg.value=X**: If a user calls `withdrawToNativeChain(_ETH_ADDRESS_, 0, message)` with `msg.value = X`:
- No tokens pulled (amount=0, no transferFrom for ETH path)
- Fee calculated on amount=0 -> fee=0 -> silent no-op safeTransfer
- `_doMixSwap` receives amount=0
- If swapData is non-empty, `_doMixSwap` at L434 approves 0 tokens, then calls DODO with `msg.value` forwarded. DODO receives `msg.value` as ETH.
- This forwards the user's ETH to DODO with zero fee and zero token pull.

BUT: Wait, on ZetaChain, `_ETH_ADDRESS_` is not a real token. ZetaChain uses ZRC20 tokens. The `_ETH_ADDRESS_` sentinel is used to distinguish native ZETA from ZRC20 tokens. If a user calls with `zrc20 = _ETH_ADDRESS_`, it means they want to use native ZETA. The `msg.value` should be the ZETA amount.

The real issue is: the code does not validate `msg.value >= amount` for the ETH path, and `_handleFeeTransfer` silently no-ops for `_ETH_ADDRESS_` (because `safeTransfer` to the sentinel address is a no-op as analyzed above).

[TRACE: withdrawToNativeChain(_ETH_ADDRESS_, 1000, msg) with msg.value=1000 -> no transferFrom -> _handleFeeTransfer(_ETH_ADDRESS_, 1000) -> safeTransfer(0xEeee, treasury, 5) -> call to EOA succeeds silently -> fee NOT actually paid -> amount -= 5 = 995 -> _doMixSwap(swapData, 995, params) -> approves 995 to DODOApprove on _ETH_ADDRESS_ (which is a no-op approve) -> mixSwap{value:msg.value=1000}(...) -> DODO receives 1000 ETH -> user pays 0 fee]

[BOUNDARY: amount=0 -> fee=0 -> _doMixSwap(0) -> returns 0 if no swap -> withdrawal with 0 amount]
[VARIATION: zrc20=real_ZRC20 vs zrc20=_ETH_ADDRESS_ -> ZRC20: transferFrom pulls tokens, fee transferred correctly; _ETH_ADDRESS_: no pull, fee silent no-op]

**Two distinct issues in the ETH path of withdrawToNativeChain**:
1. **Fee bypass**: `_handleFeeTransfer(_ETH_ADDRESS_, amount)` calls `safeTransfer` on the sentinel address, which is a silent no-op. Platform fees are never collected for ETH-denominated native chain withdrawals.
2. **No msg.value validation**: There is no check that `msg.value >= amount`, so the user could pass `amount = X` but `msg.value = 0`, and the fee would be computed on `X` (but not actually paid), while the contract has no ETH to swap.

### Verdict
- [x] CONFIRMED: The ETH path of `withdrawToNativeChain` has two confirmed issues: (1) `_handleFeeTransfer` with `_ETH_ADDRESS_` silently drops fees because `safeTransfer` to the sentinel EOA is a no-op, and (2) no `msg.value >= amount` validation exists. Together, these mean users can use native ZETA/ETH for cross-chain withdrawals while paying zero platform fees.

---

## Finding [DTF-5]: withdrawToNativeChain ETH path bypasses fees and lacks msg.value validation

**Verdict**: CONFIRMED
**Step Execution**: check1,2,3,5
**Rules Applied**: [R4:skip(evidence clear), R5:skip, R6:skip(no role), R8:check, R10:check, R11:check(_ETH_ADDRESS_ type separation), R14:skip]
**Depth Evidence**: [TRACE: _handleFeeTransfer(_ETH_ADDRESS_,amount) -> safeTransfer(0xEeee,treasury,fee) -> call to EOA succeeds with empty return -> no tokens moved -> fee lost], [VARIATION: zrc20=real_ZRC20 -> fee collected; zrc20=_ETH_ADDRESS_ -> fee silently dropped], [BOUNDARY: amount=0,msg.value=X -> fee=0, X ETH forwarded to DODO with no fee]
**Severity**: High
**Location**: GatewayTransferNative.sol:L530-555
**Description**: When `zrc20 == _ETH_ADDRESS_`, `withdrawToNativeChain` bypasses the `transferFrom` at L535-537 (correct -- native ETH does not need a pull). However, two critical issues emerge: (1) `_handleFeeTransfer(_ETH_ADDRESS_, amount)` at L551 calls `TransferHelper.safeTransfer(0xEeee..., EddyTreasurySafe, platformFeesForTx)`, which is a `call` to the sentinel EOA. On standard EVM, this succeeds silently without transferring any tokens or ETH, meaning platform fees are never collected. (2) There is no `require(msg.value >= amount)` check, allowing a user to specify any `amount` without providing corresponding ETH.
**Impact**:
- **Fee bypass**: All native ZETA/ETH cross-chain withdrawals pay zero platform fees. This is a direct revenue loss for the protocol on every ETH-denominated withdrawal.
- **Accounting corruption**: The fee calculation proceeds as if the fee was paid (`amount -= platformFeesForTx`) but no actual fee was transferred. The `_doMixSwap` receives `amount - fee` tokens but the contract's actual balance was not reduced by the fee.
- **msg.value mismatch**: Without `msg.value >= amount` validation, users can trigger withdrawals with mismatched ETH amounts.

### Postcondition Analysis
**Postconditions Created**: Platform loses all fees on ETH withdrawals; accounting mismatch between expected and actual token balances
**Postcondition Types**: [BALANCE, STATE]
**Who Benefits**: Users (pay zero fees); protocol treasury loses revenue

---

## Target 6: RS2-1 -- Destination-chain DODO swap fails due to offset mismatch

**Source Finding(s)**: RS2-1
**Breadth Claim**: `decodePackedData` in GatewaySend strips token addresses before `_doMixSwap` re-decodes from wrong offset, causing all destination-chain swaps to always fail.

### Analysis

**Encoding path** (GatewayCrossChain/GatewayTransferNative -> GatewaySend):

`buildOutputMessage` (SwapDataHelperLib.sol:L40-54) packs:
```
externalId (32 bytes) + outputAmount (32 bytes) + receiverLen (2 bytes) + swapDataBLen (2 bytes) + receiver + swapDataB
```

`swapDataB` is the raw bytes from `decoded.swapDataB`, which was extracted from the original cross-chain message at the source chain.

**Decoding path** (GatewaySend.onCall):

`decodePackedMessage` (GatewaySend.sol:L114-141) reads:
```
externalId (32) + outputAmount (32) + receiverLen (2) + crossChainDataLen (2) + receiver + crossChainData
```

Then at L140: `(fromToken, toToken, swapDataB) = decodePackedData(crossChainData)`

`decodePackedData` (GatewaySend.sol:L143-158):
```solidity
function decodePackedData(bytes calldata data) internal pure returns (
    address tokenA,
    address tokenB,
    bytes calldata swapDataB
) {
    assembly {
        tokenA := shr(96, calldataload(data.offset))           // first 20 bytes
        tokenB := shr(96, calldataload(add(data.offset, 20)))  // next 20 bytes
    }
    if (data.length > 40) {
        swapDataB = data[40:];  // remaining bytes after token addresses
    } else {
        swapDataB = data[0:0];
    }
}
```

So `crossChainData` in `decodePackedMessage` corresponds to `swapDataB` in `buildOutputMessage`. `decodePackedData` reads the first 20 bytes as `tokenA` (fromToken) and the next 20 bytes as `tokenB` (toToken), and the rest as the actual swap data.

**The critical question**: Does the source-chain `swapDataB` contain tokenA+tokenB prefixed, or is it just the swap routing data?

Looking at the source chain's `decodeMessage` in SwapDataHelperLib.sol, `swapDataB` is a raw field extracted from the cross-chain message. The source-chain frontend/user packs `swapDataB` with the format expected by `decodePackedData`: `tokenA(20) + tokenB(20) + swapData`. This is a data format convention.

**If swapDataB follows the convention** (tokenA + tokenB + swapData):
- `buildOutputMessage` re-packs this raw `swapDataB` into the output message
- `decodePackedData` correctly extracts `tokenA`, `tokenB`, and `swapData` from it
- The destination swap works correctly

**If swapDataB does NOT follow the convention** (just raw swap data without token prefixes):
- `decodePackedData` reads the first 40 bytes of swap data as token addresses
- These would be garbage addresses
- The remaining swap data would be truncated
- The swap would fail

[TRACE: buildOutputMessage at GCC:L391-396 takes decoded.swapDataB as-is -> packs into message -> GatewaySend.decodePackedMessage reads it back as crossChainData -> decodePackedData reads first 40 bytes as tokenA+tokenB]

The encoding format is consistent IF the user/frontend packs `swapDataB` with the token address prefix. Looking at the GatewaySend.onCall flow:

```solidity
function onCall(...) {
    (..., fromToken, toToken, swapData) = decodePackedMessage(message);
    ...
    if(!fromIsETH) {
        IERC20(fromToken).transferFrom(msg.sender, address(this), amount);  // pulls fromToken
    }
    ...
    if(fromToken == toToken) {
        outputAmount = amount;
    } else {
        outputAmount = _doMixSwap(swapData);  // uses the swap data portion
    }
}
```

`_doMixSwap(swapData)` in GatewaySend.sol:L195-216 calls `SwapDataHelperLib.decodeCompressedMixSwapParams(swapData)`, which expects the compressed MixSwapParams format (starting with fromToken, toToken, fromTokenAmount...).

So `swapData` (the part AFTER the 40-byte token prefix) must be in the compressed MixSwapParams format. The first 40 bytes of `crossChainData` are the destination-chain token addresses, and the remaining bytes are the swap routing parameters.

This is a consistent design IF the source-chain encoding matches. The RS2-1 claim that this "always fails" appears to be based on the assumption that `swapDataB` in the source message does NOT contain token addresses. But the `decodePackedData` design clearly expects them.

**However**: Looking more carefully at `decodePackedData`, it returns `swapDataB = data[40:]`, and this is passed to `_doMixSwap(swapData)`. Inside `_doMixSwap` (GatewaySend.sol:L195-216), `decodeCompressedMixSwapParams(swapData)` is called. This function at L144-271 reads:
- fromToken (20 bytes), toToken (20 bytes), fromTokenAmount (32), expReturnAmount (32), minReturnAmount (32), directions (32), deadline (32)...

So `swapData` (data[40:]) must contain the full compressed MixSwapParams. This means the original `swapDataB` must be formatted as:
```
tokenA(20) + tokenB(20) + compressedMixSwapParams(fromToken(20) + toToken(20) + fromTokenAmount(32) + ...)
```

This IS redundant (tokenA/tokenB appear twice -- once in the prefix and once inside the compressed params). But it would work IF the frontend encodes it this way.

**Key finding**: Whether RS2-1 is valid depends entirely on whether the source-chain encoding includes token addresses in `swapDataB`. The code design is internally consistent but requires specific encoding at the source. Without access to the frontend/source-chain encoding logic, this cannot be definitively confirmed or refuted from the smart contract code alone.

### Verdict
- [x] CONTESTED: The claim that destination-chain swaps "always fail" depends on the source-chain encoding format of `swapDataB`. The smart contract design is internally consistent IF `swapDataB` is encoded as `tokenA(20) + tokenB(20) + compressedSwapParams`. If the source encodes only the swap params without the token prefix, then `decodePackedData` will read garbage addresses and the swap will fail. This requires verification of the frontend/source-chain encoding logic.

---

## Finding [DTF-6]: Destination-chain swap depends on unverified swapDataB encoding format

**Verdict**: CONTESTED
**Step Execution**: check1,2,3 | ?4(external encoding unknown)
**Rules Applied**: [R4:check(adversarial: assume worst-case encoding mismatch), R5:skip, R6:skip, R8:check(multi-step cross-chain), R10:check]
**Depth Evidence**: [TRACE: buildOutputMessage packs swapDataB as-is -> decodePackedData reads first 40 bytes as tokenA+tokenB -> data[40:] as swap params -> works only if swapDataB = tokenAddr + tokenAddr + compressedParams], [VARIATION: swapDataB with token prefix -> works; swapDataB without prefix -> garbage addresses -> swap fails]
**Severity**: High (if encoding mismatch exists, all destination swaps fail) / Low (if encoding is correct)
**Location**: GatewaySend.sol:L114-158, SwapDataHelperLib.sol:L40-53
**Description**: `GatewaySend.decodePackedMessage` extracts `crossChainData` from the output message and passes it to `decodePackedData`, which reads the first 40 bytes as `fromToken` and `toToken` addresses. The remaining bytes are passed to `_doMixSwap` as swap routing data. This requires the source-chain `swapDataB` field to be encoded with a 40-byte token address prefix followed by compressed MixSwapParams. If the source-chain encoding does not include this prefix, `fromToken` and `toToken` will be garbage values decoded from swap parameter bytes, and the swap will fail.
**Impact**: If the encoding mismatch exists, ALL cross-chain swaps requiring destination-chain token conversion will systematically fail. Users would always be routed to the revert/refund path, paying gas costs on both chains without completing their swap.

### Precondition Analysis
**Missing Precondition**: Source-chain encoding format of swapDataB must be verified
**Precondition Type**: EXTERNAL
**Why This Blocks**: Cannot determine from contract code alone whether the encoding matches

---

## Target 7: Combination Discovery -- Fee path type separation failure

**Source Finding(s)**: CS-12 + RS1-2 + DTF-5 (new)
**Chain**: _ETH_ADDRESS_ sentinel creates a systematic type separation failure across ALL fee-related paths

### Analysis

The _ETH_ADDRESS_ sentinel (0xEeee...eEeE) is used throughout the protocol to distinguish native ETH/ZETA from ERC20/ZRC20 tokens. However, the code does NOT consistently check for this sentinel before calling ERC20-specific operations.

**Affected paths**:

1. **_handleFeeTransfer** (GCC:L297-300, GTN:L341-347): `TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx)` -- when `zrc20 == _ETH_ADDRESS_`, this is a no-op (call to EOA succeeds silently).

2. **GatewaySend.onRevert** (GS:L396): `TransferHelper.safeTransfer(context.asset, sender, context.amount)` -- when `context.asset == _ETH_ADDRESS_`, this is a no-op (user's ETH refund silently dropped).

3. **GatewayTransferNative.onRevert** (GTN:L614): `TransferHelper.safeTransfer(context.asset, receiver, context.amount)` -- same issue if `context.asset == _ETH_ADDRESS_` (but less likely on ZetaChain where assets are ZRC20).

4. **claimRefund** (GCC:L581, GTN:L671): `TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount)` -- if `refundInfo.token == _ETH_ADDRESS_`, refund is silently dropped.

5. **_doMixSwap approval** (GTN:L434): `IZRC20(params.fromToken).approve(DODOApprove, amount)` -- when `params.fromToken == _ETH_ADDRESS_`, this approves on the sentinel (no-op).

**Functions that correctly handle the distinction**:
- `superWithdraw` (GCC:L161-169, GTN:L166-174): Checks `if (token == _ETH_ADDRESS_)` and uses `safeTransferETH` for ETH, `safeTransfer` for ERC20.
- `GatewaySend._doMixSwap` (GS:L198): Checks `if(params.fromToken != _ETH_ADDRESS_)` before ERC20 approve.

The inconsistency demonstrates that the developers were AWARE of the distinction (they handle it in `superWithdraw` and GatewaySend's `_doMixSwap`) but missed it in the fee transfer, onRevert, and claimRefund paths.

### Verdict
- [x] CONFIRMED as a systematic pattern: The _ETH_ADDRESS_ type separation is inconsistently applied. Where it is missing, ERC20 operations on the sentinel address silently succeed as no-ops (because `call` to an EOA with data returns true with empty data, and TransferHelper checks `success && (data.length == 0 || ...)` which passes).

---

## Finding [DTF-7]: Systematic _ETH_ADDRESS_ type separation failure in fee, refund, and claim paths

**Verdict**: CONFIRMED
**Step Execution**: check1,2,3,5
**Rules Applied**: [R4:skip(evidence clear), R5:check(multiple affected paths), R6:skip, R8:skip, R10:check, R11:check(ETH type confusion), R12:skip]
**Depth Evidence**: [TRACE: safeTransfer(0xEeee..., anyAddr, amount) -> call to EOA -> success=true, data=empty -> require(true && true) passes -> no tokens moved], [VARIATION: superWithdraw correctly checks _ETH_ADDRESS_ and uses safeTransferETH; _handleFeeTransfer/onRevert/claimRefund do NOT check -> inconsistent], [BOUNDARY: any non-zero amount results in silent loss when token=_ETH_ADDRESS_]
**Severity**: High
**Location**: GatewayCrossChain.sol:L297-300 (fee), GatewaySend.sol:L396 (onRevert), GatewayTransferNative.sol:L341-347 (fee), L614 (onRevert), GCC:L581/GTN:L671 (claimRefund)
**Description**: The `_ETH_ADDRESS_` sentinel (0xEeee...eEeE) is used to distinguish native ETH/ZETA from ERC20/ZRC20 tokens. However, `_handleFeeTransfer`, `onRevert`, and `claimRefund` all call `TransferHelper.safeTransfer(token, to, amount)` without checking if `token == _ETH_ADDRESS_`. When the sentinel is passed, `safeTransfer` makes a `call` to the sentinel EOA which has no code. On EVM, calls to EOAs succeed silently with empty return data. The `require(success && (data.length == 0 || ...))` check passes because `success=true` and `data.length=0`. No actual transfer occurs. The functions that correctly handle this distinction (`superWithdraw`, `GatewaySend._doMixSwap`) demonstrate that the developers were aware of the pattern but missed it in critical paths.
**Impact**:
- **Fee collection**: Platform fees for native ETH/ZETA operations are silently dropped -- zero revenue collected.
- **Refunds**: ETH refunds via `onRevert` and `claimRefund` are silently dropped -- permanent user fund loss.
- **Aggregate**: Affects every code path that handles the `_ETH_ADDRESS_` sentinel without the type check, spanning all three contracts.

### Postcondition Analysis
**Postconditions Created**: Fee revenue silently lost; user ETH refunds silently lost; no error signals for monitoring
**Postcondition Types**: [BALANCE, STATE]
**Who Benefits**: No one -- pure loss for both protocol and users

---

## REFUTED Finding Reviews

### CS-2 REFUTED review -- not applicable, CS-2 is CONFIRMED (see Target 1)

### TF-9 (Refund token accounting not backed by balance) -- reviewed
TF-9 is PARTIAL. The chain with CS-2 (public withdraw drains balance) makes TF-9 worse: if tokens are drained, refundInfos entries become permanently unbacked. The finding's PARTIAL status should remain -- the precondition (token balance < sum of refundInfos) can be created by CS-2/CS-12 exploitation. This is a chain enabler: CS-2 creates postcondition (drained balance), TF-9 consumes it (unbacked refunds). Verdict: PARTIAL remains, severity may elevate through chain analysis.

---

## Donation Attack Analysis

The protocol does not use `balanceOf(address(this))` for any critical accounting. Token amounts flow through function parameters (`amount` from gateway's `onCall`, `msg.value`, or `transferFrom` amounts). The `_existsPairPool` function at GCC:L207-220 / GTN:L216-229 reads pair balances (`IZRC20(zrc20A).balanceOf(uniswapPool)`) to check pool existence, but this is a read-only check and donation to the pool would only affect this boolean.

Donation to the contract itself would not corrupt accounting since the protocol tracks amounts through parameters, not balance queries. The only balance query is in `superWithdraw` (require check), which is owner-only. **No donation attack vector identified.**

---

## Chain Summary (MANDATORY)

| Finding ID | Location | Root Cause (1-line) | Verdict | Severity | Precondition Type | Postcondition Type |
|------------|----------|--------------------:|---------|----------|-------------------|-------------------|
| DTF-1 | GTN:L286-304 | withdraw() is public with no access control (should be internal) | CONFIRMED | Critical | NONE | BALANCE, STATE |
| DTF-2 | GCC:L337-361, GTN:L425-449 | User-controlled fromTokenAmount != actual post-fee amount in _doMixSwap | CONFIRMED | High | NONE | BALANCE, STATE |
| DTF-3 | GTN:L370-395 | onCall swap branch passes pre-fee amount to _doMixSwap; fee already deducted from balance | CONFIRMED | High | NONE (feePercent > 0) | STATE, BALANCE |
| DTF-4 | GS:L393-396 | onRevert uses safeTransfer for ALL assets including _ETH_ADDRESS_ sentinel -> silent no-op | CONTESTED | High | EXTERNAL (GatewayEVM sets context.asset) | BALANCE |
| DTF-5 | GTN:L530-555 | ETH path of withdrawToNativeChain: fee safeTransfer to sentinel is no-op + no msg.value check | CONFIRMED | High | NONE | BALANCE, STATE |
| DTF-6 | GS:L114-158, SwapDataHelperLib:L40-53 | Destination swap decodePackedData reads token addresses from swapDataB that may not contain them | CONTESTED | High | EXTERNAL (source encoding format) | STATE, BALANCE |
| DTF-7 | GCC:L297, GTN:L341, GS:L396, GCC:L581, GTN:L671 | _ETH_ADDRESS_ type separation missing in fee, refund, and claim paths -> silent no-op transfers | CONFIRMED | High | NONE | BALANCE, STATE |

---

## Coverage Gaps Identified

1. **GatewaySend.onCall msg.value forwarding**: When `fromIsETH` is true, `msg.value` is forwarded to `_doMixSwap` at L202 (`mixSwap{value: msg.value}`). When `fromIsETH` is false, the same `msg.value` is STILL forwarded. This is TF-3 (already covered by breadth). Confirmed via code read.

2. **claimRefund event accuracy**: `EddyCrossChainRefundClaimed` at GCC:L584-589 and GTN:L674-679 emits `refundInfo.token` and `refundInfo.amount` AFTER `delete refundInfos[externalId]` at L582/L672. Since `refundInfo` is a storage reference and storage is deleted, the emitted values are read from storage AFTER deletion. However, `refundInfo` was declared as `RefundInfo storage refundInfo = refundInfos[externalId]` -- after delete, the storage is zeroed. The emit at L584-589 reads `refundInfo.token` (now 0x0) and `refundInfo.amount` (now 0). This is the RS1-1 finding -- confirmed via code trace. The event is systematically incorrect.

3. **Unsolicited transfer gap**: No direct `balanceOf(this)` queries for accounting means unsolicited transfers do not corrupt state. Tokens sent directly to the contract can only be recovered via `superWithdraw` (owner only). No vulnerability here.
