# Breadth Agent #3: External Precondition Audit + DEX Integration Security

## Sweep 1: DODO Router Integration — User-Controlled Swap Parameters

### Analysis

The DODO `mixSwap()` call is present in three locations:
1. `GatewaySend._doMixSwap()` (L195-216) — source-chain side
2. `GatewayCrossChain._doMixSwap()` (L337-361) — ZetaChain side
3. `GatewayTransferNative._doMixSwap()` (L425-448) — ZetaChain side

In ALL three cases, the `MixSwapParams` struct fields (mixAdapters, mixPairs, assetTo, directions, moreInfo, feeData, deadline) are decoded from user-controlled cross-chain message data. These parameters are passed directly to `DODORouteProxy.mixSwap()` without any validation.

Critical field: **`assetTo`** — this array controls where intermediate and final swap tokens are sent during multi-hop routes in the DODO router. If a user controls this, they can redirect intermediate swap outputs.

However, the `minReturnAmount` parameter is also user-controlled, and the contract relies on the DODO router's internal enforcement of this minimum. The contract does NOT independently verify that it received at least `minReturnAmount` after the swap.

The `fromTokenAmount` in the MixSwapParams is user-specified and may differ from the `amount` parameter the contract actually holds. In `GatewayCrossChain._doMixSwap()` (L337-361), the contract approves `amount` (the actual tokens held) to DODOApprove (L346), but passes `params.fromTokenAmount` (user-controlled from cross-chain message) to mixSwap (L348). If `params.fromTokenAmount` differs from `amount`, the behavior depends on the DODO router's internal handling.

---

## Finding [EX-1]: User-Controlled `fromTokenAmount` in mixSwap Desynced from Actual Approved Amount

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A — single external dep) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✓] [R10:✓] [R11:✗(no external tokens)] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L337-361, GatewayTransferNative.sol:L425-448

**Description**:
In `GatewayCrossChain._doMixSwap()` and `GatewayTransferNative._doMixSwap()`, the contract approves `amount` tokens to `DODOApprove` (the actual post-fee token amount held), but passes the user-supplied `params.fromTokenAmount` to `DODORouteProxy.mixSwap()`. These two values can differ because `params.fromTokenAmount` is decoded from the cross-chain message and is never validated against the actual `amount`.

```solidity
// GatewayCrossChain.sol L346-360
IZRC20(params.fromToken).approve(DODOApprove, amount); // actual amount
return IDODORouteProxy(DODORouteProxy).mixSwap(
    params.fromToken,
    params.toToken,
    params.fromTokenAmount, // user-controlled, may differ from amount
    params.expReturnAmount,
    params.minReturnAmount,
    ...
);
```

If `params.fromTokenAmount < amount`, the DODO router may only pull `fromTokenAmount` tokens, leaving `amount - fromTokenAmount` tokens approved but unused in the contract. These residual tokens approved to DODOApprove remain accessible to the router and could be pulled in subsequent calls.

If `params.fromTokenAmount > amount`, the router will attempt to pull more tokens than approved, which would either revert or succeed if there are leftover approved balances from prior transactions.

**Impact**:
- Token amount mismatch can lead to funds remaining stranded in the contract or being under-swapped, resulting in loss for the user.
- Residual approval to DODOApprove from prior transactions could be exploited in subsequent calls.
- The mismatch between what is approved and what is told to the router creates an accounting gap.

**Evidence**:
```solidity
// GatewayCrossChain onCall L461-465:
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);
// amount = actual tokens after fee; params.fromTokenAmount = user-encoded value
```

### Postcondition Analysis
**Postconditions Created**: Residual token approvals to DODOApprove; potential token accounting gaps.
**Postcondition Types**: STATE, BALANCE
**Who Benefits**: Attacker who crafts cross-chain messages with mismatched fromTokenAmount.

---

## Finding [EX-2]: GatewayTransferNative.withdraw() is PUBLIC — Allows Anyone to Drain Contract Tokens via ZetaChain Gateway

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6,7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✗(single-step)] [R10:✓] [R11:✗(no external tokens)] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Critical
**Location**: GatewayTransferNative.sol:L286-304

**Description**:
`GatewayTransferNative.withdraw()` is declared `public` with NO access control modifier. In contrast, the identical function in `GatewayCrossChain.sol:L277` is correctly declared `internal`. This allows any external caller to invoke `withdraw()`, which calls `gateway.withdraw(sender, amount, outputToken, revertOptions)` on the ZetaChain gateway.

```solidity
// GatewayTransferNative.sol L286-304
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) public { // <-- should be internal
    gateway.withdraw(
        sender,
        amount,
        outputToken,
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

An attacker can call this function with arbitrary `sender` (bytes — the destination address to receive tokens), `outputToken` (the ZRC20 token to withdraw), and `amount`. The gateway.withdraw() call will attempt to withdraw `amount` of `outputToken` from the GatewayTransferNative contract's approved/held balance. The contract may have approved tokens to the gateway from prior legitimate operations, making this exploitable.

**Impact**:
- Direct theft of ZRC20 tokens held by the contract. Any tokens that the contract holds (from pending operations, leftover balances from swaps, or fee collections before forwarding) can be withdrawn to an attacker-controlled address on a connected chain.
- The `sender` parameter is `bytes`, allowing withdrawal to any chain address (EVM, Bitcoin, Solana).

**Evidence**:
```solidity
// GatewayCrossChain.sol L277 — CORRECT (internal):
function withdraw(...) internal {
// GatewayTransferNative.sol L291 — WRONG (public):
function withdraw(...) public {
```

### Postcondition Analysis
**Postconditions Created**: Tokens withdrawn from contract to attacker-controlled address on any connected chain.
**Postcondition Types**: BALANCE
**Who Benefits**: Any external attacker (permissionless).

---

## Sweep 2: Uniswap V2 Integration — Slippage, Init Code Hash, Liquidity

### Analysis

The Uniswap V2 integration is used in `_swapAndSendERC20Tokens()` in both GatewayCrossChain and GatewayTransferNative for gas token swaps.

Key concerns:
1. **Init code hash**: Hardcoded `0x96e8ac...845f` (standard Ethereum Uniswap V2). ZetaChain may use a different init code hash in its Uniswap V2 fork.
2. **Slippage**: Global `slippage` state variable used for ALL gas token swaps. Not per-transaction.
3. **Pool existence check**: `_existsPairPool()` checks balances at computed pair address, but if init code hash is wrong, it checks a non-existent address (which returns 0 balance).
4. **`getPathForTokens()` double call**: Called twice in `_swapAndSendERC20Tokens()` — once for `getAmountsIn()` and once for the actual swap. This is gas-inefficient and, more critically, the path could differ between calls if the pool state changes (unlikely in single tx but theoretically possible with reentrancy).

---

## Finding [EX-3]: Hardcoded Uniswap V2 Init Code Hash May Not Match ZetaChain's Deployment

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3 | ✗4(N/A) | ✗5(single entity) | ✓6,7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✗(single-step, no stored external state)] [R10:✓] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L185-205, GatewayTransferNative.sol:L194-214, UniswapV2Library.sol:L19-39

**Description**:
The init code hash `0x96e8ac4277198ff8b6f785478aa9a39f403cb768dd02cbee326c3e7da348845f` is the standard Ethereum Uniswap V2 hash. This hash is used in THREE separate places: `uniswapv2PairFor()` in GatewayCrossChain, `uniswapv2PairFor()` in GatewayTransferNative, and `pairFor()` in UniswapV2Library.

ZetaChain's Uniswap V2 fork (factory at `0x9fd96203f7b22bCF72d9DCb40ff98302376cE09c`) may use a different init code hash. If the hash does not match, all CREATE2 pair address computations will produce wrong addresses.

```solidity
// GatewayCrossChain.sol L199
hex"96e8ac4277198ff8b6f785478aa9a39f403cb768dd02cbee326c3e7da348845f" // init code hash
```

This affects:
- `_existsPairPool()`: Will check balances at the wrong address (likely returns false, forcing all paths through WZETA intermediate)
- `UniswapV2Library.getReserves()`: Will call `getReserves()` on the wrong address, reverting
- `UniswapV2Library.getAmountsIn()`: Used to calculate `amountInMax` — if reserves are from wrong pair, calculation is wrong

**Impact**:
- If the init code hash is wrong, `_existsPairPool()` always returns false (checking a non-existent address), forcing ALL gas swaps through the 3-hop path (targetZRC20 -> WZETA -> gasZRC20), even when direct pairs exist. This increases slippage and cost for users.
- Worse: `UniswapV2Library.getAmountsIn()` also uses `pairFor()` with the same hash. If the hash is wrong, `getReserves()` calls a non-existent address, which will either revert (breaking ALL cross-chain withdrawals that need gas token swaps) or return 0 reserves (causing division by zero in `getAmountIn`).
- This could make all non-same-gas-token cross-chain withdrawals permanently fail.

### Precondition Analysis
**Missing Precondition**: Requires ZetaChain's Uniswap V2 factory to use a different init code hash than standard Ethereum.
**Precondition Type**: EXTERNAL
**Why This Blocks**: If ZetaChain uses the standard hash, the code works correctly. The hash used by ZetaChain's factory is not verifiable from the codebase alone.

---

## Finding [EX-4]: Global Slippage Parameter for Uniswap V2 Gas Swaps Enables Sandwich Attacks

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✓ — stored state used in later tx] [R10:✓] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L302-335, GatewayTransferNative.sol:L306-339

**Description**:
The `slippage` state variable is a global, admin-configurable parameter used for ALL Uniswap V2 gas token swaps. The slippage tolerance is calculated as:

```solidity
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
```

This is problematic because:
1. **One-size-fits-all**: All gas swaps use the same slippage tolerance regardless of token pair volatility, swap size, or market conditions.
2. **Predictable sandwich target**: The `amountInMax` is deterministic from on-chain state (reserves + slippage parameter). A MEV bot can compute the exact maximum the contract will overpay and sandwich every gas swap.
3. **No per-transaction override**: Users have no way to specify their own slippage tolerance for the gas swap portion. The user-controlled `minReturnAmount` only applies to the DODO swap, not the Uniswap V2 gas swap.

If `slippage` is set high (e.g., 50 = 5%) to avoid reverts during volatile periods, every gas swap during that period is sandwichable for up to 5% of the gas token value.

**Impact**:
- MEV extraction on every cross-chain withdrawal that requires a gas token swap (targetZRC20 != gasZRC20).
- Users lose value equal to the slippage tolerance on the gas token swap portion.
- The admin must choose between reliability (high slippage) and MEV protection (low slippage) — there is no good global setting.

**Evidence**:
```solidity
// GatewayCrossChain.sol L315
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
```

### Postcondition Analysis
**Postconditions Created**: Predictable overpayment on gas swaps; MEV extraction opportunity.
**Postcondition Types**: BALANCE
**Who Benefits**: MEV searchers/validators on ZetaChain.

---

## Sweep 3: ZetaChain Gateway Integration — Revert/Abort Behavior, withdrawAndCall vs withdraw

### Analysis

The protocol uses both `gateway.withdrawAndCall()` (for EVM/Solana destinations) and `gateway.withdraw()` (for Bitcoin). The revert handling has a critical distinction based on `revertMessage.length`.

Key concern: The `revertMessage` is constructed as `bytes.concat(externalId, receiver)` where `receiver` is user-controlled bytes from the cross-chain message. If an attacker can control the `receiver` bytes to be exactly 20 bytes when targeting a Bitcoin address (which should be longer), or to be exactly 20 bytes containing the attacker's address when the actual receiver is different, they can hijack the direct refund path.

---

## Finding [EX-5]: Attacker Can Hijack Revert Refunds by Controlling `receiver` Field Length to Exactly 20 Bytes

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6,7
**Rules Applied**: [R4:✓ — adversarial escalation applied] [R5:✗(single entity)] [R6:✗(no role)] [R8:✓ — cross-chain message cached then used on revert] [R10:✓] [R11:✗(no external tokens)] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: High
**Location**: GatewayCrossChain.sol:L244-268, L517-548, GatewayTransferNative.sol:L253-278, L607-638

**Description**:
When `withdrawAndCall()` is called internally, the `revertMessage` is constructed as:
```solidity
revertMessage: bytes.concat(externalId, receiver)
```
where `receiver` is the user-supplied `decoded.receiver` from the cross-chain message.

When `onRevert()` is called, it checks:
```solidity
if(context.revertMessage.length == 52) {
    address receiver = address(uint160(bytes20(walletAddress)));
    TransferHelper.safeTransfer(context.asset, receiver, context.amount);
} else {
    // stored for manual claim
}
```

The `revertMessage.length == 52` check means 32 bytes (externalId) + 20 bytes (walletAddress). If the user controls `decoded.receiver` to be exactly 20 bytes containing an arbitrary EVM address, the refund goes directly to that address without any verification that it matches the original sender.

Attack scenario:
1. Attacker initiates a cross-chain swap from Chain A through GatewaySend
2. The cross-chain message encodes `receiver` as 20 bytes = attacker's EVM address on ZetaChain
3. The operation is routed through GatewayCrossChain, which calls `withdrawAndCall()` with `revertMessage = externalId || receiver(20 bytes)`
4. If the destination chain operation reverts, `onRevert()` is called
5. Since `revertMessage.length == 52`, the refund goes directly to the 20-byte address decoded from `receiver` — which the attacker controls
6. The attacker receives the refund tokens instead of the legitimate sender

This is particularly dangerous because:
- The user who deposited tokens on Chain A is NOT necessarily the same address encoded in `receiver`
- The `receiver` field is entirely user-controlled from the cross-chain message
- There is no validation that `receiver` matches `msg.sender` or the original depositor

**Impact**:
- An attacker can craft a cross-chain message where the `receiver` is their own address, intentionally cause a revert on the destination chain (e.g., by specifying swap parameters that will fail), and collect the refund of the full cross-chain amount (minus fees).
- The legitimate user who deposited the tokens gets nothing.

**Evidence**:
```solidity
// GatewayCrossChain.sol L265
revertMessage: bytes.concat(externalId, receiver),
// GatewayCrossChain.sol L522-524
if(context.revertMessage.length == 52) {
    address receiver = address(uint160(bytes20(walletAddress)));
    TransferHelper.safeTransfer(context.asset, receiver, context.amount);
```

### Postcondition Analysis
**Postconditions Created**: Attacker receives refund tokens on revert; legitimate user loses funds.
**Postcondition Types**: BALANCE
**Who Benefits**: Attacker who crafts the cross-chain message with their address as the 20-byte receiver.

---

## Sweep 4: Return Value Handling on External Calls

### Analysis

Checking all external calls for proper return value handling:

1. **IZRC20.approve()** — called without return value check in multiple places:
   - GatewayCrossChain L346, L316, L331, L332, L370, L389
   - GatewayTransferNative L434, L320, L335, L336, L458, L477
   - These use `IZRC20(token).approve(...)` — ZRC20 tokens follow ERC20 standard. Some tokens may return false instead of reverting. The code ignores the return value.

2. **IERC20.transferFrom()** — GatewaySend L239, L317: uses `require(IERC20(fromToken).transferFrom(...))` — properly checked.

3. **IERC20.transfer()** — GatewaySend L372: `IERC20(toToken).transfer(evmWalletAddress, outputAmount)` — return value NOT checked.

4. **IZRC20.transferFrom()** — GatewayTransferNative L536: `require(IZRC20(zrc20).transferFrom(...))` — properly checked.

5. **IDODORouteProxy.mixSwap()** — return value used as `outputAmount`. Properly handled.

6. **IUniswapV2Router01.swapTokensForExactTokens()** — return value used. Properly handled.

---

## Finding [EX-6]: Unchecked Return Value of IERC20.transfer() in GatewaySend.onCall() Can Lead to Silent Token Transfer Failure

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✗(single-step)] [R10:✓] [R11:✗(no external tokens)] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Medium
**Location**: GatewaySend.sol:L372

**Description**:
In `GatewaySend.onCall()`, after performing a swap, the output tokens are sent to the recipient via:
```solidity
IERC20(toToken).transfer(evmWalletAddress, outputAmount);
```

The return value of `transfer()` is not checked. While most ERC20 tokens revert on failure, some tokens (e.g., USDT on some chains, non-standard implementations) return `false` without reverting. If the transfer silently fails, the user receives nothing, but the function completes successfully and emits `EddyCrossChainReceive` — making it appear the transfer succeeded.

Note: GatewaySend is deployed on connected EVM chains (Ethereum, Polygon, Arbitrum, Base, BNB Chain) where non-standard ERC20 tokens like USDT exist. However, the protocol claims to only support ZetaChain's supported asset list. Nevertheless, the `toToken` address comes from the cross-chain message and is not validated against any whitelist.

**Impact**:
- If the `transfer()` returns `false`, the user's tokens remain in the GatewaySend contract. The user loses the cross-chain swap output.
- The event `EddyCrossChainReceive` is emitted, making it appear the swap completed successfully, complicating debugging and recovery.

**Evidence**:
```solidity
// GatewaySend.sol L371-373
} else {
    IERC20(toToken).transfer(evmWalletAddress, outputAmount); // no return value check
}
```

Compare with the contract's own `transferFrom` handling which properly checks:
```solidity
// GatewaySend.sol L239
require(IERC20(fromToken).transferFrom(msg.sender, address(this), amount), "...");
```

### Postcondition Analysis
**Postconditions Created**: Tokens stranded in GatewaySend contract; user receives nothing despite success event.
**Postcondition Types**: BALANCE, STATE
**Who Benefits**: No one benefits directly; user loses funds.

---

## Sweep 5: DODO `assetTo` Parameter — Output Redirection

### Analysis

The `assetTo` array in DODO's `mixSwap()` determines where intermediate tokens are sent between swap hops. In a multi-hop swap (e.g., A -> B -> C), `assetTo[0]` is where B is sent after the first hop, and `assetTo[1]` is where C is sent after the final hop.

The production DODO RouteProxy contract enforces that:
- The last `assetTo` element should be the caller (msg.sender) for the final output
- Intermediate `assetTo` elements should be the next pair/adapter

However, in this protocol, ALL `assetTo` elements come from the user-controlled cross-chain message. The contract does NOT validate that:
1. The final `assetTo` is `address(this)` (to ensure the contract receives the output)
2. Intermediate `assetTo` elements are legitimate pairs/adapters

If the DODO router does NOT enforce that the caller receives the output, an attacker could set `assetTo` to their own address and receive all swap outputs directly, while the contract proceeds as if the swap succeeded with `outputAmount` from the return value.

However, reviewing the DODO mixSwap function more carefully: the return value of `mixSwap()` represents the actual balance change, and the contract uses this return value. If tokens go to `assetTo` instead of the contract, the return value should still reflect what the contract received. The real risk is if the return value reports what was SENT by the last hop (not what the contract received).

---

## Finding [EX-7]: User-Controlled `assetTo` in DODO mixSwap Can Redirect Swap Output Tokens Away from Contract

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3,4 | ✗5(single entity) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✓ — adversarial interpretation] [R5:✗(single entity)] [R6:✗(no role)] [R8:✓ — parameters cached from cross-chain msg] [R10:✓] [R11:✗(no external tokens)] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: High
**Location**: GatewayCrossChain.sol:L337-361, GatewayTransferNative.sol:L425-448, GatewaySend.sol:L195-216

**Description**:
The `assetTo` array in `MixSwapParams` controls where tokens are routed during DODO multi-hop swaps. This array is entirely user-controlled, decoded from the cross-chain message. The contracts pass it directly to `DODORouteProxy.mixSwap()` without any validation.

```solidity
// GatewayCrossChain._doMixSwap() L347-360
return IDODORouteProxy(DODORouteProxy).mixSwap(
    params.fromToken,
    params.toToken,
    params.fromTokenAmount,
    params.expReturnAmount,
    params.minReturnAmount,
    params.mixAdapters,   // user-controlled
    params.mixPairs,      // user-controlled
    params.assetTo,       // user-controlled — WHERE tokens go
    params.directions,    // user-controlled
    params.moreInfo,      // user-controlled
    params.feeData,       // user-controlled
    params.deadline       // user-controlled
);
```

If the DODO RouteProxy's return value is based on the final hop's output amount (calculated, not measured), rather than the contract's actual balance change, an attacker could:
1. Set `assetTo` to route final output to their own address
2. `mixSwap()` returns the swap output amount (which went to the attacker)
3. The contract proceeds as if it has `outputAmount` tokens but it actually has 0
4. Subsequent operations (gateway.withdrawAndCall, transfer to receiver) fail or transfer 0 tokens

Additionally, `mixAdapters` and `mixPairs` are user-controlled. An attacker could specify a malicious adapter that performs arbitrary operations with the approved tokens.

**Impact**:
- If the DODO return value does not account for the actual destination, tokens can be stolen.
- Even if the DODO router enforces correct routing, malicious `mixAdapters` could execute arbitrary code that drains tokens.
- This affects all three contracts, but is most critical on GatewayCrossChain and GatewayTransferNative where the tokens are ZRC20 on ZetaChain.

### Precondition Analysis
**Missing Precondition**: Requires that DODO RouteProxy's mixSwap() return value does not account for destination address, OR that malicious adapters can be specified.
**Precondition Type**: EXTERNAL
**Why This Blocks**: If the DODO router validates adapters and enforces that output goes to msg.sender, this attack vector is blocked at the DODO level. The dependency on DODO's internal validation is unverified from code alone.

### Postcondition Analysis
**Postconditions Created**: If exploitable, tokens redirected to attacker; contract has insufficient balance for downstream operations.
**Postcondition Types**: BALANCE
**Who Benefits**: Attacker who crafts swap parameters with malicious assetTo/mixAdapters.

---

## Sweep 6: Gas Fee Handling — withdrawGasFee() Preconditions

### Analysis

Gas fees are queried dynamically via `IZRC20.withdrawGasFee()` and `IZRC20.withdrawGasFeeWithGasLimit(gasLimit)`. The gas fee is checked against `outputAmount` with `if(gasFee >= outputAmount) revert NotEnoughToPayGasFee()`.

Key concerns:
1. Gas fees can spike between when the user initiates the cross-chain message and when it executes on ZetaChain
2. `gasFee == outputAmount - 1` passes the check but leaves the user with just 1 wei of output
3. The gas fee is not predictable from the source chain

---

## Finding [EX-8]: No Minimum Output Enforcement After Gas Fee Deduction Can Result in Near-Zero User Output

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✓ — gas fee is external stored state] [R10:✓] [R11:✗(no external tokens)] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L363-377, L379-440, GatewayTransferNative.sol:L451-465, L467-528

**Description**:
The gas fee check only prevents `gasFee >= outputAmount`:
```solidity
if(gasFee >= outputAmount) revert NotEnoughToPayGasFee();
```

This means the transaction succeeds even when `outputAmount - gasFee = 1 wei`. There is no minimum output check to ensure the user receives a meaningful amount after gas fees are deducted.

Furthermore, when `targetZRC20 != gasZRC20`, the `_swapAndSendERC20Tokens()` function only checks:
```solidity
require(targetAmount - amountInMax > 0, "INSUFFICIENT_AMOUNT_FOR_WITHDRAW");
```

This check ensures `targetAmount > amountInMax`, but `amountInMax` includes slippage buffer. The actual amount consumed by the swap (`amounts[0]`) could be less than `amountInMax`, so the user gets `targetAmount - amounts[0]`. But if `amounts[0]` is close to `targetAmount`, the user gets near-zero output.

Combined with the fact that gas fees on ZetaChain are dynamic and can spike, a user who initiates a cross-chain swap might:
- Pay fees on the source chain
- Pay platform fees on ZetaChain
- Have nearly all remaining tokens consumed by gas fees
- Receive 1 wei on the destination chain

**Impact**:
- Users can lose effectively all their tokens to gas fees during gas price spikes, receiving near-zero output.
- There is no mechanism for the user to specify a minimum acceptable output after gas deduction.
- This is particularly concerning for smaller cross-chain transfers where gas fees represent a larger proportion of the transfer amount.

**Evidence**:
```solidity
// GatewayCrossChain.sol L369
if(gasFee >= outputAmount) revert NotEnoughToPayGasFee(); // only checks >=, not a minimum threshold
// L375 — user gets outputAmount - gasFee, which could be 1 wei
withdraw(externalId, decoded.receiver, decoded.targetZRC20, outputAmount - gasFee);
```

### Postcondition Analysis
**Postconditions Created**: User receives near-zero output while having paid full source-chain fees and platform fees.
**Postcondition Types**: BALANCE
**Who Benefits**: No one benefits directly; user suffers disproportionate loss.

---

## Sweep 7: Approval Patterns and Residual Approvals

### Analysis

The contracts use `IZRC20(token).approve()` before each swap/transfer:
- `approve(DODOApprove, amount)` — before DODO swaps
- `approve(UniswapRouter, amountInMax)` — before Uniswap V2 swaps
- `approve(address(gateway), ...)` — before gateway withdrawals

These approvals are set to exact amounts per transaction. However, if a transaction partially completes or the approved amount is not fully consumed, residual approvals remain.

For the UniswapRouter approval: `amountInMax` is approved, but the actual consumed amount is `amounts[0]` which may be less. The residual `amountInMax - amounts[0]` approval remains on the UniswapRouter. This is a minor concern as UniswapRouter is a trusted contract.

For DODOApprove: amount is approved, but `params.fromTokenAmount` (user-controlled) is passed to the router. If the router only pulls `params.fromTokenAmount < amount`, the residual `amount - params.fromTokenAmount` remains approved to DODOApprove. This ties back to Finding [EX-1].

---

## Finding [EX-9]: GatewaySend.onCall() Uses transferFrom from Gateway Without Prior Approval Check

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3 | ✗4(N/A) | ✗5(single entity) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✗(single-step)] [R10:✓] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Low
**Location**: GatewaySend.sol:L358-359

**Description**:
In `GatewaySend.onCall()`, when `fromToken` is not ETH, the contract attempts:
```solidity
if(!fromIsETH) {
    IERC20(fromToken).transferFrom(msg.sender, address(this), amount);
}
```

Here `msg.sender` is the gateway. This assumes that the gateway has already approved the GatewaySend contract to pull tokens. The ZetaChain GatewayEVM sends tokens to the universal contract directly before calling `onCall()`, and the actual balance transfer happens outside the `transferFrom` call. The `transferFrom` here expects the gateway to have pre-approved.

However, looking at ZetaChain's GatewayEVM behavior: when sending ERC20 tokens cross-chain, the gateway transfers the tokens to the contract first and then calls `onCall()` with the balance already in the contract. The `transferFrom` would then be pulling from the gateway's balance (which may be 0 after the initial transfer). This could cause a revert if the gateway doesn't have an approval.

This depends on the ZetaChain gateway's exact behavior — whether it transfers tokens via `transfer` before `onCall` or expects the contract to pull via `transferFrom`. The interface documentation suggests the gateway deposits tokens and calls, not that the contract pulls.

**Impact**:
- If ZetaChain GatewayEVM sends tokens via direct transfer (not approval + pull), the `transferFrom` will revert (no allowance), breaking ALL incoming cross-chain swaps to EVM chains.
- If the gateway pre-approves, this works but is an unusual pattern.

**Evidence**:
```solidity
// GatewaySend.sol L358-359
if(!fromIsETH) {
    IERC20(fromToken).transferFrom(msg.sender, address(this), amount);
}
```

### Precondition Analysis
**Missing Precondition**: Requires that ZetaChain's GatewayEVM uses transfer+call pattern rather than approval+call.
**Precondition Type**: EXTERNAL
**Why This Blocks**: If the gateway pre-approves, this works correctly.

---

## Sweep 8: _swapAndSendERC20Tokens() — Underflow/Overflow Analysis

### Analysis

In `_swapAndSendERC20Tokens()`:
```solidity
require(targetAmount - amountInMax > 0, "INSUFFICIENT_AMOUNT_FOR_WITHDRAW");
```

This uses Solidity 0.8.x checked arithmetic, so if `targetAmount < amountInMax`, it reverts with underflow instead of the custom error message. This is acceptable behavior but produces a confusing error.

More importantly:
```solidity
IZRC20(targetZRC20).approve(address(gateway), targetAmount - amounts[0]);
```

If `amounts[0] > targetAmount` (which shouldn't happen since `amounts[0] <= amountInMax <= targetAmount` by the require), there would be an underflow revert. The require check ensures `targetAmount > amountInMax >= amounts[0]`, so this is safe in normal operation.

However, the require checks `targetAmount - amountInMax > 0` using the QUOTED `amountInMax` (with slippage buffer), while the actual consumed is `amounts[0]`. The approval uses `targetAmount - amounts[0]` (actual consumed). Since `amounts[0] <= amountInMax` by the router's guarantee, `targetAmount - amounts[0] >= targetAmount - amountInMax > 0`. This is safe.

---

## Finding [EX-10]: _swapAndSendERC20Tokens() Approves Gateway for `targetAmount - amounts[0]` But Does Not Revoke Prior Approvals

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3 | ✗4(N/A) | ✗5(single entity) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✓ — residual approval carries across transactions] [R10:✓] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L316-332, GatewayTransferNative.sol:L320-336

**Description**:
In `_swapAndSendERC20Tokens()`, the UniswapRouter is approved for `amountInMax`:
```solidity
IZRC20(targetZRC20).approve(UniswapRouter, amountInMax);
```
The actual swap may consume only `amounts[0]` < `amountInMax`, leaving a residual approval of `amountInMax - amounts[0]` on the UniswapRouter for `targetZRC20`.

Additionally, the gateway is approved for exactly `targetAmount - amounts[0]` and `gasFee`:
```solidity
IZRC20(gasZRC20).approve(address(gateway), gasFee);
IZRC20(targetZRC20).approve(address(gateway), targetAmount - amounts[0]);
```

These approvals are not revoked after the withdraw call completes. While the gateway and UniswapRouter are trusted contracts, the residual approvals could theoretically be consumed by other calls in the same or subsequent transactions.

**Impact**:
- Minimal direct impact since UniswapRouter and gateway are trusted.
- Residual approvals accumulate over time, which is a minor hygiene concern.
- If the gateway or UniswapRouter addresses were changed to malicious addresses (via the admin setter functions) BEFORE revocation, the residual approvals could be exploited. But this requires a trusted admin acting maliciously.

### Postcondition Analysis
**Postconditions Created**: Residual token approvals to UniswapRouter and gateway.
**Postcondition Types**: STATE
**Who Benefits**: Only exploitable via admin malice (fully trusted actor).

---

## Sweep 9: Cross-Chain Message Encoding/Decoding — Data Integrity

### Analysis

The cross-chain message flow:
1. GatewaySend encodes: `bytes.concat(externalId, payload)` where payload is user-supplied
2. ZetaChain gateway delivers this as `message` to GatewayCrossChain.onCall()
3. GatewayCrossChain decodes: `message[0:32]` as externalId, `message[32:]` as swap message
4. The swap message is further decoded by `SwapDataHelperLib.decodeMessage()`

The output message (from ZetaChain to destination) is encoded by `buildOutputMessage()`:
```solidity
abi.encodePacked(externalId, bytes32(outputAmount), uint16(receiver.length), uint16(swapDataB.length), receiver, swapDataB)
```

And decoded by `decodePackedMessage()` in GatewaySend.onCall().

Key concern: The `decodePackedMessage()` function uses assembly to decode fixed-width fields. If the message is truncated or malformed, the assembly reads from out-of-bounds calldata, which in Solidity returns 0-padded data rather than reverting.

---

## Finding [EX-11]: GatewaySend.onCall() Does Not Validate Output Token Address from Cross-Chain Message

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✗(evidence clear)] [R5:✗(single entity)] [R6:✗(no role)] [R8:✓ — cross-chain message cached parameters] [R10:✓] [R11:✗(no external tokens)] [R14:✗(no aggregate variables)] [R15:✗(no flash-loan-accessible state)] [R16:✗(no oracle)]
**Severity**: Medium
**Location**: GatewaySend.sol:L341-386

**Description**:
In `GatewaySend.onCall()`, the `fromToken` and `toToken` are decoded from the cross-chain message without any validation:
```solidity
(fromToken, toToken, swapDataB) = decodePackedData(crossChainData);
```

These values are controlled by whoever constructs the message on ZetaChain (GatewayCrossChain). While the `onlyGateway` modifier ensures only the gateway calls this function, the message content originates from the user's original cross-chain request and flows through GatewayCrossChain's `buildOutputMessage()`.

The `fromToken` is used to determine whether to call `transferFrom` (L358-360), and `toToken` determines whether to send ETH or ERC20 (L369-373). If `toToken` is set to the `_ETH_ADDRESS_` sentinel value, the contract attempts `payable(evmWalletAddress).transfer(outputAmount)`, which sends ETH. If the contract has received ERC20 tokens but `toToken` says ETH, the ERC20 tokens remain in the contract.

Similarly, if `fromToken == toToken`, the swap is skipped (L363-364) and `outputAmount = amount`. But `amount` is decoded from the message (L130), not from the actual token balance received. If `amount` in the message differs from the actual tokens received, the contract transfers more or fewer tokens than it has.

**Impact**:
- Mismatched `fromToken`/`toToken` with actual received tokens can lead to tokens being stranded in the contract.
- If `fromToken == toToken` (swap skipped), the contract assumes it has `amount` tokens but the actual received balance may differ.
- If `toToken` is ETH but actual tokens are ERC20, the contract sends ETH (which it may not have) and the ERC20 tokens are stranded.

**Evidence**:
```solidity
// GatewaySend.sol L362-367
uint256 outputAmount;
if(fromToken == toToken) {
    outputAmount = amount;   // uses message-decoded amount, not actual balance
} else {
    outputAmount = _doMixSwap(swapData);
}
```

### Postcondition Analysis
**Postconditions Created**: Token accounting mismatch between message-encoded amounts and actual balances.
**Postcondition Types**: BALANCE, STATE
**Who Benefits**: Attacker who crafts a message with inflated amount values (requires controlling the ZetaChain-side message, which goes through GatewayCrossChain).

---

## Sweep 10: DODOApprove Separate from DODORouteProxy — Approval Proxy Risk

### Analysis

The protocol uses a DODO-standard two-contract approval pattern: tokens are approved to DODOApprove, and DODORouteProxy pulls through DODOApprove. Both addresses are admin-configurable via `setDODORouteProxy()` and `setDODOApprove()`.

If the admin sets `DODOApprove` to a malicious contract, that contract can pull any tokens that have been approved to it. Since the protocol approves `amount` to DODOApprove before each swap, a malicious DODOApprove could steal the approved tokens.

However, the owner is FULLY_TRUSTED, so this is by design.

More concerning: there is no validation that DODORouteProxy and DODOApprove are a matching pair. If they are set independently to different versions, the approval may not work correctly with the router.

---

## Chain Summary

| Finding ID | Severity | Verdict | Root Cause | Cross-Contract? | Chain Potential |
|-----------|----------|---------|------------|-----------------|----------------|
| EX-1 | Medium | CONFIRMED | fromTokenAmount mismatch with actual amount | No (within contract) | Could enable: token stranding |
| EX-2 | Critical | CONFIRMED | Public visibility on internal function | GatewayTransferNative → Gateway | Terminal: direct token theft |
| EX-3 | Medium | PARTIAL | Hardcoded init code hash | GatewayCrossChain/TransferNative → UniswapV2Factory | Could cause: all gas swaps fail |
| EX-4 | Medium | CONFIRMED | Global slippage for all swaps | GatewayCrossChain/TransferNative → UniswapV2 | Enables: MEV extraction |
| EX-5 | High | CONFIRMED | Attacker-controlled receiver in revertMessage | GatewayCrossChain ↔ Gateway revert flow | Enables: refund theft |
| EX-6 | Medium | CONFIRMED | Unchecked transfer return value | GatewaySend → ERC20 | Could cause: silent token loss |
| EX-7 | High | PARTIAL | User-controlled assetTo in DODO swap | All contracts → DODORouteProxy | Could enable: swap output theft |
| EX-8 | Medium | CONFIRMED | No minimum output after gas fee | GatewayCrossChain/TransferNative → IZRC20 | Enables: near-zero output |
| EX-9 | Low | CONFIRMED | transferFrom pattern mismatch with gateway | GatewaySend ↔ GatewayEVM | Could cause: broken inbound swaps |
| EX-10 | Low | CONFIRMED | Residual approvals not revoked | All contracts → UniswapRouter/Gateway | Hygiene issue |
| EX-11 | Medium | CONFIRMED | Unvalidated token addresses from message | GatewaySend ← cross-chain message | Could enable: token stranding |
