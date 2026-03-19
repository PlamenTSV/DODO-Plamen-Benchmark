# Token Flow & Economic Design Analysis — Breadth Agent #2

> Agent: Breadth Analysis Agent #2 — Token Flow Tracing + Economic Design
> Scope: GatewayCrossChain.sol, GatewaySend.sol, GatewayTransferNative.sol, all libraries and interfaces
> Date: 2026-03-19

---

## Finding [TF-1]: GatewayTransferNative.withdraw() is public, enabling anyone to drain contract-held ZRC20 tokens via the ZetaChain gateway

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6,7
**Rules Applied**: [R4:✗(evidence clear, no externals), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✓, R14:✗(no aggregate variables or settable constraints), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Critical
**Location**: GatewayTransferNative.sol:L286-L304

**Description**: The `withdraw()` function in GatewayTransferNative is declared `public` with **zero access control**. In contrast, the identical function in GatewayCrossChain is `internal` (L277). This allows any external caller to invoke `gateway.withdraw()` using any ZRC20 tokens held by the GatewayTransferNative contract.

The function signature is:
```solidity
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) public { // <-- PUBLIC, NO ACCESS CONTROL
    gateway.withdraw(
        sender,    // attacker-controlled destination
        amount,    // attacker-controlled amount
        outputToken, // attacker-controlled token
        RevertOptions({...})
    );
}
```

An attacker can call `withdraw()` directly with:
- `sender` = their own address (as bytes)
- `outputToken` = any ZRC20 held by the contract
- `amount` = the contract's full balance of that token
- `externalId` = any value

The `gateway.withdraw()` on ZetaChain burns ZRC20 tokens from the caller (GatewayTransferNative) and sends the corresponding native tokens to the `sender` address on the destination chain. The contract holds tokens in transit (between DODO swaps and gateway calls) and also holds tokens from pending refunds stored in `refundInfos`.

**Impact**: Complete drainage of all ZRC20 tokens held by the GatewayTransferNative contract. This includes:
1. Tokens in transit during cross-chain operations (race condition window)
2. Tokens stored for pending refunds (`refundInfos` mapping holds token addresses and amounts, but actual tokens sit in the contract balance)
3. Any tokens sent to the contract accidentally or via `receive()`/`fallback()`

Severity assessed at: ZetaChain-side contract holding cross-chain tokens in transit, pending refunds can accumulate substantial value. R10 worst-state: if multiple refunds accumulate before claim, total at risk can be significant.

**Evidence**: [CODE] — GatewayTransferNative.sol L286-304 (public, no modifier). Compare GatewayCrossChain.sol L277 (internal). The function directly calls `gateway.withdraw()` with all attacker-controlled parameters.

### Postcondition Analysis
**Postconditions Created**: [Attacker receives ZRC20 tokens on any destination chain]
**Postcondition Types**: [BALANCE, STATE]
**Who Benefits**: [Any external attacker — completely permissionless]

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Contract ZRC20 balance drained | BALANCE | Any finding requiring GatewayTransferNative to hold tokens |
| Pending refund tokens stolen | STATE | Users awaiting refund claims |

---

## Finding [TF-2]: GatewayTransferNative.withdrawToNativeChain allows theft of contract-held tokens when zrc20 == _ETH_ADDRESS_

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6,7
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✓, R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Critical
**Location**: GatewayTransferNative.sol:L530-L600

**Description**: When `zrc20 == _ETH_ADDRESS_`, the `transferFrom` at line 536 is conditionally skipped:

```solidity
function withdrawToNativeChain(
    address zrc20,
    uint256 amount,
    bytes calldata message
) external payable {
    if(zrc20 != _ETH_ADDRESS_) {
        require(IZRC20(zrc20).transferFrom(msg.sender, address(this), amount), "...");
    }
    // If zrc20 == _ETH_ADDRESS_, no token transfer occurs and no msg.value check!

    globalNonce++;
    bytes32 externalId = _calcExternalId(msg.sender);

    (DecodedMessage memory decoded, MixSwapParams memory params) = SwapDataHelperLib.decodeMessage(message);

    uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount); // tries to transfer zrc20 (_ETH_ADDRESS_) — will fail for _ETH_ADDRESS_
    amount -= platformFeesForTx;

    uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);
    // ...
```

However, there is a subtlety: `_handleFeeTransfer(zrc20, amount)` on line 551 calls `TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx)`. Since `zrc20 = _ETH_ADDRESS_` (0xEeee...eEEeE) is not a real ERC20 token, this low-level `.call` to the sentinel address will behave unpredictably — on ZetaChain if no contract exists at that address, the call may succeed with empty returndata (which passes TransferHelper's check `data.length == 0`), effectively making the fee transfer a no-op.

If the sentinel address call succeeds as a no-op, the flow continues to `_doMixSwap`. If `decoded.swapDataZ` is empty, `_doMixSwap` returns `amount` directly (L430-432). The `decoded.targetZRC20` from the message can point to a real ZRC20 token held by the contract.

If `swapData` is non-empty, `_doMixSwap` attempts to approve `_ETH_ADDRESS_` to DODOApprove and call DODO mixSwap. DODO mixSwap may or may not handle the _ETH_ADDRESS_ sentinel. If DODO treats it as native ETH, the attack vector shifts.

If `swapData` is empty AND `decoded.targetZRC20 == zrc20` (both _ETH_ADDRESS_), the flow would attempt the same token path in `onCall` (but this function is `withdrawToNativeChain`, not `onCall`), proceeding to the withdraw logic. The withdraw logic approves `decoded.targetZRC20` to the gateway and calls `gateway.withdraw`/`gateway.withdrawAndCall`.

The key attack path: If the `_handleFeeTransfer` call to the sentinel address fails, the entire transaction reverts, preventing the attack. **However**, if it succeeds as a no-op (which is chain-dependent), the attacker can exploit the bypass. On most EVM chains, a call to a non-contract address with value=0 succeeds. TransferHelper.safeTransfer does a `.call(abi.encodeWithSelector(0xa9059cbb, to, value))` — since _ETH_ADDRESS_ has no code, `success = true` and `data.length == 0`, passing the require check.

Given the sentinel address has no code on ZetaChain (it's used as a marker only), `safeTransfer` to it succeeds vacuously. This means the fee transfer is a no-op, and `amount` is not actually reduced by any real token movement. The remaining flow operates on the `amount` parameter value passed by the caller, using whatever ZRC20 tokens the contract already holds.

**Impact**: An attacker can call `withdrawToNativeChain(_ETH_ADDRESS_, <amount>, <message>)` with `msg.value = 0`. The function skips `transferFrom`, the fee transfer is a no-op against the sentinel address, and the flow processes `amount` worth of whatever target ZRC20 token the decoded message specifies — using the contract's existing balance. This allows theft of all ZRC20 tokens held by the contract.

Severity assessed at: Full contract token balance theft via permissionless function.

**Evidence**: [CODE] — GatewayTransferNative.sol L535-537 (skip transferFrom when _ETH_ADDRESS_), L551 (_handleFeeTransfer to sentinel address — no-op on non-contract address), TransferHelper.sol L12-16 (low-level call to address with no code returns success with empty data). RAG meta_buffer.md confirms this exact attack vector was previously identified.

### Postcondition Analysis
**Postconditions Created**: [Contract ZRC20 balance drained via cross-chain withdrawal without depositing tokens]
**Postcondition Types**: [BALANCE]
**Who Benefits**: [Any external attacker — permissionless function]

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Free withdrawal of contract-held ZRC20 | BALANCE | Enables drain of refund pool and in-transit tokens |

---

## Finding [TF-3]: GatewaySend.onCall forwards entire msg.value to DODO mixSwap even when fromToken is ERC20, enabling theft of accumulated ETH

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6,7
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Medium
**Location**: GatewaySend.sol:L195-L216, L341-L386

**Description**: In `GatewaySend.onCall()` (the destination-side receive function), when `fromToken != _ETH_ADDRESS_`:

```solidity
function onCall(
    MessageContext calldata /*context*/,
    bytes calldata message
) external payable onlyGateway returns (bytes4) {
    // ...
    if(!fromIsETH) {
        IERC20(fromToken).transferFrom(msg.sender, address(this), amount); // L359
    }

    uint256 outputAmount;
    if(fromToken == toToken) {
        outputAmount = amount;
    } else {
        outputAmount = _doMixSwap(swapData); // L366
    }
    // ...
}
```

The `_doMixSwap` function forwards `msg.value` to the DODO RouteProxy:
```solidity
function _doMixSwap(bytes calldata swapData) internal returns (uint256) {
    // ...
    return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}( // L202
        // ...
    );
}
```

When the gateway calls `onCall` with ETH attached (`msg.value > 0`) but `fromToken` is an ERC20 (not ETH), the ERC20 is `transferFrom`'d AND `msg.value` is forwarded to DODO. If the DODO swap parameters are crafted to exploit this ETH, the cross-chain message originator can extract it.

Additionally, the GatewaySend contract has `receive()` and `fallback()` payable functions, so ETH can accumulate in the contract. Any accumulated ETH is sent along with every `_doMixSwap` call regardless of whether the current operation involves ETH.

**Impact**: ETH accumulated in the GatewaySend contract (from reverts, direct sends, or the gateway forwarding ETH with messages) can be siphoned by crafting a cross-chain message where `fromToken` is ERC20 but the DODO swap parameters leverage the forwarded `msg.value`. The impact depends on how much ETH accumulates and DODO's handling of unexpected `msg.value`.

Severity assessed at: Requires ETH to accumulate in the contract and requires the gateway to send ETH with the onCall. Conditional fund loss.

**Evidence**: [CODE] — GatewaySend.sol L202 (`{value: msg.value}` forwarded unconditionally to DODO), L358-359 (ERC20 transferFrom path), L406-408 (receive/fallback accept ETH).

### Postcondition Analysis
**Postconditions Created**: [Accumulated ETH in GatewaySend forwarded to DODO swap controlled by cross-chain message]
**Postcondition Types**: [BALANCE]
**Who Benefits**: [Cross-chain message originator who controls DODO swap params]

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| ETH drain from GatewaySend | BALANCE | Cross-chain message originator |

---

## Finding [TF-4]: GatewaySend.depositAndCall (no-swap variant) forwards msg.value instead of amount for ETH deposits, allowing excess ETH to be sent cross-chain

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Medium
**Location**: GatewaySend.sol:L287-L339

**Description**: In the 5-parameter (no-swap) `depositAndCall` overload:

```solidity
function depositAndCall(
    address targetContract,
    uint256 amount,
    address asset,
    uint32 dstChainId,
    bytes calldata payload
) public payable {
    // ...
    if (isETH) {
        require(msg.value >= amount, "INSUFFICIENT AMOUNT: ETH NOT ENOUGH");
        _handleETHDeposit(
            targetContract,
            msg.value,     // <-- BUG: sends msg.value, not amount
            message,
            revertOptions
        );
    } else {
        // ...
    }

    emit EddyCrossChainSend(
        externalId,
        dstChainId,
        asset,
        asset,
        amount,     // event logs 'amount'
        amount,     // event logs 'amount' as outputAmount
        msg.sender,
        message
    );
}
```

The `require(msg.value >= amount)` allows `msg.value > amount`. When `msg.value > amount`, the entire `msg.value` is deposited cross-chain via `_handleETHDeposit`, but the event emits `amount` as both input and output. This creates two issues:

1. **Excess ETH forwarded**: If user sends `msg.value = 2 ETH` with `amount = 1 ETH`, the full 2 ETH is sent cross-chain but the event only reports 1 ETH. The excess 1 ETH is irretrievable unless the destination logic accounts for it.

2. **Event accounting mismatch**: Off-chain systems tracking via events will see `amount` but the actual cross-chain deposit is `msg.value`. This breaks accounting.

Compare with the 7-parameter (with-swap) overload at L218-285 which uses `outputAmount` (from DODO swap) correctly for the deposit.

**Impact**: Users who send excess ETH (msg.value > amount) will have the excess amount forwarded cross-chain. The event accounting will be incorrect, potentially confusing off-chain systems. In the worst case, the excess ETH is sent to the cross-chain destination but the cross-chain message only specifies `amount`, so the excess may be trapped in the destination contract or processed incorrectly.

Severity assessed at: Requires user error or unexpected msg.value > amount. Fund loss is conditional on destination handling. Event mismatch affects off-chain tracking.

**Evidence**: [CODE] — GatewaySend.sol L307-314 (`require(msg.value >= amount)` then `_handleETHDeposit(targetContract, msg.value, ...)` — uses msg.value, not amount). Compare L258-264 (7-param overload correctly uses `outputAmount`). Event at L329-338 emits `amount`, not `msg.value`.

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Excess ETH sent cross-chain, trapped at destination | BALANCE | User self-harm (refundable via revert if destination fails) |
| Event accounting mismatch | STATE | Off-chain monitoring systems |

---

## Finding [TF-5]: feePercent has no upper bound validation — owner can set to values >= 1000 causing fee to consume entire user amount or cause underflow revert

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role — owner is FULLY_TRUSTED), R8:✗(single-step), R10:✓, R14:✓, R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L142-L145, GatewayTransferNative.sol:L143-L146, GatewayCrossChain.sol:L297-L300, GatewayTransferNative.sol:L341-L347

**Description**: The `setFeePercent` function accepts any `uint256` value with no bounds check:

```solidity
function setFeePercent(uint256 _feePercent) external onlyOwner {
    feePercent = _feePercent;
    emit FeePercentUpdated(_feePercent);
}
```

The fee formula is `platformFeesForTx = (amount * feePercent) / 1000`:
- `feePercent = 1000` → fee = 100% of amount → remaining = 0 → downstream swap/transfer with 0 amount
- `feePercent > 1000` → fee > amount → `amount -= platformFeesForTx` underflows (reverts in Solidity ^0.8)
- `feePercent` set very high but below 1000 (e.g., 999) → 99.9% fee → near-total extraction

Since Owner is FULLY_TRUSTED, this is a design quality issue rather than an exploitable vulnerability. However, it creates a risk of accidental misconfiguration (e.g., setting feePercent to 50 thinking it's 5%, but it's actually 50/1000 = 5%). The denominator is 1000 (not basis points of 10000), which is non-standard and error-prone.

R14 applied: `feePercent` is an independently-settable limit with no constraint coherence check against the downstream requirement that `amount - fee > 0`.

**Impact**:
- At `feePercent >= 1000`: All cross-chain operations through GatewayCrossChain and GatewayTransferNative revert (DoS)
- At `feePercent` near 1000: Users receive near-zero output after fee deduction
- Accidental misconfiguration is likely given the non-standard 1000 denominator

Severity adjusted — Owner is FULLY_TRUSTED, so intentional malicious setter is outside threat model. Residual risk is accidental misconfiguration causing DoS or excessive fees.

**Evidence**: [CODE] — GatewayCrossChain.sol L142-145 (no validation), L298 (`(amount * feePercent) / 1000`), L462 (`amount -= platformFeesForTx` — underflows if fee > amount).

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| DoS on all fee-charging operations | STATE | Owner misconfiguration |
| Excessive fee extraction | BALANCE | Owner misconfiguration |

---

## Finding [TF-6]: _doMixSwap in GatewayCrossChain/GatewayTransferNative passes user-controlled amount to approve but uses params.fromTokenAmount from decoded message for the actual DODO swap — amount mismatch

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: High
**Location**: GatewayCrossChain.sol:L337-L361, GatewayTransferNative.sol:L425-L449

**Description**: In the `_doMixSwap` function of GatewayCrossChain and GatewayTransferNative:

```solidity
function _doMixSwap(
    bytes memory swapData,
    uint256 amount,          // actual amount of tokens held by contract (post-fee)
    MixSwapParams memory params  // decoded from user-controlled cross-chain message
) internal returns (uint256 outputAmount) {
    if (swapData.length == 0) {
        return amount;
    }

    IZRC20(params.fromToken).approve(DODOApprove, amount);  // approves 'amount'
    return IDODORouteProxy(DODORouteProxy).mixSwap(
        params.fromToken,
        params.toToken,
        params.fromTokenAmount,  // <-- uses params.fromTokenAmount, NOT 'amount'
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

The `amount` parameter (actual post-fee token amount) is used for the `approve` call, but `params.fromTokenAmount` (from the user-controlled cross-chain message) is passed to `mixSwap`. These two values can differ:

1. **If `params.fromTokenAmount > amount`**: DODO tries to pull more tokens than approved, causing the swap to revert. This is a DoS vector — a malformed message prevents processing.

2. **If `params.fromTokenAmount < amount`**: DODO only swaps a portion of the tokens. The remaining tokens (`amount - params.fromTokenAmount`) stay in the contract, approved to DODOApprove but unused. These tokens are effectively stuck or can be swept by the owner via `superWithdraw`, but the user's cross-chain output is less than expected.

3. **If `params.fromTokenAmount` specifies a DIFFERENT token than what the contract actually received**: The `params.fromToken` could be a different token than `zrc20` (the token the gateway delivered). The approve is on `params.fromToken`, not `zrc20`. If `params.fromToken != zrc20`, the approve is on a token the contract may not hold, and the swap will pull tokens from a different approval — potentially draining residual approvals.

The call in `onCall` is:
```solidity
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);
```
Where `amount` is the actual received amount minus fees, but `params` (including `fromToken` and `fromTokenAmount`) is entirely from the user's cross-chain message.

**Impact**:
- **Token stranding**: If `params.fromTokenAmount < amount`, the difference in tokens remains in the contract permanently (unless swept by owner). Users lose these funds.
- **Swap revert / DoS**: If `params.fromTokenAmount > amount`, the DODO swap reverts. However, this triggers the ZetaChain revert mechanism, so funds should be recoverable via `onRevert`/`claimRefund`.
- **Token type mismatch**: If `params.fromToken != zrc20`, the approve targets the wrong token. If the contract holds residual balances of `params.fromToken` from prior operations, those could be consumed by DODO.

Severity assessed at: Token stranding affects every cross-chain swap where `params.fromTokenAmount` doesn't exactly match `amount` (post-fee). The mismatch is inherent because the fee is deducted on-chain but `fromTokenAmount` was set by the user pre-fee. Unless the user precisely accounts for the fee in their encoded `fromTokenAmount`, tokens will be stranded.

**Evidence**: [CODE] — GatewayCrossChain.sol L346 (approve `amount`), L347-360 (mixSwap uses `params.fromTokenAmount`). The `amount` parameter at L465 (`amount -= platformFeesForTx`) is the post-fee amount, while `params.fromTokenAmount` from the message was encoded BEFORE the fee was known on-chain.

### Postcondition Analysis
**Postconditions Created**: [Tokens stranded in contract when fromTokenAmount != post-fee amount]
**Postcondition Types**: [BALANCE]
**Who Benefits**: [Protocol (owner can sweep stranded tokens) at user's expense]

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Residual tokens stranded in contract | BALANCE | Owner can sweep via superWithdraw |
| Wrong-token approval residual | STATE | Future operations or DODOApprove could exploit |

---

## Finding [TF-7]: GatewaySend.onCall uses unsafe .transfer() for ETH delivery, which will fail for smart contract recipients

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Medium
**Location**: GatewaySend.sol:L370

**Description**: In `GatewaySend.onCall()`, when the output token is ETH:

```solidity
if(toIsETH) {
    payable(evmWalletAddress).transfer(outputAmount); // L370
} else {
    IERC20(toToken).transfer(evmWalletAddress, outputAmount); // L372
}
```

Solidity's `.transfer()` forwards only 2300 gas, which is insufficient for smart contract recipients that have receive functions with any logic beyond basic event emission. This is a well-known anti-pattern.

In a cross-chain DEX context, the recipient (`evmWalletAddress`) is derived from a cross-chain message. If the recipient is a multisig wallet (like Gnosis Safe), a smart contract wallet, or any contract with non-trivial receive logic, the `.transfer()` will revert. Since this is the destination-side delivery, a revert here means the cross-chain transaction fails at the final step, triggering the revert mechanism — the user's funds go through the ZetaChain revert/refund flow.

**Impact**: Cross-chain swaps targeting smart contract wallets (multisig, smart contract wallets, protocol contracts) will fail at the ETH delivery step on the destination chain. The user's funds are not permanently lost (they can be recovered via the revert mechanism), but the cross-chain operation fails, and the user must wait for the revert + refund process, losing time and gas fees.

Severity assessed at: Affects a significant class of recipients (smart contract wallets). Impact is operational failure + delayed recovery, not permanent fund loss. However, gas fees spent across chains are lost.

**Evidence**: [CODE] — GatewaySend.sol L370 (`.transfer(outputAmount)` — 2300 gas limit). Compare L24-27 of TransferHelper.sol which uses `.call{value:value}(new bytes(0))` — the safer pattern is already available in the codebase but not used here.

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Cross-chain ETH delivery fails for contract recipients | STATE | Users sending to multisig/smart wallets |

---

## Finding [TF-8]: GatewaySend.onCall uses unchecked ERC20.transfer() for token delivery — return value not verified

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Medium
**Location**: GatewaySend.sol:L372

**Description**: In `GatewaySend.onCall()`, the ERC20 token delivery to the recipient uses the raw `IERC20.transfer()` without checking the return value:

```solidity
} else {
    IERC20(toToken).transfer(evmWalletAddress, outputAmount); // L372 — return value not checked
}
```

Some ERC20 tokens (e.g., USDT on Ethereum) do not return a `bool` from their `transfer()` function. For such tokens, the `IERC20.transfer()` call will revert because the Solidity ABI decoder expects a return value. This means cross-chain swaps to certain widely-used tokens (USDT being the primary example) on the destination EVM chain will always fail.

Compare: The `_handleERC20Deposit` function at L184 uses `IERC20(asset).approve()` (which has the same issue for non-standard tokens), and `transferFrom` at L239 checks the return value. The TransferHelper library in the codebase uses low-level `.call()` which correctly handles non-standard tokens, but it's not used in `onCall`.

Note: ZetaChain documentation states only tokens in the ZRC20 supported asset list are used. If all destination-chain tokens are standard ERC20 implementations, this is mitigated. However, USDT on Ethereum is in the supported asset list and does not return bool from transfer().

**Impact**: Cross-chain swaps to non-standard ERC20 tokens (notably USDT on Ethereum) will revert on the destination chain's `onCall`, requiring the revert/refund mechanism. Users lose gas fees and experience delays.

Severity assessed at: Affects a specific but important class of tokens (USDT). Impact is same as TF-7 — operational failure + delayed recovery.

**Evidence**: [CODE] — GatewaySend.sol L372 (`IERC20(toToken).transfer(...)` — unchecked return value). TransferHelper.sol L12-16 (uses low-level .call, handles non-standard tokens correctly — available but not used).

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Non-standard ERC20 delivery fails | STATE | Users targeting USDT or similar tokens |

---

## Finding [TF-9]: Refund token accounting mismatch — claimRefund sends refundInfo.amount but contract may not hold sufficient tokens

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3,4,5,6 | ?7(uncertain — depends on ZetaChain gateway behavior)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R14:✓, R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: High
**Location**: GatewayCrossChain.sol:L517-L590, GatewayTransferNative.sol:L607-L680

**Description**: The `onRevert` and `onAbort` handlers store refund information with `context.amount` and `context.asset`:

```solidity
RefundInfo memory refundInfo = RefundInfo({
    externalId: externalId,
    token: context.asset,
    amount: context.amount,
    walletAddress: walletAddress
});
refundInfos[externalId] = refundInfo;
```

The `claimRefund` function then transfers `refundInfo.amount` of `refundInfo.token` to the receiver:
```solidity
TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount);
```

The critical assumption is that the contract actually holds `refundInfo.amount` of `refundInfo.token` at the time `claimRefund` is called. The `context.amount` and `context.asset` are provided by the ZetaChain gateway during the revert/abort callback. The question is: does the gateway also transfer these tokens to the contract before/during the `onRevert`/`onAbort` callback?

If the ZetaChain gateway does NOT transfer tokens alongside the revert callback (i.e., `context.amount` is informational but the tokens are elsewhere), then `claimRefund` will fail or drain other users' tokens.

If multiple refunds accumulate and TF-1 (public `withdraw`) is exploited to drain the contract, all pending refunds become unclaimable.

R8 applied: Multi-step operation — onRevert stores state, claimRefund executes later. The token balance is external state that can change between steps.
R14 applied: No aggregate tracking of total pending refund amounts vs actual contract balance. Multiple refunds for the same token could exceed the contract's balance.

**Impact**: If the gateway does not transfer tokens alongside onRevert/onAbort, all claimRefund operations fail — users lose their refunded tokens permanently. Even if the gateway does transfer tokens, concurrent draining (via TF-1 or TF-2) can make refunds unclaimable. There is no invariant check that `sum(refundInfos[*].amount for token T) <= balanceOf(T)`.

**Evidence**: [CODE] — GatewayCrossChain.sol L533-547 (onRevert stores amount), L571-590 (claimRefund transfers stored amount). No balance check against actual holdings. [EXT-UNV] — ZetaChain gateway revert token handling is external and unverified in code.

### Precondition Analysis
**Missing Precondition**: [Verification that ZetaChain gateway transfers tokens alongside onRevert/onAbort callbacks]
**Precondition Type**: EXTERNAL
**Why This Blocks**: [If gateway transfers tokens, the contract holds them. If not, the stored amount is a phantom balance]

### Postcondition Analysis
**Postconditions Created**: [Refund entries exist in mapping but may not be backed by actual token holdings]
**Postcondition Types**: [STATE, BALANCE]
**Who Benefits**: [TF-1 attacker can drain tokens, making refunds unclaimable]

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Unbacked refund promises | BALANCE | Anyone exploiting TF-1 can make refunds fail |
| No total-refund-pending tracking | STATE | Multi-refund accumulation risk |

---

## Finding [TF-10]: GatewaySend lacks fee mechanism creating economic asymmetry — cross-chain swaps via GatewaySend bypass all platform fees

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✗(single fixed state), R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓, R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Low
**Location**: GatewaySend.sol (entire contract)

**Description**: GatewaySend has no `feePercent` state variable, no `_handleFeeTransfer` function, and no fee deduction logic. All other gateway contracts (GatewayCrossChain and GatewayTransferNative) charge fees via `_handleFeeTransfer`.

This means:
1. Users initiating swaps via `GatewaySend.depositAndCall()` on source EVM chains pay ZERO platform fees at the source
2. Fees are only charged when the cross-chain message arrives at GatewayCrossChain on ZetaChain
3. However, for the return path (ZetaChain → EVM via `GatewaySend.onCall()`), there is also no fee — the destination-side delivery is completely fee-free

Design_context.md confirms: "GatewaySend does NOT charge fees (no feePercent or fee logic)".

R13 applied: This appears to be "by design" per the trust model. However, it creates an economic asymmetry where the protocol earns fees only on the ZetaChain leg, not on the EVM source or destination legs. This may be intentional (fees charged centrally on ZetaChain) but could also be an oversight where the destination-side operations (DODO swaps on destination chain) are performed without compensation.

**Impact**: Revenue leakage — DODO swaps performed in `GatewaySend.onCall()` on the destination EVM chain consume gas and routing resources but generate no platform fee. If the protocol intends to be compensated for swap execution, this is a design gap. The economic model only captures fees on the ZetaChain leg.

**Evidence**: [CODE] — GatewaySend.sol has no `feePercent`, no `_handleFeeTransfer`, no fee logic anywhere. Compare GatewayCrossChain.sol L297-300 and GatewayTransferNative.sol L341-347.

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| No fee on EVM-side operations | STATE | All users using EVM chain as destination |

---

## Finding [TF-11]: slippage parameter has no setter in GatewayCrossChain and GatewayTransferNative — immutable after initialization, requires upgrade to change

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✗(single fixed state), R14:✓, R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Low
**Location**: GatewayCrossChain.sol (no setSlippage function), GatewayTransferNative.sol (no setSlippage function)

**Description**: The `slippage` state variable is set only in `initialize()` and has no setter function in either GatewayCrossChain or GatewayTransferNative. This means once deployed, the slippage tolerance for Uniswap V2 gas token swaps is permanently fixed.

The slippage value directly affects `_swapAndSendERC20Tokens`:
```solidity
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
```

If market conditions change (higher volatility, lower liquidity), the slippage tolerance may become insufficient, causing gas token swaps to revert consistently. Alternatively, if set too high initially, it allows excessive sandwich attack extraction.

R14 applied: `slippage` is an independently-settable parameter (but only at init), and there is no coherence check that it's within a reasonable range (0-1000). Combined with the missing setter, the protocol must perform an expensive UUPS upgrade to change a single parameter.

**Impact**: If slippage is set incorrectly at initialization, all cross-chain withdrawals where `targetZRC20 != gasZRC20` will either (a) consistently revert due to too-low slippage, or (b) be vulnerable to sandwich attacks due to too-high slippage. Changing the slippage requires a contract upgrade, which is a heavyweight operation for a simple parameter change.

**Evidence**: [CODE] — GatewayCrossChain.sol has no `setSlippage` function (grep confirms). Initialize sets `slippage = _slippage` at L124. Used at L315 in `_swapAndSendERC20Tokens`. Same in GatewayTransferNative.sol L126 (init) and L319 (usage), no setter.

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Frozen slippage parameter | STATE | All users affected by gas token swaps |

---

## Finding [TF-12]: GatewayCrossChain lacks gasLimit setter — gasLimit is immutable after initialization, inconsistent with GatewaySend and GatewayTransferNative

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✗(single fixed state), R14:✓, R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Low
**Location**: GatewayCrossChain.sol (no setGasLimit function)

**Description**: GatewayCrossChain has no `setGasLimit()` function, unlike both GatewaySend (L96-98) and GatewayTransferNative (L148-150) which have setters.

The `gasLimit` is used in:
- `withdrawAndCall()` at L257-259 (CallOptions and RevertOptions)
- `withdraw()` at L293 (RevertOptions)
- `_handleEvmOrSolanaWithdraw()` at L385 (`withdrawGasFeeWithGasLimit(gasLimit)`)

If the gasLimit needs adjustment (e.g., destination chain gas costs change, or the gateway's gas requirements change), GatewayCrossChain requires a full UUPS upgrade while the other two contracts can update via a simple setter call.

R14 applied: Cross-contract inconsistency in parameter mutability.

**Impact**: Operational inflexibility — GatewayCrossChain cannot adapt its gas limit to changing conditions without a contract upgrade. If gas costs increase on destination chains, cross-chain operations may fail with insufficient gas, and the fix requires a slow upgrade process.

**Evidence**: [CODE] — GatewayCrossChain.sol has no `setGasLimit`. GatewaySend.sol L96-98 has setter. GatewayTransferNative.sol L148-150 has setter. GatewayCrossChain.sol L125 sets gasLimit only in initialize.

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Frozen gasLimit on GatewayCrossChain | STATE | All cross-chain operations through this contract |

---

## Finding [TF-13]: GatewaySend has no setDODOApprove function — DODOApprove address is immutable after initialization

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✗(single fixed state), R14:✓, R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Low
**Location**: GatewaySend.sol (no setDODOApprove function)

**Description**: GatewaySend sets `DODOApprove` in `initialize()` at L78 but has no setter function. Both GatewayCrossChain (L137-139) and GatewayTransferNative (L138-141) have `setDODOApprove()`.

If DODO updates their approval proxy contract, GatewaySend cannot be updated without a full UUPS upgrade. Token approvals in `_doMixSwap` (L199) target this immutable address.

R14 applied: Cross-contract inconsistency in parameter mutability.

**Impact**: If DODO's approval proxy changes, GatewaySend's DODO swaps will fail. Requires contract upgrade to fix.

**Evidence**: [CODE] — GatewaySend.sol has no `setDODOApprove` function. L78 sets it in initialize. L199 uses it in _doMixSwap. Compare GatewayCrossChain.sol L137-139 (has setter).

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Frozen DODOApprove on GatewaySend | STATE | All swap operations through GatewaySend |

---

## Finding [TF-14]: GatewayTransferNative._doMixSwap forwards msg.value to DODO mixSwap on ZetaChain ZEVM — unintended native token forwarding

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3,4,5,6 | ?7(uncertain — depends on DODO mixSwap handling of ETH on ZetaChain)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Medium
**Location**: GatewayTransferNative.sol:L425-L449

**Description**: GatewayTransferNative's `_doMixSwap` forwards `msg.value` to DODO:

```solidity
function _doMixSwap(
    bytes memory swapData,
    uint256 amount,
    MixSwapParams memory params
) internal returns (uint256 outputAmount) {
    if (swapData.length == 0) {
        return amount;
    }

    IZRC20(params.fromToken).approve(DODOApprove, amount);
    return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}( // forwards msg.value
        // ...
    );
}
```

This function is called from both:
1. `onCall()` (L395) — called by the gateway, msg.value depends on gateway behavior
2. `withdrawToNativeChain()` (L555) — called by users directly with `payable`

In `withdrawToNativeChain`, the user can send ETH via `msg.value`, and when `zrc20 != _ETH_ADDRESS_`, the function pulls ZRC20 tokens via `transferFrom` BUT also forwards any `msg.value` to the DODO swap. If the DODO swap doesn't expect native ETH (because the swap is between ZRC20 tokens on ZetaChain), the forwarded ETH may be:
- Consumed by DODO (incorrect behavior — user pays twice)
- Ignored by DODO (ETH stuck in DODO contract)
- Returned by DODO (no issue)

The behavior is uncertain and depends on DODO's implementation.

R4 applied: DODO's handling of unexpected msg.value is external and unverified.

**Impact**: Users calling `withdrawToNativeChain` with excess `msg.value` while using ZRC20 input may lose the native ETH/ZETA. If DODO's mixSwap absorbs the ETH, it is transferred to DODO with no mechanism for recovery.

**Evidence**: [CODE] — GatewayTransferNative.sol L435 (`{value: msg.value}` in _doMixSwap). L534 (`withdrawToNativeChain` is `payable`). When `zrc20 != _ETH_ADDRESS_`, tokens are pulled via transferFrom but msg.value is still forwarded.

### Precondition Analysis
**Missing Precondition**: [DODO mixSwap handling of unexpected msg.value when swap is ZRC20-to-ZRC20]
**Precondition Type**: EXTERNAL
**Why This Blocks**: [If DODO ignores/returns msg.value, no issue. If DODO consumes it, user loses ETH]

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Native ETH forwarded to DODO during ZRC20 swap | BALANCE | Users sending msg.value with ZRC20 withdrawals |

---

## Finding [TF-15]: _swapAndSendERC20Tokens uses require(targetAmount - amountInMax > 0) which uses the QUOTE-BASED amountInMax rather than the ACTUAL swap cost — can revert even when the swap succeeded within bounds

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L309-L335, GatewayTransferNative.sol:L306-L339

**Description**: In `_swapAndSendERC20Tokens`:

```solidity
uint[] memory amountsQuote = UniswapV2Library.getAmountsIn(
    UniswapFactory, gasFee, getPathForTokens(targetZRC20, gasZRC20)
);

uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000; // L315
// ...

uint[] memory amounts = IUniswapV2Router01(UniswapRouter)
    .swapTokensForExactTokens(
        gasFee, amountInMax, getPathForTokens(targetZRC20, gasZRC20),
        address(this), block.timestamp + MAX_DEADLINE
    );

require(IZRC20(gasZRC20).balanceOf(address(this)) >= gasFee, "...");
require(targetAmount - amountInMax > 0, "INSUFFICIENT_AMOUNT_FOR_WITHDRAW"); // L329
```

The check at L329 compares `targetAmount` against `amountInMax` (the worst-case quote + slippage), not against `amounts[0]` (the actual amount spent). If `amountInMax` happens to be >= `targetAmount` due to volatile pool conditions or high slippage settings, the check fails even if the actual swap cost `amounts[0]` was much lower and the operation would have succeeded.

Then at L336: `IZRC20(targetZRC20).approve(address(gateway), targetAmount - amounts[0])` — this uses the correct `amounts[0]`. And at L338: `amountsOut = targetAmount - amounts[0]` — also correct.

So the check at L329 is overly conservative — it uses the worst-case `amountInMax` instead of the actual cost, causing unnecessary reverts in volatile markets.

**Impact**: Cross-chain withdrawals revert unnecessarily when pool conditions are volatile. Even though the actual Uniswap swap succeeds within the slippage tolerance, the require check using the pre-swap worst-case estimate causes the entire operation to fail. Users must wait for the revert/refund mechanism.

**Evidence**: [CODE] — GatewayCrossChain.sol L329 (`require(targetAmount - amountInMax > 0)` — should be `targetAmount - amounts[0] > 0` which is what's actually used at L334-338). The same issue exists in GatewayTransferNative.sol L333.

### Chain Summary
| Postcondition | Type | Available To |
|--------------|------|-------------|
| Unnecessary revert on volatile gas token swaps | STATE | All cross-chain operations with gas token swap |

---

## Summary

| Finding | Severity | Location | Key Issue |
|---------|----------|----------|-----------|
| TF-1 | Critical | GatewayTransferNative.sol:L286-304 | Public withdraw() allows anyone to drain contract tokens |
| TF-2 | Critical | GatewayTransferNative.sol:L530-600 | _ETH_ADDRESS_ bypass in withdrawToNativeChain steals contract tokens |
| TF-3 | Medium | GatewaySend.sol:L195-216, L341-386 | msg.value forwarded to DODO regardless of token type |
| TF-4 | Medium | GatewaySend.sol:L287-339 | msg.value vs amount mismatch in no-swap depositAndCall |
| TF-5 | Low | GatewayCrossChain.sol:L142-145, GatewayTransferNative.sol:L143-146 | feePercent unbounded — owner can set 100%+ |
| TF-6 | High | GatewayCrossChain.sol:L337-361, GatewayTransferNative.sol:L425-449 | amount/fromTokenAmount mismatch in _doMixSwap |
| TF-7 | Medium | GatewaySend.sol:L370 | .transfer() for ETH fails for smart contract recipients |
| TF-8 | Medium | GatewaySend.sol:L372 | Unchecked ERC20.transfer() return value |
| TF-9 | High | GatewayCrossChain.sol:L517-590, GatewayTransferNative.sol:L607-680 | Refund accounting not backed by actual token balance |
| TF-10 | Low | GatewaySend.sol | No fee mechanism — economic asymmetry |
| TF-11 | Low | GatewayCrossChain.sol, GatewayTransferNative.sol | slippage immutable after init |
| TF-12 | Low | GatewayCrossChain.sol | gasLimit immutable after init (no setter) |
| TF-13 | Low | GatewaySend.sol | DODOApprove immutable after init (no setter) |
| TF-14 | Medium | GatewayTransferNative.sol:L425-449 | msg.value forwarded to DODO during ZRC20 swap |
| TF-15 | Low | GatewayCrossChain.sol:L329, GatewayTransferNative.sol:L333 | Overly conservative require check using worst-case quote |
