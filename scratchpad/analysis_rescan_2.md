# Breadth Re-Scan Agent #2 — Second Pass Findings

> Scope: GatewayTransferNative.sol, UniswapV2Library.sol, TransferHelper.sol, SwapDataHelperLib.sol, GatewaySend.sol, GatewayCrossChain.sol (for comparison)
> Focus: gaps between first-pass agents — asymmetries, encoding mismatches, event data correctness
> Exclusion list applied: all 36 findings from findings_inventory.md

---

## Finding [RS2-1]: Destination-Chain DODO Swap Always Fails — Double-Decoded Token Address Offset in GatewaySend.onCall

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✓6,7
**Rules Applied**: [R4:✓, R5:✓, R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens outside main flow), R13:✗(not design-related), R14:✗(no aggregate variables)]
**Severity**: High
**Location**: GatewaySend.sol:L114-158 (decodePackedMessage / decodePackedData), GatewaySend.sol:L195-216 (_doMixSwap), GatewaySend.sol:L341-386 (onCall:L366), SwapDataHelperLib.sol:L40-53 (buildOutputMessage)

**Description**:
A structural mismatch between how the destination-chain swap data is packed (by `buildOutputMessage`) and how it is decoded (by `decodePackedMessage` → `decodePackedData` → `_doMixSwap`) causes the DODO swap in `GatewaySend.onCall` to always receive corrupted token addresses whenever the destination chain requires a token swap (`fromToken != toToken`).

**Encoding side** — `SwapDataHelperLib.buildOutputMessage` (SwapDataHelperLib.sol:L40-53):
```solidity
return abi.encodePacked(
    externalId,            // bytes32 (32 bytes)
    bytes32(outputAmount), // uint256 (32 bytes)
    uint16(receiver.length),
    uint16(swapDataB.length),
    receiver,
    swapDataB              // ← full compressed MixSwapParams: [fromToken(20)|toToken(20)|fromTokenAmount(32)|...]
);
```

`swapDataB` is the **complete** compressed `MixSwapParams` for the destination chain, starting with `fromToken` at offset 0.

**Decoding side** — `GatewaySend.decodePackedMessage` + `decodePackedData` (GatewaySend.sol:L114-158):
```solidity
// decodePackedData extracts the first two token addresses from swapDataB:
assembly {
    tokenA := shr(96, calldataload(data.offset))        // bytes 0-19  = fromToken ✓
    tokenB := shr(96, calldataload(add(data.offset, 20))) // bytes 20-39 = toToken  ✓
}
// Then returns the REMAINDER:
swapDataB = data[40:]; // bytes 40 onward = fromTokenAmount, expReturnAmount, ... (no token addresses)
```

**Swap execution** — `GatewaySend.onCall:L366` and `_doMixSwap` (GatewaySend.sol:L195-216):
```solidity
outputAmount = _doMixSwap(swapData); // swapData = crossChainData[40:] — starts at fromTokenAmount
```

Inside `_doMixSwap`, `decodeCompressedMixSwapParams(swapData)` is called. This decoder **always reads fromToken from offset 0** of its input:
```solidity
assembly {
    fromToken := shr(96, calldataload(add(data.offset, offset)))  // offset=0 → reads bytes 40-59 of original swapDataB
    offset := add(offset, 20)
    toToken := shr(96, calldataload(add(data.offset, offset)))    // reads bytes 60-79 of original swapDataB
    ...
}
```

Bytes 40-59 of the original `swapDataB` are the **first 20 bytes of `fromTokenAmount`** (a uint256), not a token address. The result:
- `params.fromToken` = `address(fromTokenAmount[0:20])` — garbage value
- `params.toToken` = `address(fromTokenAmount[20:32] ++ expReturnAmount[0:8])` — garbage value

The approval and DODO call then use these garbage addresses:
```solidity
if(params.fromToken != _ETH_ADDRESS_) {
    IERC20(params.fromToken).approve(DODOApprove, params.fromTokenAmount); // approves random address
}
return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(
    params.fromToken, // ← garbage
    params.toToken,   // ← garbage
    ...
);
```

The `mixSwap` call will revert (wrong token addresses, no approved balance at the random address, or DODO validation rejection). This means **every cross-chain swap that requires a destination-chain token conversion fails**.

The correct `fromToken` and `toToken` were already extracted by `decodePackedData` into local variables, but these are NOT forwarded to `_doMixSwap`. Instead, `_doMixSwap` re-decodes them from a slice that no longer contains them.

**Impact**:
1. Any cross-chain swap flow (Chain A → ZetaChain → Chain B) where `fromToken != toToken` on Chain B will **always revert** at the `GatewaySend.onCall` step. This covers the primary product use case of cross-chain token swaps.
2. After the `onCall` revert, the ZetaChain gateway triggers the revert flow back to GatewayCrossChain/GatewayTransferNative, which stores the refund in `refundInfos`. Users receive their tokens back via the refund path, but the intended swap never completes.
3. Destination-chain swap functionality is entirely non-functional for all token pairs where source-chain and destination-chain tokens differ.

**Evidence**:
```
buildOutputMessage output layout (SwapDataHelperLib.sol:L46-53):
  [0:32]    externalId
  [32:64]   outputAmount (as bytes32)
  [64:66]   receiver.length
  [66:68]   swapDataB.length
  [68:68+R] receiver
  [68+R:]   swapDataB = [fromToken(20)|toToken(20)|fromTokenAmount(32)|expReturnAmount(32)|...]

decodePackedMessage reads (GatewaySend.sol:L128-133):
  externalId at [0]
  outputAmount at [32]
  receiverLen at [64]
  crossChainDataLen at [66]
  → crossChainData = swapDataB = [fromToken(20)|toToken(20)|fromTokenAmount(32)|...]

decodePackedData slices crossChainData (GatewaySend.sol:L148-157):
  tokenA = crossChainData[0:20]   = fromToken  ✓ (correctly extracted for the if-check)
  tokenB = crossChainData[20:40]  = toToken    ✓ (correctly extracted for the if-check)
  swapDataB_inner = crossChainData[40:] = [fromTokenAmount(32)|expReturnAmount(32)|...]  ← MISSING TOKENS

_doMixSwap(swapDataB_inner) → decodeCompressedMixSwapParams(swapDataB_inner):
  reads fromToken from swapDataB_inner[0:20] = fromTokenAmount[0:20] ← GARBAGE
  reads toToken from swapDataB_inner[20:40] = fromTokenAmount[20:32]++expReturnAmount[0:8] ← GARBAGE
```

### Postcondition Analysis
**Postconditions Created**: All cross-chain swap transactions to EVM destination chains requiring a destination swap always enter the revert/refund path; users receive refunds but never receive swapped tokens.
**Postcondition Types**: STATE (refundInfos entry created), BALANCE (user funds returned via slow refund path)
**Who Benefits**: No one benefits; protocol's primary use case is non-functional for cross-chain swaps with destination conversion.

---

## Finding [RS2-2]: EddyCrossChainRefundClaimed Event Emits Zeroed Token and Amount After Storage Delete

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A — no protocol mechanic, only event data) | ✓6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R13:✗(not design-related), R14:✗(no aggregate variables)]
**Severity**: Low
**Location**: GatewayTransferNative.sol:L661-680 (claimRefund), GatewayCrossChain.sol:L571-590 (claimRefund)

**Description**:
In `claimRefund()` in both `GatewayTransferNative` and `GatewayCrossChain`, the `EddyCrossChainRefundClaimed` event is emitted **after** `delete refundInfos[externalId]` using a storage pointer that now references zeroed storage. The `token` and `amount` fields in the event will always be `address(0)` and `0`, making the event useless for off-chain monitoring.

**Root cause**: `refundInfo` is declared as `RefundInfo storage` (a storage pointer, not a memory copy). When `delete refundInfos[externalId]` executes, Solidity zeroes all fields at the underlying storage slot. The subsequent emit then reads zero values through the still-valid storage pointer:

```solidity
// GatewayTransferNative.sol:L661-680 (identical pattern in GatewayCrossChain.sol:L571-590)

function claimRefund(bytes32 externalId) external {
    RefundInfo storage refundInfo = refundInfos[externalId]; // L662: storage pointer

    address receiver = msg.sender;
    if(refundInfo.walletAddress.length == 20) {
        receiver = address(uint160(bytes20(refundInfo.walletAddress)));
    }
    require(bots[msg.sender] || msg.sender == receiver, "INVALID_CALLER");
    require(refundInfo.externalId != "", "REFUND_NOT_EXIST");

    TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount); // L671: correct — before delete
    delete refundInfos[externalId]; // L672: zeroes all storage fields in the struct

    emit EddyCrossChainRefundClaimed(
        externalId,            // L675: function parameter — correct
        refundInfo.token,      // L676: reads ZEROED storage → emits address(0)
        refundInfo.amount,     // L677: reads ZEROED storage → emits 0
        abi.encodePacked(msg.sender) // L678: computed fresh — correct
    );
}
```

The actual `safeTransfer` at L671 executes correctly before the delete, so funds are sent to the correct receiver. Only the emitted event is wrong.

**Impact**:
1. Off-chain indexers, analytics dashboards, and monitoring systems that track `EddyCrossChainRefundClaimed` events cannot determine which token was claimed or how much was claimed (both fields are always zero in the event).
2. Refund bots that process non-EVM refunds and emit audit logs based on this event will log incorrect data.
3. On-chain consequences: none. The actual transfer happens correctly before the delete.

**Evidence**:
From the Solidity specification: deleting a struct in a mapping zeros all its fields. A `storage` pointer to that struct then reads zero values. The `memory` copy pattern (using `RefundInfo memory refundInfo = refundInfos[externalId]`) would preserve values across the delete. The existing code uses `storage` not `memory`.

Comparison: The values read correctly before delete at L671 (`refundInfo.token`, `refundInfo.amount`) are the same storage slots read again at L676-677 after the delete returns zeros. The correct fix is to either emit the event before the delete, or change `RefundInfo storage` to `RefundInfo memory` to take a snapshot.

### Postcondition Analysis
**Postconditions Created**: `EddyCrossChainRefundClaimed` events are emitted with zero token address and zero amount for every successful refund claim.
**Postcondition Types**: STATE (event log contains incorrect data permanently)
**Who Benefits**: No direct exploiter; impacts off-chain systems that rely on event data for accounting.
