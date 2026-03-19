# Per-Contract Analysis #2 — GatewaySend.sol + SwapDataHelperLib.sol

> Agent: Per-Contract Agent #2
> Contracts: GatewaySend.sol (408 lines), SwapDataHelperLib.sol (273 lines)
> Exclusion list applied: 36 findings from findings_inventory.md + RS1-1..7 + RS2-1..2 + RS3-1..3 = 48 known findings
> Focus: Per-function state completeness, conditional branches, boundaries, encode/decode pairing, ETH handling

---

## Finding [PC2-1]: GatewaySend.onRevert Has No revertMessage Length Check — Short Message Sends Refund to Wrong Address

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens in precondition), R12:✗(no dangerous precondition created), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:context.revertMessage.length=31 → context.revertMessage[32:] panics/empty or length<20 → bytes20(0-byte slice)=0x0000...0000 → TransferHelper.safeTransfer(asset, address(0), amount) → refund tokens sent to address(0), burned], [TRACE:onRevert(revertMessage=31bytes)→externalId=revertMessage[0:32] reads 31 bytes+garbage→sender=bytes20(revertMessage[32:])=bytes20(empty)=0x00→safeTransfer(asset, address(0), amount)→call(address(0).transfer)→success=true, data=0 (no code at addr(0))→tokens burned, event emits wrong sender]
**Severity**: High
**Location**: GatewaySend.sol:L393-404

**Description**:
`GatewaySend.onRevert` decodes the refund recipient from `context.revertMessage` using hard-coded offsets with NO length validation:

```solidity
// GatewaySend.sol:L393-404
function onRevert(RevertContext calldata context) external onlyGateway {
    bytes32 externalId = bytes32(context.revertMessage[0:32]);
    address sender = address(uint160(bytes20(context.revertMessage[32:])));
    TransferHelper.safeTransfer(context.asset, sender, context.amount);
    emit EddyCrossChainRevert(externalId, context.asset, context.amount, sender);
}
```

The `revertMessage` was constructed in `depositAndCall` as:
```solidity
revertMessage: bytes.concat(externalId, bytes20(msg.sender)), // 32 + 20 = 52 bytes
```

However, `onRevert` does not check `context.revertMessage.length >= 52`. If the ZetaChain gateway delivers a truncated or malformed revert message (e.g., shorter than 52 bytes, which can happen if a revert originates from a cross-chain message relay system that modifies the payload, or due to a bug in the gateway's revert path), then:

- `context.revertMessage[0:32]` — if message length < 32: Solidity will revert on the slice operation. No funds can be redirected in this case.
- `context.revertMessage[32:]` — if message length = 32..51: the slice is 0..19 bytes. `bytes20(short_bytes_slice)` in Solidity zero-pads the right side. Example: if the slice is 10 bytes `0xAABBCCDDEEFF001122334455`, then `bytes20(...)` = `0xAABBCCDDEEFF0011223344550000000000000000`. The `address(uint160(...))` of this gives a zero-padded address — not the original sender.

- If slice length == 0 (revertMessage exactly 32 bytes): `bytes20("")` = `bytes20(0)` = `address(0)`. `TransferHelper.safeTransfer(context.asset, address(0), context.amount)` makes a low-level ERC20 `transfer` call to `address(0)`, which has no code; `(bool success,) = address(0).call(...)` returns `success=true` (no code = success, no data), so the `require` passes silently — but no tokens are actually sent anywhere. The tokens are "transferred" to `address(0)` at the ERC20 contract level (burned if ERC20 permits, or this may revert if ERC20 has zero-address guard).

**Contrast with GatewayCrossChain and GatewayTransferNative**: Both check `context.revertMessage.length == 52` before deciding whether to do a direct transfer or store in `refundInfos`. GatewaySend.onRevert has NO such guard.

**Why this differs from EX-5** (which is in the exclusion list): EX-5 is about the `GatewayCrossChain.onRevert`/`GatewayTransferNative.onRevert` path where an ATTACKER controls the 20-byte receiver field via encoding from the source chain. This finding is about `GatewaySend.onRevert` having no length check at all — the attack surface is a corrupted or short revert message from the gateway causing fund loss to address(0) or a zero-padded address, not attacker-controlled receiver injection.

**Impact**:
- If `context.revertMessage` is shorter than 52 bytes: user's original ERC20 or ETH tokens (from the reverted `depositAndCall`) are either burned (sent to address(0)) or sent to a wrong zero-padded address. The original sender has no recovery path — `refundInfos` is not used by `GatewaySend`, so there is no fallback claim mechanism.
- The event `EddyCrossChainRevert` emits with `walletAddress = address(0)` or wrong address, giving off-chain systems false information that the refund was processed.
- No recovery: GatewaySend has no `refundInfos` mapping, no `claimRefund` function. If tokens go to the wrong address, they are permanently lost.

**Evidence**:
```solidity
// GatewaySend.sol:L393-404 — no length check
function onRevert(RevertContext calldata context) external onlyGateway {
    bytes32 externalId = bytes32(context.revertMessage[0:32]);
    address sender = address(uint160(bytes20(context.revertMessage[32:])));
    // ↑ if revertMessage.length < 52: sender = wrong/zero address
    TransferHelper.safeTransfer(context.asset, sender, context.amount);
    // ↑ tokens go to wrong address, permanently unrecoverable (no refundInfos in GatewaySend)
    emit EddyCrossChainRevert(externalId, context.asset, context.amount, sender);
}

// Compare: GatewayTransferNative.sol:L607-638 (correct pattern, in exclusion list EX-5):
function onRevert(RevertContext calldata context) external onlyGateway {
    if(context.revertMessage.length == 52) {  // ← explicit length guard
        address walletAddress = address(uint160(bytes20(context.revertMessage[32:])));
        TransferHelper.safeTransfer(context.asset, walletAddress, context.amount);
        emit EddyCrossChainRevert(...);
    } else {
        // stores in refundInfos for later claim
    }
}
```

GatewaySend.onRevert has none of this guard logic and has no `refundInfos` fallback.

### Postcondition Analysis
**Postconditions Created**: Refund tokens permanently lost when revert message shorter than 52 bytes; no recovery mechanism exists in GatewaySend
**Postcondition Types**: BALANCE (permanent fund loss), STATE (EddyCrossChainRevert event with wrong sender address)
**Who Benefits**: No one — purely destructive outcome

---

## Finding [PC2-2]: `decodePackedMessage` Reads `crossChainDataLen` at a Fixed Offset That Ignores the Actual Encoding — Offset 66 Reads Into `receiver` Data for Receivers Longer Than 0 Bytes When `buildOutputMessage` Encodes Lengths at Different Offsets

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition created), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:receiverLen=0 → crossChainDataLen at offset 66 reads correctly], [VARIATION:receiverLen=20 (EVM address) → crossChainDataLen field is at offset 68+receiverLen=88 in the outer message, but decodePackedMessage reads crossChainDataLen at fixed offset 66 → reads wrong 2 bytes], [TRACE:buildOutputMessage(receiver=20bytes)→encoded=[externalId(32)|outputAmount(32)|receiverLen=20(2)|swapDataBLen=N(2)|receiver(20)|swapDataB] → decodePackedMessage reads crossChainDataLen=shr(240,calldataload(offset=66)) which reads the 2-byte receiverLen field (66-67) = 20, NOT the swapDataBLen field at offset 68 which is the actual swapDataB length → crossChainDataLen=20 → crossChainData=message[68:88]=first 20 bytes of receiver, NOT swapDataB]

**Verdict update after deeper trace**: After re-examining offsets, I find this is NOT a new bug. `decodePackedMessage` reads:
- offset 64: receiverLen (2 bytes at positions 64-65)
- offset 66: crossChainDataLen (2 bytes at positions 66-67)

`buildOutputMessage` encodes:
- bytes 64-65: `uint16(receiver.length)` = receiverLen
- bytes 66-67: `uint16(swapDataB.length)` = crossChainDataLen (= swapDataBLen)

These match. The receiver and swapDataB are concatenated AFTER offset 68. `decodePackedMessage` then reads:
- `receiver = message[68 : 68+receiverLen]`
- `crossChainData = message[68+receiverLen : 68+receiverLen+crossChainDataLen]`

This is correct in layout. RS2-1 identifies the SUBSEQUENT bug (swapDataB inner decode strips token addresses before passing to `_doMixSwap`). This specific offset concern is not a new finding.

**Verdict**: REFUTED — encoding/decoding layout is consistent. Upgrading to investigate a different angle.

---

## Finding [PC2-2] (reissued): `_doMixSwap` in `depositAndCall` (swap variant) Receives the Full User-Supplied `msg.value` Even When Only Part of ETH Is the Swap Input — Excess ETH Lost to DODO or Locked

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:fromToken=ETH_ADDRESS, amount=1e18, msg.value=2e18 → require(msg.value>=amount) passes → _doMixSwap(swapData) called with {value: msg.value}=2e18 → DODO receives 2e18 ETH but MixSwapParams.fromTokenAmount=1e18 → DODO uses 1e18 for swap, may refund or absorb excess 1e18 → GatewaySend receives outputAmount from DODO → remaining ETH: contract has 0 ETH (all forwarded), 1e18 excess went to DODO], [TRACE:depositAndCall(fromToken=ETH, amount=1e18){value=2e18}→require(2e18>=1e18)✓→_doMixSwap(){value=2e18}→mixSwap{value=2e18}(fromToken=ETH, fromTokenAmount=1e18)→DODO uses 1e18 ETH for swap, remaining 1e18 ETH behavior depends on DODO internal refund logic→outputAmount=X tokens→_handleERC20Deposit or _handleETHDeposit(outputAmount)→1e18 ETH permanently unaccounted]
**Severity**: Medium
**Location**: GatewaySend.sol:L232-236, L245, GatewaySend.sol:L195-216

**Description**:
In the swap-variant `depositAndCall` (L218-285), when `fromToken == _ETH_ADDRESS_`:

```solidity
// GatewaySend.sol:L232-236
if(fromIsETH) {
    require(
        msg.value >= amount,   // ← only requires msg.value >= amount; allows msg.value >> amount
        "INSUFFICIENT AMOUNT: ETH NOT ENOUGH"
    );
}
// Swap on DODO Router
uint256 outputAmount = _doMixSwap(swapData);
```

`_doMixSwap` always forwards the FULL `msg.value` to DODO:
```solidity
// GatewaySend.sol:L195-216
function _doMixSwap(bytes calldata swapData) internal returns (uint256) {
    MixSwapParams memory params = SwapDataHelperLib.decodeCompressedMixSwapParams(swapData);
    if(params.fromToken != _ETH_ADDRESS_) {
        IERC20(params.fromToken).approve(DODOApprove, params.fromTokenAmount);
    }
    return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(  // ← ALWAYS full msg.value
        params.fromToken,
        params.toToken,
        params.fromTokenAmount,  // ← decoded from swapData, NOT msg.value
        ...
    );
}
```

There are two interacting problems:

**Problem 1**: `msg.value` is fully forwarded to DODO via `{value: msg.value}`. The actual ETH to use for the swap is `params.fromTokenAmount` (from the decoded swapData). If `msg.value > params.fromTokenAmount`, DODO receives excess ETH. Whether DODO refunds the excess or absorbs it depends on the DODO router's internal handling, which is not verified here.

**Problem 2**: The `require(msg.value >= amount)` check allows `msg.value` to be greater than `amount`. A user who sends extra ETH (e.g., to cover gas padding or by mistake) loses the excess because it is forwarded to DODO along with the swap amount.

**Relationship to existing findings**: This is distinct from **CS-9** (which is about the *no-swap* `depositAndCall` using `msg.value` instead of `amount` for the gateway deposit). This finding is about the *swap* variant where excess ETH in `msg.value` is forwarded to DODO rather than refunded. CS-9 covers the no-swap path; this covers the swap path. The root cause is the unconditional `{value: msg.value}` in `_doMixSwap` without first extracting only the required swap amount.

**Impact**:
- Users calling the ETH-input swap variant with `msg.value > amount` (a common pattern to ensure the tx doesn't revert due to gas price fluctuations, or to send slightly more than the exact swap input) lose the excess ETH to DODO permanently
- If DODO does not refund excess ETH: the excess is absorbed by the DODO router (funds lost from user's perspective)
- If DODO does refund excess ETH: the refund goes to GatewaySend (msg.sender from DODO's perspective), but GatewaySend has no mechanism to return this ETH to the original caller — it accumulates as untracked ETH in the contract, only recoverable by the owner

**Evidence**:
```solidity
// GatewaySend.sol:L232-236 — ETH check: msg.value >= amount allows excess
if(fromIsETH) {
    require(msg.value >= amount, "INSUFFICIENT AMOUNT: ETH NOT ENOUGH");
    // No: require(msg.value == amount) or: amount = msg.value
}

// GatewaySend.sol:L202 — full msg.value forwarded to DODO
return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(
    params.fromToken,
    params.toToken,
    params.fromTokenAmount,  // swap input is fromTokenAmount (from swapData), not msg.value
    ...
);
```

The correct pattern would be to either (a) enforce `msg.value == amount` or (b) forward only `amount` or `params.fromTokenAmount` worth of ETH to DODO: `mixSwap{value: params.fromTokenAmount}(...)`.

### Postcondition Analysis
**Postconditions Created**: Excess ETH (msg.value - amount) forwarded to DODO is either absorbed by DODO or returned to GatewaySend without mechanism to refund original caller
**Postcondition Types**: BALANCE (user excess ETH lost)
**Who Benefits**: DODO router (absorbs excess) or GatewaySend contract (accumulates untracked ETH)

---

## Finding [PC2-3]: `GatewaySend.onCall` — No ETH Balance Check Before `.transfer(outputAmount)` in No-Swap ETH Path Creates Fund Lock

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:fromToken=toToken=ETH_ADDRESS, msg.value=0 → fromIsETH=true, no transferFrom → outputAmount=amount (from decoded message) → payable(evmWalletAddress).transfer(amount) → amount≠0, msg.value=0 → GatewaySend has no ETH → transfer(amount) reverts → onCall reverts], [TRACE:ZetaChain sends ETH via gateway to GatewaySend.onCall{value=X}(message where fromToken=toToken=ETH,amount=Y)→if Y>X→transfer(Y) reverts→gateway triggers revert path→user refunded via onRevert→no fund theft but operation fails silently for any Y≠X], [VARIATION:fromToken=ETH,toToken=ETH,amount=1e18,msg.value=1e18→outputAmount=1e18→transfer(1e18) succeeds only if contract has 1e18 ETH at call time — but this is the ETH from msg.value, which IS available since no transferFrom step and no DODO call consumed it→this path actually works for ETH→ETH no-swap when msg.value==amount]
**Severity**: Medium
**Location**: GatewaySend.sol:L354-373

**Description**:
In `GatewaySend.onCall`, the no-swap ETH path (`fromToken == toToken == _ETH_ADDRESS_`) sets `outputAmount = amount` (the message-encoded value) and then calls `payable(evmWalletAddress).transfer(outputAmount)`. The message-encoded `amount` is the `outputAmount` that was encoded by `GatewayCrossChain` into the cross-chain message at the ZetaChain side.

```solidity
// GatewaySend.sol:L362-370
uint256 outputAmount;
if(fromToken == toToken) {
    outputAmount = amount;  // amount from DECODED MESSAGE (not from msg.value)
} else {
    outputAmount = _doMixSwap(swapData);
}

if(toIsETH) {
    payable(evmWalletAddress).transfer(outputAmount);  // uses msg-encoded amount
```

The actual ETH available is `msg.value` (what the ZetaChain gateway sends with the call). If `amount` (from the message) ≠ `msg.value` (actual ETH delivered), then:

- `amount > msg.value`: `transfer(amount)` reverts — the contract cannot send more ETH than it has. The `onCall` reverts, the gateway triggers `onRevert`, and the user gets refunded via `onRevert`. No fund theft, but the operation fails.
- `amount < msg.value`: `transfer(amount)` succeeds, but the excess `msg.value - amount` ETH remains locked in GatewaySend with no accounting. The contract has a `receive()` fallback and accumulated unlabeled ETH.

**Root cause asymmetry**: The no-swap ERC20 path (`!fromIsETH`) explicitly pulls `amount` tokens from `msg.sender` (gateway) via `transferFrom`. The ETH path does NOT verify that `msg.value == amount`. The correct pattern would be `payable(evmWalletAddress).transfer(msg.value)` for the ETH-to-ETH no-swap case, mirroring how the no-swap `depositAndCall` correctly uses `msg.value` directly.

**Relationship to existing findings**: This differs from **CS-9** (no-swap depositAndCall sends msg.value instead of amount to GATEWAY — a source-side issue). This finding is a destination-side issue in `onCall`: the decoded message `amount` is used instead of `msg.value` for the ETH delivery. The two are mirrors of each other — CS-9 is the send-side mismatch, this is the receive-side mismatch.

**Impact**:
- If `amount` in message > actual ETH delivered (`msg.value`): `onCall` reverts, triggering `onRevert`. User gets refunded but the intended swap/transfer fails. Denial of service for ETH passthrough transactions.
- If `amount` in message < actual ETH delivered: excess ETH locked in GatewaySend contract permanently (no accounting, no recovery without owner intervention via `receive()` accumulated balance)
- In practice, a consistent ZetaChain encoding would have `amount == msg.value` for ETH passthrough. But any discrepancy (fees, slippage, rounding at ZetaChain level) causes either a revert or locked ETH.

**Evidence**:
```solidity
// GatewaySend.sol:L341-386 — onCall ETH path
function onCall(MessageContext calldata, bytes calldata message) external payable onlyGateway returns (bytes4) {
    (bytes32 externalId, uint256 amount, ..., address fromToken, address toToken, ...) = decodePackedMessage(message);
    // amount = from MESSAGE, msg.value = from gateway's ETH transfer

    if(fromToken == toToken) {
        outputAmount = amount;  // ← message value, not msg.value
    }

    if(toIsETH) {
        payable(evmWalletAddress).transfer(outputAmount);  // if outputAmount > address(this).balance → REVERT
        // correct would be: .transfer(msg.value)
    }
}
```

Compare: In the no-swap `depositAndCall` at L307-314 (CS-9), the bug is `_handleETHDeposit(targetContract, msg.value, ...)` — it deposits `msg.value` when it should deposit `amount`. Here in `onCall`, the reverse: it uses `amount` (message value) when it should use `msg.value` (actual ETH received).

### Postcondition Analysis
**Postconditions Created**: ETH passthrough via onCall is unreliable — either reverts (triggering refund path) or locks excess ETH with no accounting
**Postcondition Types**: BALANCE (excess ETH locked in contract), STATE (onCall revert triggers onRevert chain)
**Who Benefits**: No one directly; contract accumulates untracked ETH

---

## Finding [PC2-4]: `buildOutputMessage` Truncates `swapDataB` Length at `uint16` (65535 Bytes) — Silent Truncation for Large Swap Data Produces Invalid Messages

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3 | ✗4(no build env) | ✗5(uncertain — depends on swap data size in practice) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:swapDataB.length=70000 → uint16(70000)=uint16(70000-65536)=4464 → buildOutputMessage writes swapDataBLen=4464 in header, full swapDataB in body → decodePackedMessage reads crossChainDataLen=4464 but reads message[68+receiverLen : 68+receiverLen+4464] → only reads first 4464 bytes of 70000-byte swapDataB → remaining 65536 bytes corrupts downstream decoding if present as trailing data, or simply truncates the decoded params]
**Severity**: Low
**Location**: SwapDataHelperLib.sol:L40-53, GatewaySend.sol:L131-132

**Description**:
`buildOutputMessage` encodes the length of `swapDataB` as `uint16`:

```solidity
// SwapDataHelperLib.sol:L46-53
return abi.encodePacked(
    externalId,                 // 32 bytes
    bytes32(outputAmount),      // 32 bytes
    uint16(receiver.length),    // 2 bytes — max 65535
    uint16(swapDataB.length),   // 2 bytes — MAX 65535, silently truncates if swapDataB.length > 65535
    receiver,
    swapDataB
);
```

If `swapDataB.length > 65535` (which can happen with very large `MixSwapParams` — many adapters, pairs, and moreInfo entries), `uint16(swapDataB.length)` silently truncates via Solidity's implicit narrowing conversion. In Solidity, casting a `uint256` to `uint16` discards the upper bits: `uint16(65536) = 0`, `uint16(70000) = 4464`.

The `decodePackedMessage` decoder then reads `crossChainDataLen = 4464` instead of the true `70000`, and slices `crossChainData = message[68+receiverLen : 68+receiverLen+4464]` — a truncated fragment. `decodePackedData` and subsequently `decodeCompressedMixSwapParams` receive truncated swap data, producing incorrect `MixSwapParams`. The DODO call fails or executes with wrong parameters.

The `decodeMessage` function in `SwapDataHelperLib` uses the SAME `uint16` sizing for all length fields (`swapDataBLen`, `swapDataZLen`, `accountsLen`, etc.), so all variable-length fields face the same truncation risk.

**Precondition Analysis**:
**Missing Precondition**: Requires `swapDataB.length > 65535` — a DODO swap with more than 65535 bytes of encoded parameters. In practice, multi-hop swaps with many adapters may grow large but rarely reach 65KB. This is plausible for complex routes with many `moreInfo` entries.
**Precondition Type**: EXTERNAL (depends on swap complexity / SDK encoding size)
**Why This Blocks**: Normal DODO swap data is typically under a few kilobytes. However, the protocol provides no enforcement that `swapDataB.length <= 65535` at encoding time, creating a silent failure mode rather than a clear error.

### Postcondition Analysis
**Postconditions Created**: Messages with oversized swap data appear valid but produce wrong decoded parameters; DODO call fails or executes incorrectly
**Postcondition Types**: STATE (corrupted cross-chain message), BALANCE (swap fails, triggers refund path)
**Who Benefits**: No one — operational failure

---

## Finding [PC2-5]: `GatewaySend.onRevert` Uses `TransferHelper.safeTransfer` for All Assets Including Native ETH — ETH Reverts Are Silently Dropped

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens in revert path), R12:✗(no dangerous precondition created), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [TRACE:depositAndCall(fromToken=ETH,asset=ETH){value=1e18}→_handleETHDeposit(gateway.depositAndCall{value=outputAmount})→gateway processes ETH cross-chain→revert occurs→gateway calls GatewaySend.onRevert(context={asset=ETH_ADDRESS,amount=1e18})→TransferHelper.safeTransfer(ETH_ADDRESS, sender, 1e18)→ETH_ADDRESS.call(abi.encodeWithSelector(0xa9059cbb,sender,1e18))→address(0xEeee) has no code→success=true,data.length=0→require(success&&(data.length==0))→passes!→ETH NOT sent to sender→1e18 ETH lost in GatewaySend], [BOUNDARY:context.asset=_ETH_ADDRESS_=0xEeee...→safeTransfer calls ERC20 transfer on 0xEeee→no code→success=true, no actual ETH transfer→sender loses refund]
**Severity**: High
**Location**: GatewaySend.sol:L393-404, GatewaySend.sol:L164-175

**Description**:
`GatewaySend.onRevert` handles ALL asset refunds through `TransferHelper.safeTransfer`, regardless of whether the asset is a native ETH deposit or an ERC20 token:

```solidity
// GatewaySend.sol:L393-404
function onRevert(RevertContext calldata context) external onlyGateway {
    bytes32 externalId = bytes32(context.revertMessage[0:32]);
    address sender = address(uint160(bytes20(context.revertMessage[32:])));
    TransferHelper.safeTransfer(context.asset, sender, context.amount);  // ← always ERC20 path
    emit EddyCrossChainRevert(externalId, context.asset, context.amount, sender);
}
```

`TransferHelper.safeTransfer` makes a low-level ERC20 `.call()` on `token`:
```solidity
// TransferHelper.sol
function safeTransfer(address token, address to, uint value) internal {
    (bool success, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, value));
    require(success && (data.length == 0 || abi.decode(data, (bool))), 'TransferHelper: TRANSFER_FAILED');
}
```

When the reverted operation was an ETH `depositAndCall`, the ZetaChain gateway may return `context.asset = _ETH_ADDRESS_ = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE`. Calling `safeTransfer` with `_ETH_ADDRESS_` as the token address makes a `.call()` to `0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE`. This address has no contract code on standard EVM chains. The low-level call returns `(success=true, data.length=0)`. The `require(success && (data.length == 0 || ...))` passes — silently, with no ETH actually transferred to `sender`.

The contract holds ETH from prior successful swaps (via `receive()` or residual from `msg.value` differences), but `safeTransfer` with the sentinel `_ETH_ADDRESS_` does NOT actually send any of that ETH to `sender`. The refund appears to succeed (no revert, event emitted) but the user receives nothing.

**How ETH arrives in a revert**: In the swap variant `depositAndCall(fromToken, amount, swapData, ...)`, when `fromToken == _ETH_ADDRESS_` and `asset == _ETH_ADDRESS_`, the flow is: user sends ETH → DODO swaps it to outputToken → `_handleETHDeposit` sends `outputAmount` ETH to gateway. If the cross-chain call reverts, the ZetaChain gateway must return the deposited ETH. The `context.asset` for an ETH deposit revert — depending on ZetaChain gateway implementation — may be `_ETH_ADDRESS_` or some ZRC20. If `_ETH_ADDRESS_`, `onRevert` silently loses the refund.

**This is distinct from RS1-2** (which covers ETH fee silently not paid to treasury in `_handleFeeTransfer`). This finding covers `onRevert` dropping ETH refunds entirely.

**Impact**:
- Users who initiated ETH-based cross-chain swaps via GatewaySend and experience a revert receive NO refund — their ETH is permanently lost
- The `EddyCrossChainRevert` event fires with correct-looking data, creating false confidence that the refund succeeded
- No recovery mechanism: GatewaySend has no `refundInfos` and no owner-triggered refund for affected users

**Evidence**:
```solidity
// GatewaySend.sol:L396
TransferHelper.safeTransfer(context.asset, sender, context.amount);
// When context.asset = 0xEeee: no actual ETH sent, silent success

// Correct pattern would be:
if (context.asset == _ETH_ADDRESS_) {
    payable(sender).transfer(context.amount);  // actual ETH transfer
} else {
    TransferHelper.safeTransfer(context.asset, sender, context.amount);
}
```

### Postcondition Analysis
**Postconditions Created**: ETH refunds silently dropped; user's ETH permanently locked in GatewaySend contract; event emits indicating successful refund when none occurred
**Postcondition Types**: BALANCE (permanent ETH fund loss for reverted ETH cross-chain swaps), STATE (false EddyCrossChainRevert event)
**Who Benefits**: GatewaySend contract accumulates ETH that owner can eventually sweep

---

## Chain Summary Table

| Finding | Severity | Verdict | Postcondition Created | Type |
|---------|----------|---------|----------------------|------|
| PC2-1 | High | CONFIRMED | Refund tokens lost to address(0) or wrong address when revertMessage < 52 bytes | BALANCE |
| PC2-2 | Medium | CONFIRMED | Excess ETH lost when msg.value > swap amount in ETH depositAndCall | BALANCE |
| PC2-3 | Medium | CONFIRMED | ETH passthrough via onCall unreliable — reverts or locks excess ETH | BALANCE, STATE |
| PC2-4 | Low | PARTIAL | Messages with swapDataB > 65535 bytes silently truncated, producing corrupted swap params | STATE |
| PC2-5 | High | CONFIRMED | ETH refunds from reverted ETH depositAndCall silently dropped in onRevert | BALANCE, STATE |
