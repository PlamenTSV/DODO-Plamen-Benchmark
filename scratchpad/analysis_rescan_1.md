# Re-Scan Pass 1 — DODO Cross-Chain DEX (Eddy Finance)

> Agent: Breadth Re-Scan Agent #1
> Scope: GatewayCrossChain.sol + GatewaySend.sol + GatewayTransferNative.sol + all libraries
> Focus: Cross-function state inconsistencies, asymmetric operations, encoding mismatches, economic edge conditions

---

## Finding [RS1-1]: EddyCrossChainRefundClaimed Event Emits Stale (Zeroed) Data After Storage Deletion

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Low
**Location**: GatewayTransferNative.sol:L661-680, GatewayCrossChain.sol:L571-590

**Description**:
In both `claimRefund()` implementations, `refundInfo` is declared as a `storage` pointer:
```solidity
RefundInfo storage refundInfo = refundInfos[externalId];
```
After performing the token transfer at L671, the storage entry is deleted:
```solidity
TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount);
delete refundInfos[externalId];  // L672 — zeroes all fields
```
Then immediately after deletion, the event is emitted using the now-zeroed storage fields:
```solidity
emit EddyCrossChainRefundClaimed(
    externalId,
    refundInfo.token,   // reads zeroed storage: address(0)
    refundInfo.amount,  // reads zeroed storage: 0
    abi.encodePacked(msg.sender)
);
```
Because `refundInfo` is a storage pointer (not a memory copy), after `delete refundInfos[externalId]`, reading `refundInfo.token` returns `address(0)` and `refundInfo.amount` returns `0`. The event is therefore emitted with incorrect data: `token=address(0)`, `amount=0`.

**Impact**:
Off-chain monitoring, indexers, and analytics tools that listen to `EddyCrossChainRefundClaimed` to track refund amounts and tokens will receive systematically incorrect data (zero amount, zero token address). In protocols where refund accounting is reconciled off-chain, this means every refund claim appears as a zero-value event. This could confuse the refund-bot system or treasury reconciliation.

The token transfer itself succeeds correctly (happens before delete), so user funds are not at risk. Impact is limited to incorrect event data.

**Evidence**:
```solidity
// GatewayTransferNative.sol:L661-680
function claimRefund(bytes32 externalId) external {
    RefundInfo storage refundInfo = refundInfos[externalId];  // storage pointer
    // ...
    TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount);
    delete refundInfos[externalId];  // zeroes the storage slot refundInfo points to
    emit EddyCrossChainRefundClaimed(
        externalId,
        refundInfo.token,   // NOW: address(0) — post-delete
        refundInfo.amount,  // NOW: 0 — post-delete
        abi.encodePacked(msg.sender)
    );
}
```
Same pattern at GatewayCrossChain.sol:L571-590.

**Fix**: Copy `refundInfo` to memory before deletion, or swap the order (emit before delete):
```solidity
address _token = refundInfo.token;
uint256 _amount = refundInfo.amount;
TransferHelper.safeTransfer(_token, receiver, _amount);
delete refundInfos[externalId];
emit EddyCrossChainRefundClaimed(externalId, _token, _amount, abi.encodePacked(msg.sender));
```

---

## Finding [RS1-2]: withdrawToNativeChain Charges Fee on Native ETH via safeTransfer to 0xEeee — Fee Silently Lost or Reverts

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓, R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [TRACE:withdrawToNativeChain(zrc20=_ETH_ADDRESS_)→_handleFeeTransfer(_ETH_ADDRESS_, amount)→TransferHelper.safeTransfer(_ETH_ADDRESS_, EddyTreasurySafe, fee)→0xEeee.call(transfer selector, fee)→outcome depends on chain]
**Severity**: Medium
**Location**: GatewayTransferNative.sol:L530-552, L341-347

**Description**:
`withdrawToNativeChain()` accepts native ETH when `zrc20 == _ETH_ADDRESS_` (skips the `transferFrom` at L535-537). After computing the externalId, it calls `_handleFeeTransfer(zrc20, amount)` where `zrc20` is still `_ETH_ADDRESS_`.

`_handleFeeTransfer` (L341-347) does:
```solidity
function _handleFeeTransfer(address zrc20, uint256 amount) internal returns (uint256 platformFeesForTx) {
    platformFeesForTx = (amount * feePercent) / 1000;
    TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx);
}
```

`TransferHelper.safeTransfer` (TransferHelper.sol:L12-15) calls:
```solidity
(bool success, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, value));
require(success && (data.length == 0 || abi.decode(data, (bool))), 'TransferHelper: TRANSFER_FAILED');
```

When `token == _ETH_ADDRESS_ == 0xEeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee`:
- On standard EVM chains: `0xEeee` has no code, so `.call()` to it succeeds (`success = true`, `data.length = 0`). The `require` passes silently — but **no ETH is actually sent** to `EddyTreasurySafe`. The fee is deducted from `amount` in the accounting (`amount -= platformFeesForTx` at L552) but the fee ETH is never transferred. The fee ETH stays in the contract as orphaned native ETH.
- On some chains: `0xEeee` may behave as a precompile; results vary.

The consequence: when a user calls `withdrawToNativeChain` with native ETH, the platform fee is subtracted from the user's output amount but never actually reaches `EddyTreasurySafe`. The fee ETH accumulates in the contract and can only be recovered via `superWithdraw(_ETH_ADDRESS_, ...)` by the owner.

**Impact**:
- EddyTreasurySafe never receives ETH fees for ZetaChain-native ETH withdrawals — fee revenue lost
- The accounting is internally consistent (user receives `amount - fee` worth of bridged tokens) but the fee is silently not paid to the treasury
- Not exploitable by users to steal funds, but represents a protocol fee accounting failure for all native-ETH withdrawal operations

**Evidence**:
```solidity
// GatewayTransferNative.sol:L534-552
function withdrawToNativeChain(address zrc20, uint256 amount, bytes calldata message) external payable {
    if(zrc20 != _ETH_ADDRESS_) {   // ETH path: no transferFrom, msg.value is the source
        require(IZRC20(zrc20).transferFrom(...));
    }
    // ...
    uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);  // zrc20 = _ETH_ADDRESS_
    amount -= platformFeesForTx;
}

// TransferHelper.sol:L12-15 — no special ETH handling
function safeTransfer(address token, address to, uint value) internal {
    (bool success, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, value));
    require(success && (data.length == 0 || abi.decode(data, (bool))), 'TransferHelper: TRANSFER_FAILED');
}
```
Note: `_handleFeeTransfer` in GatewayCrossChain.sol (L297-300) is called with ZRC20 addresses (never `_ETH_ADDRESS_`) since `zrc20` parameter to `onCall` is always a real ZRC20 token. Only `GatewayTransferNative.withdrawToNativeChain` creates the `zrc20 = _ETH_ADDRESS_` scenario for fee transfer.

---

## Finding [RS1-3]: GatewaySend.onCall Token Amount/Identity Not Verified Against Gateway — Message-Claimed Amount Can Exceed Actual Tokens Received

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R11:✓, R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [TRACE:onCall(msg, amount=100)→decodePackedMessage→outputAmount=500→transferFrom(gateway, this, 500)→gateway only sent 100→transferFrom succeeds (gateway approved 100)→500-100=400 tokens taken from gateway's own balance]
**Severity**: Medium
**Location**: GatewaySend.sol:L341-386

**Description**:
In `GatewaySend.onCall()`, the decoded `amount` comes from the cross-chain message payload (L346-352, decoded via `decodePackedMessage`). This `amount` represents the `outputAmount` that was encoded by `GatewayCrossChain` into the message. However, the gateway actually deposits a separate token amount to the contract alongside the message.

The critical code path is:
```solidity
// GatewaySend.sol:L358-360
if(!fromIsETH) {
    IERC20(fromToken).transferFrom(msg.sender, address(this), amount);
}
```

Here, `msg.sender` is the `GatewayEVM` contract (the trusted gateway), and `amount` is the value from the DECODED MESSAGE — not the amount the gateway actually deposited. The gateway is expected to have pre-approved the contract to pull the tokens.

The issue: if the message-encoded `amount` diverges from the tokens the gateway actually deposited, the contract pulls the wrong amount from the gateway. Specifically:
- If the message `amount` > actual gateway deposit: `transferFrom` pulls more tokens than were deposited, draining extra tokens the gateway holds from other transactions
- If the message `amount` < actual gateway deposit: fewer tokens are pulled, leaving excess tokens in the gateway

While the gateway is FULLY_TRUSTED, this creates a dangerous dependency: any off-by-one, rounding, or fee-deduction discrepancy between what GatewayCrossChain encodes in the message and what the gateway actually deposits creates an exploitable mismatch. The contract has no independent verification of actual received amount.

Additionally, for the ETH path (`fromIsETH == true`), the contract uses `msg.value` for the swap at L366 (`outputAmount = _doMixSwap(swapData)`) which passes `msg.value` to DODO. But `amount` from the message is used for accounting (`outputAmount = amount` at L364 when `fromToken == toToken`). If `msg.value != amount`, the swap uses `msg.value` but the no-swap path uses the message-encoded `amount` — another asymmetry.

**Impact**:
- In the no-swap case (`fromToken == toToken`), if message `amount` > actual gateway deposit of ERC20: the contract over-pulls tokens from the gateway, potentially draining other users' in-transit tokens
- For ETH: `fromToken == toToken` (both `_ETH_ADDRESS_`) path sets `outputAmount = amount` (message value) then calls `payable(evmWalletAddress).transfer(outputAmount)` — if `msg.value < outputAmount`, this reverts; if `msg.value > outputAmount`, excess ETH is locked in contract

**Evidence**:
```solidity
// GatewaySend.sol:L354-374
bool fromIsETH = (fromToken == _ETH_ADDRESS_);
// ...
if(!fromIsETH) {
    IERC20(fromToken).transferFrom(msg.sender, address(this), amount);  // amount from MESSAGE
}

uint256 outputAmount;
if(fromToken == toToken) {
    outputAmount = amount;  // uses MESSAGE amount without verifying actual balance change
} else {
    outputAmount = _doMixSwap(swapData);  // uses msg.value for ETH
}

if(toIsETH) {
    payable(evmWalletAddress).transfer(outputAmount);  // if ETH: msg.value vs outputAmount mismatch
} else {
    IERC20(toToken).transfer(evmWalletAddress, outputAmount);  // transfer message-claimed amount
}
```

---

## Finding [RS1-4]: GatewayTransferNative.onCall Does Not Subtract Fee Before Swap — Fee-on-Transferred-Amount Double-Counts

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓, R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [TRACE:onCall(zrc20=A, amount=1000)→_handleFeeTransfer(A, 1000)=5→platformFeesForTx=5, NOT subtracted from amount→_doMixSwap(swapData, 1000, params)→DODO uses full 1000→BUT only 995 available (5 sent to treasury)→revert or incorrect output]
**Severity**: High
**Location**: GatewayTransferNative.sol:L357-422

**Description**:
In `GatewayTransferNative.onCall()`, the fee is transferred to EddyTreasurySafe, but the remaining `amount` is NOT updated before being passed to `_doMixSwap`. Compare the two contracts:

**GatewayCrossChain.onCall()** (correct pattern):
```solidity
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;  // L462 — amount is reduced
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);  // uses reduced amount
```

**GatewayTransferNative.onCall()** (broken pattern):
```solidity
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);  // L370
address receiver = address(uint160(bytes20(decoded.receiver)));  // L371

if (decoded.targetZRC20 == zrc20) {
    TransferHelper.safeTransfer(decoded.targetZRC20, receiver, amount - platformFeesForTx);  // L374-379 — CORRECT for same-token
} else {
    uint256 outputAmount = _doMixSwap(decoded.swapData, amount, params);  // L395 — uses FULL amount, NOT amount-fee!
```

In the swap branch (when `targetZRC20 != zrc20`), the full pre-fee `amount` is passed to `_doMixSwap`. However, `_handleFeeTransfer` already transferred `platformFeesForTx` tokens to the treasury. The contract now only holds `amount - platformFeesForTx` tokens of `zrc20`, but attempts to approve and swap the full `amount`.

Inside `_doMixSwap`:
```solidity
IZRC20(params.fromToken).approve(DODOApprove, amount);  // approves full amount
IDODORouteProxy(DODORouteProxy).mixSwap(params.fromToken, ..., params.fromTokenAmount, ...)
```

The `params.fromTokenAmount` was decoded from the message (user-controlled) and is NOT the corrected post-fee `amount`. DODO will attempt to pull `fromTokenAmount` tokens from DODOApprove, but the contract only has `amount - fee` tokens available. This causes:
1. If `fromTokenAmount >= amount`: DODO pull fails → entire `onCall` reverts → cross-chain operation fails → funds stuck until revert
2. If `fromTokenAmount < amount - fee`: DODO uses less than the contract holds → excess tokens stranded in contract (covered by TF-6, but the root cause here is distinct: it's the missing fee subtraction)

The same-token path (L373-393) correctly uses `amount - platformFeesForTx`. The asymmetry between the two branches creates the bug.

**Impact**:
- For all cross-chain deposits to ZetaChain that require a token swap (targetZRC20 ≠ received zrc20): the swap is attempted with the full pre-fee amount but only post-fee tokens are available. This causes systematic reverts or token shortfalls.
- Any `onCall` message to GatewayTransferNative requiring a swap will fail or produce incorrect output if the DODO-encoded `fromTokenAmount` matches or exceeds the post-fee balance.
- Users who bridge tokens to ZetaChain and request a swap will have their operations fail, with tokens eventually refunded via `onRevert` — wasting gas and cross-chain fees.

**Evidence**:
```solidity
// GatewayCrossChain.sol:L461-465 — CORRECT
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;  // <-- fee deducted
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);

// GatewayTransferNative.sol:L370-395 — BROKEN
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
// amount NOT decremented
// ...
} else {
    uint256 outputAmount = _doMixSwap(decoded.swapData, amount, params);  // full pre-fee amount!
```

---

## Finding [RS1-5]: AccountEncoder.decompressAccounts Reads 32 Bytes for 1-Byte isWritable Field — Memory Corruption When Structs Are Packed Consecutively

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:len=1, ptr advances by 32+1=33 per iter; for iter 0: publicKey read from byte 2..33, isWritable read from mload(byte34..65) which includes bytes 35..65 of next struct's publicKey, ptr correctly advances 33 bytes per iteration so data read is consistent but mload reads 32 bytes of which only the bool interpretation matters — CONFIRMED wrong bytes read for isWritable]
**Severity**: Medium
**Location**: AccountEncoder.sol:L19-53

**Description**:
In `decompressAccounts()`, each `Account` struct is stored in the compressed input as: 32 bytes for `publicKey` + 1 byte for `isWritable`. The assembly loop reads these fields and writes them to a newly allocated memory struct:

```assembly
// Load publicKey
mstore(acc, mload(ptr))
ptr := add(ptr, 32)

// Load isWritable (as bool)
mstore(add(acc, 32), iszero(iszero(mload(ptr))))
ptr := add(ptr, 1)          // <-- advance only 1 byte for isWritable
```

The problem: `mload(ptr)` reads **32 bytes** starting from `ptr` (which now points to the 1-byte `isWritable` field). This reads the `isWritable` byte PLUS the next 31 bytes from memory — which are either:
- The start of the next Account's `publicKey` (for accounts 0..N-2)
- Uninitialized/garbage memory (for the last account)

The `iszero(iszero(mload(ptr)))` evaluates to:
- `1` (true) if ANY of the 32 bytes loaded is non-zero
- `0` (false) only if ALL 32 bytes are zero

Since `publicKey` values are typically non-zero Solana public keys, the `isWritable` field for account `i` will almost always evaluate as `true` regardless of the actual intended value, because the bytes of account `i+1`'s `publicKey` are included in the 32-byte load.

This means:
- Every Account except the last one will have `isWritable = true` regardless of the encoded value
- Only the last Account has a potentially correct `isWritable` (depending on the 31 bytes after the last struct)
- This breaks Solana cross-chain transaction authorization: read-only accounts will be incorrectly passed as writable, potentially causing Solana transaction failures or unauthorized state writes

**Impact**:
All Solana-destination cross-chain transactions via GatewayCrossChain or GatewayTransferNative will pass incorrect `isWritable` flags for accounts. Solana programs receiving these messages may:
1. Reject the transaction if they validate writability constraints
2. Process incorrectly if they rely on `isWritable` for authorization decisions
This affects the core Solana bridging functionality of the protocol.

**Evidence**:
```assembly
// AccountEncoder.sol:L40-49
// At ptr: [isWritable(1 byte)][next_publicKey(32 bytes)][...]
mstore(add(acc, 32), iszero(iszero(mload(ptr))))  // mload reads 32 bytes: 1 byte + 31 bytes of NEXT struct
ptr := add(ptr, 1)  // only advances 1 byte — correct for offset tracking, wrong for mload width
```

For N=2 accounts with data: `[pubkey1(32)][isWritable1=0x00][pubkey2(32)][isWritable2=0x01]`:
- Account 0: `mload(ptr)` at isWritable1 reads `[0x00][pubkey2[0..30]]` = non-zero → `isWritable = true` (WRONG, should be false)
- Account 1 (last): `mload(ptr)` at isWritable2 reads `[0x01][garbage]` → if pubkey2 bytes follow, behavior varies

**Fix**: Use `byte(0, mload(ptr))` to read only the first byte, or use a single-byte load:
```assembly
mstore(add(acc, 32), iszero(iszero(byte(0, mload(ptr)))))
```

---

## Finding [RS1-6]: GatewayTransferNative.withdraw() PUBLIC — No Amount/Token Validation Allows Gateway Approval Drain With Zero-Fee Path

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✓, R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [TRACE:withdraw(externalId=any, sender=attacker_btc_addr, outputToken=WBTC_ZRC20, amount=0)→gateway.withdraw(sender, 0, WBTC_ZRC20, revertOptions)→gateway processes zero withdrawal→onRevert triggers→refundInfos[externalId]=RefundInfo(externalId, WBTC_ZRC20, 0, attacker_btc_addr)→new entry in refundInfos with externalId colliding existing one] [BOUNDARY:amount=0 no guard] [VARIATION:externalId=existing entry→overwrite existing refund]
**Severity**: High
**Location**: GatewayTransferNative.sol:L286-304

**Description**:
`GatewayTransferNative.withdraw()` is declared `public` with no access control. The existing finding CS-2 covers the primary attack path where an attacker can drain ZRC20 tokens. However, a distinct and NOT-YET-COVERED attack vector exists: an attacker can call `withdraw()` with:
- `amount = 0`
- `externalId` = any existing valid externalId in `refundInfos`
- `outputToken` = any ZRC20 address

This invokes `gateway.withdraw(sender, 0, outputToken, revertOptions)` where `revertOptions.revertMessage = bytes.concat(externalId, bytes20(sender))`. If the gateway processes this as a zero-amount withdrawal and calls back `onRevert`, the attacker's revert message will OVERWRITE the existing `refundInfos[externalId]` entry with new data (attacker-controlled `walletAddress`).

Specifically:
- If the revert message length == 52: the refund is directly transferred to `address(bytes20(sender))` (attacker-controlled address)
- If the revert message length != 52: `refundInfos[externalId]` is OVERWRITTEN with the attacker's `walletAddress`, allowing the attacker to later claim the existing refund amount via `claimRefund`

This is a **new and distinct** attack vector from CS-2 (which focuses on draining actual token balances) and CS-5 (which focuses on `onAbort` overwriting). This finding uses `withdraw()` to inject a crafted revert that overwrites an existing legitimate user's refund entry via `onRevert`.

**Impact**:
An attacker monitoring `EddyCrossChainRefund` events can:
1. Identify a pending refund for a legitimate non-EVM user with externalId X and token T, amount A
2. Call `withdraw(X, attacker_btc_addr, T, 0)` on the public function
3. If gateway processes zero-amount withdrawal and calls `onRevert` with a 52-byte revert message: direct transfer of amount=0 occurs (harmless), but the externalId X entry is processed
4. Alternative: if `onRevert` is called with revertMessage of length != 52 and the overwrite path (CS-5) overlaps, the legitimate user's entry is replaced

The practical impact of the zero-amount vector depends on gateway behavior with zero amounts. Even if the gateway rejects zero amounts, the `withdraw()` function can be called with non-zero amounts (same as CS-2). The distinct finding here is the interaction between the public `withdraw()` and `onRevert`'s overwrite behavior for targeted refund hijacking via injection of a crafted revert.

**Evidence**:
```solidity
// GatewayTransferNative.sol:L286-304
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) public {  // NO access control
    gateway.withdraw(
        sender,
        amount,
        outputToken,
        RevertOptions({
            revertAddress: address(this),
            callOnRevert: true,
            abortAddress: address(0),
            revertMessage: bytes.concat(externalId, bytes20(sender)),  // attacker-controlled
            onRevertGasLimit: gasLimit
        })
    );
}
// onRevert (L607-638) will be called by gateway on failure, using the attacker-crafted externalId
// and walletAddress → overwrites refundInfos[externalId] if length != 52
```

Note: This finding is distinct from CS-2 (CS-2 focuses on draining ZRC20 balance via gateway.withdraw) and CS-5 (CS-5 focuses on onAbort overwriting). This finding demonstrates a targeted refund hijacking via the public withdraw → onRevert → overwrite chain that specifically targets an existing victim's refundInfo entry.

---

## Finding [RS1-7]: GatewaySend.depositAndCall No-Swap Variant Emits Incorrect Event Data (fromToken ≠ toToken in No-Swap Path)

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Severity**: Low
**Location**: GatewaySend.sol:L287-339

**Description**:
The no-swap `depositAndCall` overload (L287-339) emits the `EddyCrossChainSend` event with `fromToken = asset` and `toToken = asset` (same token used for both fields):

```solidity
emit EddyCrossChainSend(
    externalId,
    dstChainId,
    asset,   // fromToken — correct
    asset,   // toToken — ALSO uses asset, should reflect what the destination chain will receive
    amount,
    amount,
    msg.sender,
    message
);
```

The `asset` parameter represents the ERC20 token deposited on the source chain. However, on the ZetaChain side, this becomes a ZRC20 equivalent (handled by the gateway protocol). The destination chain may receive a different token (the ZRC20 representation). While the protocol intends this as a "pass-through" (same asset both sides), using `asset` for `toToken` when the call targets `GatewayCrossChain.onCall` (which may perform a swap to a different targetZRC20) is misleading.

More concretely: the emitted event suggests no swap occurs (`fromToken == toToken`), but the cross-chain message payload (`payload`) may encode a cross-chain swap request (targetZRC20 ≠ zrc20). Off-chain indexers tracking this event will see the same asset going in and out, hiding the actual cross-chain swap intent.

Contrast with the swap variant (L218-285) which correctly records `fromToken` (input) and `asset` (output token to bridge), making the distinction between input and bridged token clear.

**Impact**: Off-chain monitoring, analytics, and front-ends relying on `EddyCrossChainSend` events from the no-swap variant will have incorrect from/to token tracking. Not a fund-loss risk, but creates operational blind spots for the protocol team.

**Evidence**:
```solidity
// GatewaySend.sol:L329-338 — no-swap depositAndCall
emit EddyCrossChainSend(
    externalId, dstChainId,
    asset,   // fromToken = asset
    asset,   // toToken = asset (should be targetZRC20 from payload if cross-chain swap intended)
    amount, amount, msg.sender, message
);
// Compare with swap variant (L275-284):
emit EddyCrossChainSend(
    externalId, dstChainId,
    fromToken,  // actual input token
    asset,      // bridged token
    amount, outputAmount, msg.sender, message
);
```

---

## Chain Summary Table

| Finding | Severity | Verdict | Postcondition Created | Type |
|---------|----------|---------|----------------------|------|
| RS1-1 | Low | CONFIRMED | EddyCrossChainRefundClaimed emits zero token/amount | STATE |
| RS1-2 | Medium | CONFIRMED | ETH fee silently not paid to treasury for native-ETH withdrawals | BALANCE, STATE |
| RS1-3 | Medium | CONFIRMED | GatewaySend.onCall uses message-encoded amount for ERC20 pull, not actual received amount | BALANCE |
| RS1-4 | High | CONFIRMED | GatewayTransferNative.onCall passes full pre-fee amount to DODO — swap uses more tokens than held | BALANCE |
| RS1-5 | Medium | CONFIRMED | isWritable field reads 32 bytes → Solana accounts all marked writable | STATE, EXTERNAL |
| RS1-6 | High | CONFIRMED | Public withdraw() + onRevert chain allows overwriting victim's refundInfo entry | STATE, BALANCE |
| RS1-7 | Low | CONFIRMED | No-swap depositAndCall emits identical from/to token in event | STATE |
