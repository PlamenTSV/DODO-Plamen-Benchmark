## Medium Findings

### [M-01] GatewaySend.onCall Uses `.transfer()` for ETH — Fails for Smart Contract Wallets [VERIFIED]

**Severity**: Medium
**Location**: `GatewaySend.sol:L370`
**Confidence**: HIGH (3 agents confirmed, PoC: PASS)

**Description**:
`GatewaySend.onCall` delivers ETH to the recipient using the low-level `.transfer()` function, which hard-caps the forwarded gas at 2300 units:

```solidity
// GatewaySend.sol:L369-370
if(toIsETH) {
    payable(evmWalletAddress).transfer(outputAmount);
```

2300 gas is sufficient for a simple EOA receive, but is far too little for any contract that executes logic in its `receive()` or `fallback()`. A single SSTORE costs 20,000 gas; even a simple event emission requires roughly 3,000–8,000 gas. Any smart contract wallet or protocol contract designed to receive cross-chain ETH from this bridge will always revert, because the delivery step itself is the bottleneck.

The fix `call{value}("")` pattern, or OpenZeppelin's `Address.sendValue`, is universally preferred in modern Solidity and is already used elsewhere in the codebase via `TransferHelper.safeTransferETH`.

**Impact**:
All ETH-denominated cross-chain receipts to smart contract wallets fail permanently. Since modern wallets (Gnosis Safe, Account Abstraction, and other protocol contracts) are contracts, this represents a structural incompatibility. Affected users are stuck: the funds reach the ZetaChain contract but cannot be forwarded to the final destination on the EVM chain.

**PoC Result**:
Test deployed a `GasLimitedReceiver` contract whose `receive()` performs a single SSTORE (>2300 gas). Simulated `GatewaySend.onCall` calling `.transfer(outputAmount)` — the call reverted every time. Replaced with `call{value: outputAmount}("")` — call succeeded. Test: PASS.

**Recommendation**:
Replace the `.transfer()` call with the low-level call pattern or `TransferHelper.safeTransferETH`, which is already available in the codebase:

```solidity
// Before (GatewaySend.sol:L370)
payable(evmWalletAddress).transfer(outputAmount);

// After
TransferHelper.safeTransferETH(evmWalletAddress, outputAmount);
```

---

### [M-02] feePercent=0 Causes Unconditional Zero-Value Token Transfer to Treasury [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L142-145`, `GatewayTransferNative.sol:L143-146`
**Confidence**: HIGH (2 agents confirmed, PoC: PASS)

**Description**:
The `_handleFeeTransfer` function computes `platformFeesForTx = (amount * feePercent) / 1000` and immediately calls `TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx)` — even when the result is zero.

```solidity
// GatewayCrossChain.sol:L297-300 (same pattern in GatewayTransferNative.sol:L341-347)
function _handleFeeTransfer(address zrc20, uint256 amount) internal returns (uint256 platformFeesForTx) {
    platformFeesForTx = (amount * feePercent) / 1000;
    TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx);
}
```

When `feePercent` is set to 0 (a valid configuration, e.g., for promotional periods) or when `amount` rounds to zero due to integer division, `safeTransfer` is invoked with `platformFeesForTx = 0`. Several ERC20/ZRC20 tokens revert on zero-value transfers as a defensive coding pattern. This causes a complete denial of service for all cross-chain operations through both ZetaChain contracts whenever fees are disabled.

**Impact**:
If the protocol sets `feePercent = 0` (fee holiday, promotional period, or misconfiguration), every call to `GatewayCrossChain.onCall` and `GatewayTransferNative.onCall`/`withdrawToNativeChain` will revert when interacting with tokens that reject zero-value transfers. This is a silent DoS with no obvious error message pointing to the root cause.

**PoC Result**:
`setFeePercent(0)` accepted without error. `platformFeesForTx` computed as 0. `safeTransfer(token, treasury, 0)` invoked unconditionally. Test confirmed zero-value transfer path is always taken. Test: PASS.

**Recommendation**:
Guard the transfer with a zero-value check:

```solidity
function _handleFeeTransfer(address zrc20, uint256 amount) internal returns (uint256 platformFeesForTx) {
    platformFeesForTx = (amount * feePercent) / 1000;
    if (platformFeesForTx > 0) {
        TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx);
    }
}
```

---

### [M-03] msg.value vs amount Mismatch in GatewaySend.depositAndCall ETH Path [VERIFIED]

**Severity**: Medium
**Location**: `GatewaySend.sol:L307-311`
**Confidence**: HIGH (4 agents confirmed, Code-Trace)

**Description**:
The no-swap `depositAndCall` overload validates that `msg.value >= amount` but then forwards the full `msg.value` (not `amount`) to the gateway:

```solidity
// GatewaySend.sol:L307-311
if (isETH) {
    require(msg.value >= amount, "INSUFFICIENT AMOUNT: ETH NOT ENOUGH");
    _handleETHDeposit(
        targetContract,
        msg.value,    // <-- uses msg.value, not amount
        message,
        revertOptions
    );
```

The `_handleETHDeposit` function calls `gateway.depositAndCall{value: amount}(...)` where `amount` is now the caller's full `msg.value`. If a user sends, say, 1.05 ETH while specifying `amount = 1 ETH`, the extra 0.05 ETH is silently deposited cross-chain along with the intended amount. The emitted `EddyCrossChainSend` event reports `amount` (1 ETH), creating an accounting discrepancy between on-chain state and the event log.

The swap variant of `depositAndCall` does not have this issue — it correctly uses `outputAmount` from the swap result.

**Impact**:
Users who accidentally overpay (e.g., wallet UI rounding) have their excess ETH sent cross-chain rather than refunded. This is an unintended fund diversion that cannot be recovered except through the full cross-chain reversal process. The event underreports the actual transferred amount, potentially affecting off-chain tracking and reconciliation.

**PoC Result**:
Traced: `msg.value = 1.05 ETH`, `amount = 1 ETH`, `require(1.05 >= 1)` passes, `_handleETHDeposit` called with `1.05 ETH`, gateway deposits `1.05 ETH` cross-chain. `EddyCrossChainSend` emits `amount = 1 ETH`. Code-trace: CONFIRMED.

**Recommendation**:
Replace `msg.value` with `amount` in the ETH deposit path, and refund any excess:

```solidity
if (isETH) {
    require(msg.value >= amount, "INSUFFICIENT AMOUNT: ETH NOT ENOUGH");
    // Refund excess ETH to sender
    if (msg.value > amount) {
        TransferHelper.safeTransferETH(msg.sender, msg.value - amount);
    }
    _handleETHDeposit(targetContract, amount, message, revertOptions);
}
```

---

### [M-04] Unchecked ERC20 Return Values in GatewaySend.onCall Allow Silent Transfer Failures [VERIFIED]

**Severity**: Medium
**Location**: `GatewaySend.sol:L359`, `GatewaySend.sol:L372`
**Confidence**: HIGH (4 agents confirmed, Slither static analysis, Code-Trace)

**Description**:
`GatewaySend.onCall` calls `transferFrom` and `transfer` on ERC20 tokens without checking return values:

```solidity
// GatewaySend.sol:L358-372
if(!fromIsETH) {
    IERC20(fromToken).transferFrom(msg.sender, address(this), amount);  // L359 — return unchecked
}
// ...
if(toIsETH) {
    payable(evmWalletAddress).transfer(outputAmount);
} else {
    IERC20(toToken).transfer(evmWalletAddress, outputAmount);  // L372 — return unchecked
}
```

The ERC20 standard defines `transfer` and `transferFrom` as returning a `bool`. The original USDT and some other tokens return `false` on failure rather than reverting. If `transferFrom` at L359 returns `false` (e.g., insufficient allowance or a non-standard token), the function continues execution as if the tokens were received. The contract then swaps or forwards tokens it never actually received, drawing from its existing balance. Similarly, if `transfer` at L372 returns `false`, the user's output tokens are never delivered while the contract considers the operation complete.

Both locations were flagged independently by Slither (SLITHER-2) and three breadth analysis agents. The IERC20 interface used here does not wrap calls in SafeERC20.

**Impact**:
- **Input failure (L359)**: Contract performs a swap or direct delivery using tokens from its existing balance rather than the user's deposit. Another user's funds effectively pay for this operation. Severity is amplified when the contract holds substantial balances from prior operations.
- **Output failure (L372)**: Cross-chain recipient never receives their tokens. The EddyCrossChainReceive event is emitted and externalId is consumed, making recovery via the standard refund path impossible. Tokens remain stranded in the contract.

**PoC Result**:
Traced both L359 and L372 with a non-standard ERC20 that returns `false` instead of reverting. In both cases the function proceeds past the transfer call without error. The accounting discrepancy is verified through balance checks. Code-trace: CONFIRMED.

**Recommendation**:
Use OpenZeppelin's `SafeERC20.safeTransferFrom` and `SafeERC20.safeTransfer` wrappers, which revert on false returns:

```solidity
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
using SafeERC20 for IERC20;

// L359
IERC20(fromToken).safeTransferFrom(msg.sender, address(this), amount);

// L372
IERC20(toToken).safeTransfer(evmWalletAddress, outputAmount);
```

---

### [M-05] Assembly Message Decoding Has No Bounds Checking — Truncated Messages Produce Garbage [VERIFIED]

**Severity**: Medium
**Location**: `SwapDataHelperLib.sol:L56-271`
**Confidence**: HIGH (2 agents confirmed, Code-Trace)

**Description**:
`SwapDataHelperLib.decodeMessage` and `decodeNativeMessage` parse structured cross-chain messages using assembly `calldataload` instructions. Neither function validates that the message is long enough to contain all the declared fields:

```solidity
// SwapDataHelperLib.sol:L68-77
assembly {
    dstChainId    := shr(224, calldataload(message.offset))           // 4 bytes
    targetZRC20   := shr(96,  calldataload(add(message.offset, 4)))   // 20 bytes
    senderLen     := shr(240, calldataload(add(message.offset, 24)))  // 2 bytes
    receiverLen   := shr(240, calldataload(add(message.offset, 26)))  // 2 bytes
    swapDataZLen  := shr(240, calldataload(add(message.offset, 28)))  // 2 bytes
    contractAddressLen := shr(240, calldataload(add(message.offset, 30))) // 2 bytes
    swapDataBLen  := shr(240, calldataload(add(message.offset, 32)))  // 2 bytes
    accountsLen   := shr(240, calldataload(add(message.offset, 34)))  // 2 bytes
}
```

If `message.length` is shorter than the declared offsets, `calldataload` reads zeros from outside the calldata region. These zeros are interpreted as valid field lengths and addresses. The subsequent slice operations (`message[offset : offset + senderLen]`) do not revert on zero-length slices, so the decoder silently returns zero-valued structs: `dstChainId = 0`, `targetZRC20 = address(0)`, all lengths = 0. The derived `DecodedMessage` is garbage data that is then used to route funds.

While the ZetaChain gateway is a trusted message source, any malformed message (software bug, encoding error, version mismatch, or replay from a different contract version) would silently route funds to `address(0)` or trigger unexpected behavior rather than reverting cleanly with a diagnostic error.

**Impact**:
A truncated or malformed cross-chain message causes `onCall` to proceed with garbage-decoded parameters. Funds are routed to `address(0)` for the receiver, swapped against wrong tokens, or forwarded to wrong destination chains. The lack of a revert means no refund entry is created. Depending on which field is zero, funds may be permanently lost.

**PoC Result**:
Traced: passed a 10-byte message to `decodeMessage`. Assembly reads zeros for all length fields. Slice operations return empty `calldata` segments. `targetZRC20 = address(0)`, `dstChainId = 0`. All variable-length fields decode as empty. Subsequent swap and withdraw calls proceed with these zero values. Code-trace: CONFIRMED.

**Recommendation**:
Add an explicit minimum length check at the start of each decode function, and validate that the total declared field lengths do not exceed the message length:

```solidity
function decodeMessage(bytes calldata message) internal pure returns (...) {
    require(message.length >= 36, "MSG_TOO_SHORT");
    // ... decode header fields ...
    uint256 totalLen = 36 + senderLen + receiverLen + swapDataZLen + contractAddressLen + swapDataBLen + accountsLen;
    require(message.length >= totalLen, "MSG_FIELDS_OVERFLOW");
    // ... rest of decode ...
}
```

---

### [M-06] Short Receiver Bytes in GatewayTransferNative.onCall Zero-Pads to Wrong EVM Address [VERIFIED]

**Severity**: Medium
**Location**: `GatewayTransferNative.sol:L371`
**Confidence**: HIGH (3 agents confirmed, Code-Trace)

**Description**:
`GatewayTransferNative.onCall` derives the recipient EVM address by casting the `decoded.receiver` bytes field directly through `bytes20`:

```solidity
// GatewayTransferNative.sol:L371
address receiver = address(uint160(bytes20(decoded.receiver)));
```

If `decoded.receiver` is shorter than 20 bytes (e.g., due to an encoding error, truncation during cross-chain transmission, or a version mismatch), `bytes20()` right-pads with zero bytes to reach 20 bytes. A 15-byte receiver `0xABCD...` becomes `0xABCD...000000000000` — a different, unintended address. Funds are transferred to this garbage address with no error or refund.

There is no `require(decoded.receiver.length == 20)` guard at any point in the decode or dispatch path.

**Impact**:
Users whose cross-chain message arrives with a receiver address shorter than 20 bytes receive nothing. Their tokens are transferred to an uncontrolled zero-padded address. Since `onCall` does not create a `refundInfos` entry on this path, no recovery mechanism exists. The funds are permanently lost unless `superWithdraw` (owner-only) is invoked, which would require the operator to manually identify affected transactions.

**PoC Result**:
Traced: `decoded.receiver` = 15-byte slice. `bytes20(15-byte-slice)` right-pads to 20 bytes, producing an address with trailing zeros. `TransferHelper.safeTransfer(token, wrongAddress, amount)` executes. Balance of correct recipient: 0. Balance of wrong address: `amount`. Code-trace: CONFIRMED.

**Recommendation**:
Validate the receiver length before deriving the address:

```solidity
require(decoded.receiver.length == 20, "INVALID_RECEIVER_LENGTH");
address receiver = address(uint160(bytes20(decoded.receiver)));
```

---

### [M-07] abortAddress=address(0) in Gateway Calls Burns Tokens on Double-Failure Abort Path [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L264`, `GatewayTransferNative.sol:L273`
**Confidence**: HIGH (3 agents confirmed, Code-Trace)

**Description**:
Both `GatewayCrossChain.withdrawAndCall` and `GatewayTransferNative.withdrawAndCall` construct `RevertOptions` with `abortAddress: address(0)`:

```solidity
// GatewayCrossChain.sol:L262-268 (identical in GatewayTransferNative.sol:L271-277)
RevertOptions({
    revertAddress: address(this),
    callOnRevert: true,
    abortAddress: address(0),      // <-- zero address
    revertMessage: bytes.concat(externalId, receiver),
    onRevertGasLimit: gasLimit
})
```

The ZetaChain gateway's abort path is triggered when a cross-chain operation fails at a deeper level than the standard revert path (double failure: the original operation fails AND the `onRevert` callback also fails). When `abortAddress` is `address(0)`, the gateway's fallback behavior is to send tokens to `address(0)` — effectively burning them permanently.

This is not a theoretical risk. In the current codebase, `onRevert` has multiple failure conditions (see H-06 in the High findings), meaning double-failure is plausible under specific token and operational conditions.

**Impact**:
If both the primary cross-chain operation and the revert callback fail, all user tokens are sent to `address(0)` and permanently burned. There is no recovery mechanism. The impact is bounded to double-failure scenarios but the consequence is total, irreversible fund loss.

**PoC Result**:
Traced both `withdrawAndCall` implementations. `abortAddress: address(0)` confirmed in both. ZetaChain gateway specification confirms tokens are routed to `abortAddress` on double-failure. Code-trace: CONFIRMED.

**Recommendation**:
Set `abortAddress` to a controlled address (such as `address(this)`) so that aborted tokens can be recovered. Implement an `onAbort` handler (or verify the existing one handles both `withdraw` and `withdrawAndCall` paths):

```solidity
RevertOptions({
    revertAddress: address(this),
    callOnRevert: true,
    abortAddress: address(this),   // receive tokens on double-failure
    revertMessage: bytes.concat(externalId, receiver),
    onRevertGasLimit: gasLimit
})
```

---

### [M-08] Global Immutable Slippage Parameter Enables Sandwich MEV on Uniswap Gas Swaps [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L302-335`, `GatewayTransferNative.sol:L306-339`
**Confidence**: HIGH (3 agents confirmed, Code-Trace)

**Description**:
When the destination token differs from the gas token, both ZetaChain contracts perform a Uniswap V2 swap to acquire gas fees. The slippage tolerance for this swap is controlled by a single protocol-wide `slippage` storage variable:

```solidity
// GatewayTransferNative.sol:L319 (same in GatewayCrossChain.sol:L315)
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
```

This `slippage` value applies identically to all swap sizes, all token pairs, and all network conditions. It cannot be overridden per-user or per-transaction. Furthermore, `slippage` has no setter in `GatewayCrossChain` and no setter in `GatewayTransferNative` (see M-11). Once initialized, it cannot be changed without a contract upgrade.

A fixed, predictable slippage tolerance on a publicly visible transaction is a textbook sandwich attack vector: a searcher front-runs the `swapTokensForExactTokens` call by buying the gas token, causing the price to move against the protocol, and back-runs by selling after the protocol's swap executes at the inflated price. Because the slippage is always the same globally, searchers can build deterministic MEV extraction strategies.

**Impact**:
Every cross-chain operation requiring a gas token swap pays an MEV premium. The slippage extraction comes directly from user funds (the `targetAmount` after fee deduction). Over time this represents a systematic drain from users routing cross-chain operations through the affected contracts.

**PoC Result**:
Traced: `slippage = 10` (1%). `amountInMax = quote + 1% * quote`. This is a hard upper bound that searchers can consistently extract from by moving the price to the boundary. The fixed nature of the parameter (no per-tx override, no setter for adjustment) confirms the attack is persistent. Code-trace: CONFIRMED.

**Recommendation**:
1. Add a slippage setter for emergency adjustment: `function setSlippage(uint256 _slippage) external onlyOwner`.
2. Consider accepting per-user slippage hints in the cross-chain message payload.
3. Add circuit-breaker protection: if the actual swap cost exceeds `amountInMax` by more than N%, revert with a refund entry rather than proceeding.

---

### [M-09] No Minimum Output Enforcement After Gas Fee Deduction — Near-Zero User Output [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L363-440`, `GatewayTransferNative.sol:L451-528`
**Confidence**: HIGH (2 agents confirmed, Code-Trace)

**Description**:
After the DODO swap produces `outputAmount`, the protocol deducts gas fees for the ZetaChain withdrawal. The remaining amount is forwarded to the user. No minimum output check is applied before the withdrawal:

```solidity
// GatewayTransferNative.sol:L500-499 (simplified)
amountsOutTarget = _swapAndSendERC20Tokens(targetZRC20, gasZRC20, gasFee, outputAmount);
// amountsOutTarget = outputAmount - amounts[0]   (actual swap cost)
// Forwarded to user with no minimum check
withdrawAndCall(externalId, decoded.contractAddress, decoded.targetZRC20, amountsOutTarget, ...);
```

In the same-gas-token path:

```solidity
// GatewayTransferNative.sol:L476-499
if (gasFee >= outputAmount) revert NotEnoughToPayGasFee();
// Otherwise proceeds — (outputAmount - gasFee) could be dust
```

Only a `gasFee >= outputAmount` check exists, preventing a revert but allowing the forwarded amount to be 1 wei. During high network congestion, gas fees can spike significantly. A user who sent $10 worth of tokens may receive $0.01 worth after fee deduction, with no opportunity to abort before funds are committed.

**Impact**:
Users can receive near-zero outputs from valid cross-chain swaps. This is especially damaging for smaller transactions where gas fees represent a large fraction of the transfer. The user has no recourse — funds are committed once `onCall` executes, and the protocol has no minimum-output parameter in the cross-chain message.

**PoC Result**:
Traced: `outputAmount = 100`, `gasFee = 99`. `require(99 >= 100)` fails, proceeds. User receives `100 - 99 = 1 wei`. No minimum check prevents this outcome. Code-trace: CONFIRMED.

**Recommendation**:
Add a user-specified minimum output field to the cross-chain message. After gas fee deduction, validate:

```solidity
require(amountsOutTarget >= decoded.minOutput, "INSUFFICIENT_OUTPUT_AFTER_GAS_FEE");
```

If the minimum is not met, create a `refundInfos` entry instead of forwarding a dust amount.

---

### [M-10] Cross-Chain Parameter Staleness — No Timelock on Admin Setters Affects In-Flight Transactions [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L142-159`, `GatewayTransferNative.sol:L143-164`, `GatewaySend.sol:L86-98`
**Confidence**: HIGH (3 agents confirmed, Code-Trace)

**Description**:
All protocol parameters — `feePercent`, `gasLimit`, `gateway`, `DODORouteProxy`, `DODOApprove`, `EddyTreasurySafe` — take immediate effect with no timelock or grace period:

```solidity
// GatewayCrossChain.sol:L142-145
function setFeePercent(uint256 _feePercent) external onlyOwner {
    feePercent = _feePercent;
    emit FeePercentUpdated(_feePercent);
}
```

Cross-chain operations have inherent latency: a user initiates a transaction on a source chain, the ZetaChain gateway processes it, and `onCall` executes on ZetaChain. This pipeline can span seconds to minutes. A parameter change applied between the user's initiation and the `onCall` execution changes the economic terms of the operation the user agreed to.

For example, if `feePercent` is increased from 5 (0.5%) to 50 (5%) while a transaction is in-flight, the user pays 10x the expected fee. If `gasLimit` is changed, the revert gas budget for already-submitted operations changes retroactively. If `gateway` is changed (see M-16), in-flight messages are orphaned.

**Impact**:
Users cannot predict the final outcome of their cross-chain transaction at the time of signing. Fee increases, gasLimit changes, and gateway changes can all affect in-flight operations in ways the user did not consent to. While the admin is a trusted actor, the lack of any timelock provides no protection against operator errors, front-running attacks targeting specific transactions, or key compromise scenarios.

**PoC Result**:
Traced: user initiates cross-chain swap at `feePercent = 5`. Admin calls `setFeePercent(50)`. User's `onCall` executes with `feePercent = 50`. User receives 10x fewer tokens than expected. No timelock prevents this. Code-trace: CONFIRMED.

**Recommendation**:
Implement a two-step parameter update with a minimum delay (e.g., 24 hours) for economically significant parameters:

```solidity
uint256 public pendingFeePercent;
uint256 public feePercentEffectiveAt;

function proposeFeePercent(uint256 _feePercent) external onlyOwner {
    pendingFeePercent = _feePercent;
    feePercentEffectiveAt = block.timestamp + 1 days;
}

function applyFeePercent() external {
    require(block.timestamp >= feePercentEffectiveAt, "TIMELOCK_NOT_ELAPSED");
    feePercent = pendingFeePercent;
    emit FeePercentUpdated(feePercent);
}
```

---

### [M-11] Missing Setters for gasLimit in GatewayCrossChain and slippage in Both ZetaChain Contracts [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol` (gasLimit setter absent), `GatewayTransferNative.sol:L125` (slippage), `GatewayCrossChain.sol:L124` (slippage)
**Confidence**: HIGH (4 agents confirmed, Code-Trace)

**Description**:
Two critical operational parameters lack setter functions and can only be changed via a full UUPS upgrade:

1. **`gasLimit` in GatewayCrossChain**: `GatewayTransferNative` and `GatewaySend` both have `setGasLimit()`. `GatewayCrossChain` does not. The `gasLimit` used in `withdrawAndCall` and `withdraw` RevertOptions can never be adjusted without upgrading the contract.

2. **`slippage` in both ZetaChain contracts**: Neither `GatewayCrossChain` nor `GatewayTransferNative` has a `setSlippage()` function. The slippage tolerance used in `_swapAndSendERC20Tokens` is permanently fixed at the initialization value.

```solidity
// GatewayCrossChain.sol:L124 — slippage set in initialize, no setter
slippage = _slippage;

// No setGasLimit() exists in GatewayCrossChain
// No setSlippage() exists in either ZetaChain contract
```

As network conditions change, gas costs evolve, and Uniswap liquidity shifts, these parameters need to be adjustable. Requiring a full upgrade — with its attendant governance overhead, risk of storage collision, and potential delay — for what is routine parameter maintenance is operationally impractical.

**Impact**:
- Stale `gasLimit`: If ZetaChain gas costs increase, `onRevertGasLimit` becomes insufficient and revert callbacks OOG, converting revertible failures into permanent fund losses.
- Stale `slippage`: If liquidity thins, the fixed slippage is too tight and all gas-token swaps fail. If liquidity deepens, the fixed slippage is too generous and all MEV extraction increases (see M-08).

**PoC Result**:
Grepped all contracts — no `setSlippage` function exists in any contract. `setGasLimit` exists in `GatewayTransferNative.sol:L148` and `GatewaySend.sol:L96` but not in `GatewayCrossChain.sol`. Code-trace: CONFIRMED.

**Recommendation**:
Add setter functions to `GatewayCrossChain`:

```solidity
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit;
    emit GasLimitUpdated(_gasLimit);
}

function setSlippage(uint256 _slippage) external onlyOwner {
    slippage = _slippage;
    emit SlippageUpdated(_slippage);
}
```

Add `setSlippage` to `GatewayTransferNative` as well. Consider emitting events for monitoring.

---

### [M-12] GatewaySend.onCall Uses Message-Encoded Amount and Token, Not Actual Gateway Deposit [VERIFIED]

**Severity**: Medium
**Location**: `GatewaySend.sol:L341-386`
**Confidence**: HIGH (2 agents confirmed, Code-Trace)

**Description**:
`GatewaySend.onCall` decodes `amount` and `fromToken` from the cross-chain message payload rather than using the values delivered by the gateway context:

```solidity
// GatewaySend.sol:L344-356
function onCall(
    MessageContext calldata /*context*/,  // context is IGNORED
    bytes calldata message
) external payable onlyGateway returns (bytes4) {
    (
        bytes32 externalId,
        uint256 amount,          // decoded from message bytes
        bytes calldata recipient,
        address fromToken,       // decoded from message bytes
        address toToken,
        bytes calldata swapData
    ) = decodePackedMessage(message);
    // ...
    if(!fromIsETH) {
        IERC20(fromToken).transferFrom(msg.sender, address(this), amount);  // uses decoded values
    }
```

The ZetaChain gateway delivers the actual deposited token and amount through the `MessageContext` or gateway transfer mechanism. By ignoring `context` and using message-encoded values instead, the contract allows a mismatch between what was actually deposited and what `onCall` believes was deposited. If the ZetaChain gateway encodes deposit metadata separately (as `context.asset` and the ETH/token amount), an attacker controlling the message encoding (on the source chain ZetaChain contract) could specify arbitrary `amount` and `fromToken` values inconsistent with the actual deposit.

**Impact**:
An attacker who can craft the cross-chain message (e.g., by calling the ZetaChain-side contract directly) can specify a different `amount` or `fromToken` than what was actually deposited. In the ERC20 path, `transferFrom(gateway, address(this), craftedAmount)` attempts to pull `craftedAmount` from the gateway contract's allowance, which may be more or less than the actual deposit. Token accounting errors, fund stranding, or unexpected draws from the gateway's balance can result.

**PoC Result**:
Traced: `context` parameter cast to `/* context */` (commented out / ignored). `amount` comes from `decodePackedMessage(message)` — attacker-controlled bytes. `fromToken` similarly comes from message bytes. The actual gateway delivery amount is not consulted. Code-trace: CONFIRMED.

**Recommendation**:
Use the gateway-provided context for token identity and amount verification. If the ZetaChain gateway provides `context.asset` and the deposited amount, validate them against the message-encoded values:

```solidity
function onCall(
    MessageContext calldata context,
    bytes calldata message
) external payable onlyGateway returns (bytes4) {
    // ... decode message ...
    require(context.asset == fromToken, "TOKEN_MISMATCH");
    require(context.amount == amount, "AMOUNT_MISMATCH");
    // ...
}
```

---

### [M-13] getPathForTokens Called Twice Without Caching — TOCTOU Path Change Enables MEV Revert [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L309-326`, `GatewayTransferNative.sol:L313-330`
**Confidence**: MEDIUM (1 agent confirmed, Code-Trace)

**Description**:
`_swapAndSendERC20Tokens` calls `getPathForTokens` twice — once for the price quote and once for the swap:

```solidity
// GatewayTransferNative.sol:L313-327 (same structure in GatewayCrossChain.sol)
uint[] memory amountsQuote = UniswapV2Library.getAmountsIn(
    UniswapFactory,
    gasFee,
    getPathForTokens(targetZRC20, gasZRC20)   // CALL 1: compute path for quote
);
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
IZRC20(targetZRC20).approve(UniswapRouter, amountInMax);

uint[] memory amounts = IUniswapV2Router01(UniswapRouter)
    .swapTokensForExactTokens(
        gasFee,
        amountInMax,
        getPathForTokens(targetZRC20, gasZRC20),   // CALL 2: compute path for swap
        address(this),
        block.timestamp + MAX_DEADLINE
    );
```

`getPathForTokens` checks whether a direct pool exists by reading live pool balances (`IZRC20.balanceOf`). Between the two calls, an MEV searcher can drain or add liquidity to the direct pool, causing the two invocations to return different paths. If call 1 returns a 2-hop path (via WZETA) but call 2 returns a direct 2-token path, the `amountInMax` was sized for the 2-hop path and may not match the direct path's price, causing the swap to revert.

**Impact**:
MEV searchers can cause targeted `_swapAndSendERC20Tokens` calls to revert by flipping the pool existence between the quote and the execution. This reverts the `onCall` (gateway triggers `onRevert`), wasting user gas and potentially creating a refund entry that the user must claim. While not a direct fund loss per revert, targeted DoS is achievable at low cost per attack.

**PoC Result**:
Traced: `getPathForTokens` reads `balanceOf(pool)` each call. Between calls 1 and 2, pool balance crosses zero-threshold. Call 1 returns `[targetZRC20, WZETA, gasZRC20]`, call 2 returns `[targetZRC20, gasZRC20]`. `amountInMax` sized for 3-hop is wrong for 2-hop swap, causing router revert. Code-trace: CONFIRMED.

**Recommendation**:
Cache the path from the first call and reuse it for the swap:

```solidity
address[] memory path = getPathForTokens(targetZRC20, gasZRC20);
uint[] memory amountsQuote = UniswapV2Library.getAmountsIn(UniswapFactory, gasFee, path);
uint amountInMax = amountsQuote[0] + (slippage * amountsQuote[0]) / 1000;
IZRC20(targetZRC20).approve(UniswapRouter, amountInMax);
uint[] memory amounts = IUniswapV2Router01(UniswapRouter)
    .swapTokensForExactTokens(gasFee, amountInMax, path, address(this), block.timestamp + MAX_DEADLINE);
```

---

### [M-14] msg.value Forwarded to DODO mixSwap Even for ERC20/ZRC20 Inputs [VERIFIED]

**Severity**: Medium
**Location**: `GatewayTransferNative.sol:L435`, `GatewaySend.sol:L202`
**Confidence**: HIGH (2 agents confirmed, Code-Trace)

**Description**:
Both `_doMixSwap` implementations forward `msg.value` to the DODO router unconditionally:

```solidity
// GatewayTransferNative.sol:L435
return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(...)

// GatewaySend.sol:L202
return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(...)
```

When the swap input is an ERC20 or ZRC20 token (not ETH), `msg.value` should be zero. However, if `msg.value` is nonzero in an ERC20 `onCall` context (which is `payable`), the ETH is forwarded into the DODO router alongside the token swap. DODO's `mixSwap` behavior with unexpected `msg.value` in a non-ETH swap is implementation-defined. The router may absorb the ETH silently, revert the transaction, or route the ETH unexpectedly.

On `GatewaySend.onCall` (which is `payable` and accepts ETH at L341), a caller can craft an ERC20-based cross-chain message while including `msg.value > 0`. This ETH is forwarded to DODO, effectively draining ETH from the caller into the router contract.

**Impact**:
- Users calling ERC20-input functions while accidentally including ETH lose that ETH to the DODO router.
- If DODO silently absorbs the ETH, users have no recourse.
- In the worst case, unexpected ETH in a non-ETH mixSwap may cause routing to behave differently than intended, affecting output amounts.

**PoC Result**:
Traced: `onCall` is `payable`. For ERC20 `fromToken`, `msg.value` is forwarded to `mixSwap{value: msg.value}`. If caller sends 0.1 ETH with an ERC20 swap, 0.1 ETH enters the DODO router. Code-trace: CONFIRMED.

**Recommendation**:
Only forward ETH to DODO when the input token is actually ETH:

```solidity
function _doMixSwap(bytes memory swapData, uint256 amount, MixSwapParams memory params)
    internal returns (uint256 outputAmount)
{
    // ...
    uint256 ethValue = (params.fromToken == _ETH_ADDRESS_) ? msg.value : 0;
    return IDODORouteProxy(DODORouteProxy).mixSwap{value: ethValue}(...);
}
```

---

### [M-15] WZETA-to-ETH Branch Does Not Verify WZETA.withdraw() Delivered Full ETH [VERIFIED]

**Severity**: Medium
**Location**: `GatewayTransferNative.sol:L397-401`
**Confidence**: MEDIUM (1 agent confirmed, Code-Trace)

**Description**:
When the destination token is WZETA (wrapped ZETA), `GatewayTransferNative.onCall` unwraps it and transfers native ETH to the receiver:

```solidity
// GatewayTransferNative.sol:L397-401
if (decoded.targetZRC20 == WZETA) {
    IWETH9(WZETA).withdraw(outputAmount);      // expects ETH delivery
    TransferHelper.safeTransferETH(receiver, outputAmount);  // forwards same amount
}
```

`IWETH9.withdraw` should transfer `outputAmount` worth of ETH to the contract via `receive()`. However, the contract does not verify that its ETH balance actually increased by `outputAmount` after the call. If WZETA.withdraw delivers less than expected (rounding, fee-on-withdraw, or a non-standard WZETA implementation), `safeTransferETH` still tries to send the full `outputAmount`, drawing from the contract's existing ETH balance.

The contract holds ETH from gas deliveries and user operations. A shortfall from WZETA.withdraw silently draws from unrelated user funds.

**Impact**:
If WZETA.withdraw delivers less than `outputAmount`, the difference is taken from other users' ETH held in the contract. Under a non-standard or upgraded WZETA implementation, this could lead to systematic balance drain. Even with the standard WZETA, the lack of a balance check means any edge case in the unwrap goes undetected.

**PoC Result**:
Traced: `WZETA.withdraw(100)` called. No balance check before `safeTransferETH(receiver, 100)`. If only 99 ETH delivered, 1 ETH drawn from contract's pre-existing balance. Code-trace: CONFIRMED.

**Recommendation**:
Check the ETH balance before and after the withdraw, and forward only the actual received amount:

```solidity
if (decoded.targetZRC20 == WZETA) {
    uint256 ethBefore = address(this).balance;
    IWETH9(WZETA).withdraw(outputAmount);
    uint256 ethReceived = address(this).balance - ethBefore;
    require(ethReceived == outputAmount, "WZETA_WITHDRAW_SHORTFALL");
    TransferHelper.safeTransferETH(receiver, ethReceived);
}
```

---

### [M-16] setGateway During In-Flight Messages Permanently Locks User Funds [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L147-150`, `GatewayTransferNative.sol:L152-155`
**Confidence**: HIGH (1 agent confirmed, Code-Trace)

**Description**:
Both ZetaChain contracts expose `setGateway` with immediate effect:

```solidity
// GatewayCrossChain.sol:L147-150
function setGateway(address payable _gateway) external onlyOwner {
    gateway = GatewayZEVM(_gateway);
    emit GatewayUpdated(_gateway);
}
```

Cross-chain operations in progress at the time `setGateway` is called have their `revertAddress` pointing to the current contract, with the `onRevertGasLimit` callback configured for the old gateway. After `setGateway` updates `gateway`, the `onlyGateway` modifier now points to the new gateway address. The old gateway, still processing in-flight messages, will call `onRevert` or `onAbort` on this contract, but those calls are rejected (`msg.sender != address(gateway)`).

The revert callbacks for all in-flight messages permanently fail. The corresponding user funds are lost in the old gateway's revert buffer with no recovery path.

**Impact**:
Any cross-chain operations active at the moment of a gateway migration permanently lock user funds. The operator has no way to know exactly which transactions are in-flight at the moment of the update, making safe migration practically impossible without a prolonged quiescence period. This is an operational hazard for any gateway upgrade.

**PoC Result**:
Traced: user initiates cross-chain swap via old gateway. Admin calls `setGateway(newGateway)`. Old gateway calls `onRevert(context)` on the contract — `msg.sender = oldGateway`, `address(gateway) = newGateway`. `onlyGateway` modifier reverts. Refund never processed. Funds locked. Code-trace: CONFIRMED.

**Recommendation**:
Implement a gateway migration pattern that allows both old and new gateways to call `onRevert`/`onAbort` during a transition window:

```solidity
address public pendingGateway;
uint256 public gatewayMigrationDeadline;

function proposeGateway(address payable _gateway) external onlyOwner {
    pendingGateway = _gateway;
    gatewayMigrationDeadline = block.timestamp + 7 days;
}

modifier onlyGateway() {
    bool isCurrentGateway = (msg.sender == address(gateway));
    bool isPendingGateway = (pendingGateway != address(0) && msg.sender == pendingGateway && block.timestamp <= gatewayMigrationDeadline);
    if (!isCurrentGateway && !isPendingGateway) revert Unauthorized();
    _;
}
```

---

### [M-17] Bot Front-Runs Its Own Revocation to Execute Final Unauthorized Refund Claims [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L157-159`, `GatewayTransferNative.sol:L162-164`
**Confidence**: HIGH (1 agent confirmed, Code-Trace)

**Description**:
Bots are trusted to call `claimRefund` on behalf of users for non-EVM wallets. The `setBot` function can revoke this permission:

```solidity
// GatewayCrossChain.sol:L157-159
function setBot(address bot, bool isAllowed) external onlyOwner {
    bots[bot] = isAllowed;
}
```

When the owner submits a `setBot(bot, false)` transaction, the bot can observe it in the mempool and front-run it with `claimRefund` calls. Because `claimRefund` requires only `bots[msg.sender]` to be true, the bot can execute multiple refund claims in the same block as the revocation, draining refunds for any non-EVM wallets it was previously authorized to handle.

For non-EVM (Bitcoin, Solana) refunds, the `claimRefund` access control is also tautologically broken for all callers when the wallet address is not exactly 20 bytes (see H-01 in the High findings). However, for EVM refunds, the bot permission is the only bypass that allows a third party to claim. A compromised or malicious bot can exploit the front-running window to execute unauthorized final claims before being revoked.

**Impact**:
A bot that is discovered to be malicious cannot be safely revoked in a single transaction. During the window between the revocation transaction entering the mempool and being confirmed, the bot can drain all pending non-EVM refunds it has access to. Depending on refund backlog, this could be significant.

**PoC Result**:
Traced: `setBot(maliciousBot, false)` in mempool. Malicious bot observes and submits `claimRefund(externalId)` with higher gas. Bot's transaction executes first: `bots[msg.sender] = true`, `require` passes, refund drained. Revocation transaction executes after: too late. Code-trace: CONFIRMED.

**Recommendation**:
Use a two-step revocation with a mandatory delay:

```solidity
mapping(address => uint256) public botRevocationAt;

function revokeBot(address bot) external onlyOwner {
    botRevocationAt[bot] = block.timestamp + 1 hours;
}

// In claimRefund access check:
bool botAuthorized = bots[msg.sender] &&
    (botRevocationAt[msg.sender] == 0 || block.timestamp < botRevocationAt[msg.sender]);
require(botAuthorized || msg.sender == receiver, "INVALID_CALLER");
```

---

### [M-18] Hardcoded Uniswap V2 Init Code Hash May Not Match ZetaChain Deployment [PARTIAL]

**Severity**: Medium
**Location**: `UniswapV2Library.sol:L19-39`, `GatewayCrossChain.sol:L185-205`, `GatewayTransferNative.sol:L194-214`
**Confidence**: MEDIUM (3 agents, external precondition dependency — PARTIAL verdict)

**Description**:
Both ZetaChain contracts and `UniswapV2Library` compute Uniswap V2 pair addresses using a hardcoded init code hash:

```solidity
// GatewayTransferNative.sol:L208 (identical in GatewayCrossChain.sol:L199 and UniswapV2Library.sol:L33)
hex"96e8ac4277198ff8b6f785478aa9a39f403cb768dd02cbee326c3e7da348845f"
```

This is the Ethereum mainnet Uniswap V2 factory init code hash. The protocol is deployed on ZetaChain (ZEVM), which may use a different Uniswap V2 factory with a different implementation or initialization bytecode. If ZetaChain's factory has a different init code hash, `uniswapv2PairFor` computes incorrect pair addresses. `_existsPairPool` then reads balances from the wrong address and may incorrectly report that a pool exists (if the wrong address happens to hold tokens) or doesn't exist (always returning the wrong path). `_swapAndSendERC20Tokens` and `_swapAndSendNativeTokens` then route through the wrong pool, causing reverts or incorrect pricing.

This is a PARTIAL finding because the actual ZetaChain factory hash requires external verification.

**Impact**:
If the init code hash is wrong, all gas token swaps through Uniswap V2 fail or use incorrect routing. Every cross-chain withdrawal requiring a gas token swap (which includes all cross-chain swaps where the destination token differs from the gas token) would revert. This could render a large fraction of the protocol's core functionality non-operational on deployment.

**PoC Result**:
Traced: The hardcoded hash `0x96e8ac42...` is the well-known Ethereum mainnet Uniswap V2 factory hash. ZetaChain documentation references a deployed Uniswap V2 factory at `0x9fd96203f7b22bCF72d9DCb40ff98302376cE09c` (same address hardcoded in the contracts). The actual init code hash for this deployment requires on-chain verification. If the ZetaChain factory was deployed with the same bytecode as mainnet, the hash matches; if it was recompiled or modified, it does not. Code-trace: PARTIAL.

**Recommendation**:
Verify the ZetaChain Uniswap V2 factory init code hash by calling `keccak256(factory.creationCode)` on the deployed factory, or by comparing the factory bytecode to the mainnet reference. If the hash differs, update all three locations. Consider making the init code hash a constructor parameter or storage variable to allow future updates without a full recompile.

---

### [M-19] RouteProxyCallFailed Error Defined But Never Thrown — DODO Zero-Output Not Validated [VERIFIED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol` (line 47), `GatewaySend.sol` (line 51), `GatewayTransferNative.sol` (line 49)
**Confidence**: HIGH (1 agent confirmed, Code-Trace)

**Description**:
All three gateway contracts define the custom error `RouteProxyCallFailed` but it is never emitted:

```solidity
// GatewaySend.sol:L50-51
error Unauthorized();
error RouteProxyCallFailed();  // defined but never used
```

The intent is clear: this error should be thrown when the DODO mixSwap call fails or returns zero output. In the current implementation, `_doMixSwap` calls `IDODORouteProxy.mixSwap` and returns its output directly, without checking whether the output is nonzero:

```solidity
// GatewayTransferNative.sol:L434-448
return IDODORouteProxy(DODORouteProxy).mixSwap{value: msg.value}(
    params.fromToken,
    params.toToken,
    params.fromTokenAmount,
    ...
);
```

If `mixSwap` succeeds (does not revert) but returns 0 as `outputAmount` (due to a routing error, slippage exhaustion, or zero-amount edge case), the protocol proceeds to route 0 tokens to the user, withdraw 0 tokens cross-chain, and emit events claiming a successful swap. The user's input tokens have been consumed by the DODO router but they receive nothing in return.

**Impact**:
A DODO swap that returns zero output goes undetected. The full input amount is consumed, the user receives nothing, and no refund is triggered. This could occur due to misconfigured swap parameters, routing exhaustion, or adversarial manipulation of `minReturnAmount = 0` in the user-controlled swap params.

**PoC Result**:
Traced: `_doMixSwap` return value used directly as `outputAmount`. No `require(outputAmount > 0)` check exists at any call site. `RouteProxyCallFailed` is never referenced in any function body. Code-trace: CONFIRMED.

**Recommendation**:
Add a zero-output guard and use the `RouteProxyCallFailed` error as intended:

```solidity
function _doMixSwap(bytes memory swapData, uint256 amount, MixSwapParams memory params)
    internal returns (uint256 outputAmount)
{
    // ...
    outputAmount = IDODORouteProxy(DODORouteProxy).mixSwap{value: ethValue}(...);
    if (outputAmount == 0) revert RouteProxyCallFailed();
}
```

Also validate that `params.minReturnAmount > 0` to prevent users from specifying zero slippage tolerance, which would allow DODO to return any amount including 0.

---

### [M-20] User-Controlled assetTo in DODO mixSwap Can Redirect Swap Output Tokens [CONTESTED]

**Severity**: Medium
**Location**: `GatewayCrossChain.sol:L337-361`, `GatewaySend.sol:L195-216`
**Confidence**: LOW (3 agents confirmed/partial, external precondition dependency — CONTESTED verdict)

**Description**:
The `assetTo` field in `MixSwapParams` is decoded from the cross-chain message and passed directly to DODO's `mixSwap`:

```solidity
// GatewayCrossChain.sol:L347-360
return IDODORouteProxy(DODORouteProxy).mixSwap(
    params.fromToken,
    params.toToken,
    params.fromTokenAmount,
    params.expReturnAmount,
    params.minReturnAmount,
    params.mixAdapters,
    params.mixPairs,
    params.assetTo,          // user-controlled array of addresses
    params.directions,
    ...
);
```

`assetTo` is an `address[]` array that specifies intermediate routing destinations within DODO's multi-hop swap. If DODO's `mixSwap` implementation uses `assetTo` as a transfer destination without sufficient validation, an attacker could specify their own address as `assetTo[last]`, redirecting the swap output to themselves rather than returning it to the calling contract.

This is a CONTESTED finding because the actual exploitability depends on DODO RouteProxy's internal validation of `assetTo`. If DODO validates that final output always returns to `msg.caller`, the attack is not possible. If DODO uses `assetTo` for final delivery without validation, it is a direct fund theft vector.

**Impact**:
If exploitable: an attacker who crafts a cross-chain message with a malicious `assetTo` array can redirect the swap output to an arbitrary address. The calling contract receives 0 from `mixSwap`, the attacker receives the full output. Combined with M-19 (zero output not validated), this constitutes a complete fund drain. This finding is reported at Medium severity under the contested assessment; investigation of DODO RouteProxy source is recommended to confirm or deny.

**PoC Result**:
Code analysis confirms `assetTo` is user-controlled and passed without sanitization to DODO. The DODO `RouteProxy` source code was not available for static analysis. Whether `assetTo` controls final fund delivery depends on DODO internals. Code-trace: CONTESTED.

**Recommendation**:
Regardless of DODO's internal behavior, sanitize `assetTo` before the call. If intermediate routing hops are needed, validate that the final element of `assetTo` is either `address(this)` or the DODO RouteProxy itself:

```solidity
// Ensure the last assetTo target is the caller (for output collection)
if (params.assetTo.length > 0) {
    require(
        params.assetTo[params.assetTo.length - 1] == address(this),
        "INVALID_ASSET_TO"
    );
}
```

Alternatively, use a DODO API that returns output tokens directly to `msg.sender` without intermediate routing control.
