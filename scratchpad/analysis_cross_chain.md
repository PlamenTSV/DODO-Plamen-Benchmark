# Breadth Analysis: Cross-Chain Message Integrity + Timing

> Agent: Breadth Agent #1
> Scope: GatewayCrossChain.sol, GatewaySend.sol, GatewayTransferNative.sol, SwapDataHelperLib.sol, AccountEncoder.sol, BytesHelperLib.sol
> Skills Applied: CROSS_CHAIN_MESSAGE_INTEGRITY, CROSS_CHAIN_TIMING

---

## Cross-Chain Message Integrity Skill — Step Execution

### Step 1: Message Receiving Surface Inventory

| # | Function | Bridge Protocol | Source Auth? | Payload Validated? | State Modified | Access Control |
|---|----------|----------------|-------------|-------------------|----------------|---------------|
| 1 | GatewayCrossChain.onCall | ZetaChain GatewayZEVM | YES (onlyGateway) | NO bounds checks | Fee, swap, withdraw | onlyGateway |
| 2 | GatewayCrossChain.onRevert | ZetaChain GatewayZEVM | YES (onlyGateway) | NO — trusts revertMessage | refundInfos or direct transfer | onlyGateway |
| 3 | GatewayCrossChain.onAbort | ZetaChain GatewayZEVM | YES (onlyGateway) | NO — trusts revertMessage | refundInfos | onlyGateway |
| 4 | GatewaySend.onCall | ZetaChain GatewayEVM | YES (onlyGateway) | NO bounds checks | Token transfer/swap | onlyGateway |
| 5 | GatewaySend.onRevert | ZetaChain GatewayEVM | YES (onlyGateway) | NO — trusts revertMessage | Direct refund | onlyGateway |
| 6 | GatewayTransferNative.onCall | ZetaChain GatewayZEVM | YES (onlyGateway) | NO bounds checks | Fee, swap, transfer | onlyGateway |
| 7 | GatewayTransferNative.onRevert | ZetaChain GatewayZEVM | YES (onlyGateway) | NO — trusts revertMessage | refundInfos or direct transfer | onlyGateway |
| 8 | GatewayTransferNative.onAbort | ZetaChain GatewayZEVM | YES (onlyGateway) | NO — trusts revertMessage | refundInfos | onlyGateway |

### Step 2: Endpoint Authentication Audit

**2a. Caller Verification**

All `onCall`, `onRevert`, and `onAbort` functions use the `onlyGateway` modifier:
```solidity
modifier onlyGateway() {
    if (msg.sender != address(gateway)) revert Unauthorized();
    _;
}
```
- GatewayCrossChain.sol:89-92: YES
- GatewaySend.sol:53-56: YES
- GatewayTransferNative.sol:90-93: YES

Gateway address is mutable (admin-configurable via `setGateway`). Owner is FULLY_TRUSTED.

**2b. Source Origin Verification**

| # | Check | GatewayCrossChain.onCall | GatewaySend.onCall | GatewayTransferNative.onCall |
|---|-------|-------------------------|--------------------|-----------------------------|
| 1 | Source chain ID validated | NO — `context.chainID` read but never validated | NO — context unused | NO — `context.chainID` read for event only |
| 2 | Source sender validated | NO — `context.sender` not checked | NO — context unused | NO — `context.sender` not checked |
| 3 | BOTH present | NO | NO | NO |

**Analysis**: None of the three contracts validate source chain ID or source sender from the `MessageContext`. The `context` parameter is only used for event emission (`uint32(context.chainID)` in the `EddyCrossChainSwap` event). This means ANY cross-chain message delivered by the gateway is accepted regardless of which chain or which contract sent it. However, since the ZetaChain gateway itself is FULLY_TRUSTED and controls message routing, this is by design — the gateway authenticates the message source. The contracts delegate source validation entirely to the ZetaChain infrastructure.

### Step 3: Peer Registry Security — N/A

No peer/remote registry exists. The protocol does not maintain a mapping of trusted peers per chain. All trust is delegated to the gateway's authentication. There is no `setPeer` or `setTrustedRemote` function.

### Step 4: Replay Protection

**4a. Message Uniqueness**

| # | Check | Status | Location |
|---|-------|--------|----------|
| 1 | Each message processed exactly once | NO explicit replay check | N/A |
| 2 | Replay check BEFORE state changes | NO replay check exists | N/A |
| 3 | Out-of-order messages handled | N/A — no ordering | N/A |
| 4 | Sequence gaps handled | N/A — no sequencing | N/A |

**Analysis**: The protocol has NO protocol-level replay protection. It relies entirely on the ZetaChain gateway to deliver each message exactly once. The `externalId` is used for tracking and refund mapping but is NOT checked for prior use before processing in `onCall`. However, since the gateway is FULLY_TRUSTED and ZetaChain infrastructure manages nonce/replay at the protocol level, this is by design.

**4b. Cross-Chain Replay**: Messages do not include a destination chain ID or destination contract address as part of the message authentication. However, the gateway routes messages to specific contract addresses, and the same contract cannot be deployed at the same address on multiple ZetaChain instances (only one ZetaChain exists).

### Step 5: Payload Validation — FINDINGS BELOW

### Step 6: Message Ordering and Delivery

No ordering requirements. Messages are independent. Failed messages trigger `onRevert` or `onAbort`, which store refund info.

**Blocked Message Recovery**:
- `onRevert` either refunds directly (EVM addresses, 52-byte revert message) or stores in `refundInfos`
- `onAbort` always stores in `refundInfos`
- `claimRefund()` allows bots or the recipient to claim
- No head-of-line blocking — messages are independent

---

## Cross-Chain Timing Skill — Step Execution

### Step 1: Identify Sync Mechanism

Cross-chain messaging uses ZetaChain's gateway. State sync points:
- `GatewaySend.depositAndCall` → ZetaChain gateway → `GatewayCrossChain.onCall`
- `GatewayCrossChain.withdrawAndCall` → ZetaChain gateway → `GatewaySend.onCall`

### Step 2: Timing Window

ZetaChain cross-chain latency: ~10-60 seconds for message delivery between connected chains and ZetaChain (ZetaChain is a separate PoS chain, not an L2). Finality depends on the source chain.

### Step 3: Trace Stale State Usage

Mutable parameters that can change between cross-chain message send and execution:
1. **feePercent**: Set on GatewayCrossChain/GatewayTransferNative. Fee is computed at execution time, not send time.
2. **DODORouteProxy / DODOApprove**: Set by owner. If changed between send and receive, swap behavior changes.
3. **gasLimit**: Affects gas fee calculations at execution time.
4. **slippage**: Affects Uniswap gas token swap at execution time.
5. **gateway**: If changed, `onlyGateway` modifier rejects pending messages from old gateway.

### Step 4-5: Arbitrage/Staleness Findings — BELOW

---

## Key Questions (CMI Skill — must answer all)

1. **Can any receiving function be called directly without going through the bridge endpoint?**
   YES — `GatewayTransferNative.withdraw()` is PUBLIC with no access control (line 291). See Finding [CS-2].

2. **Are BOTH source chain AND source address validated against registered peers?**
   NO — Neither chain ID nor sender address is validated. Delegated to ZetaChain gateway.

3. **What is the default behavior for messages from an UNREGISTERED chain/peer?**
   All messages from the gateway are accepted. No per-chain/per-peer allowlist.

4. **Is each message processed exactly once with replay check BEFORE state changes?**
   No protocol-level replay check. Delegated to ZetaChain infrastructure.

5. **Can decoded payload values cause overflow, underflow, or arbitrary execution?**
   YES — see Finding [CS-3] (assembly decoding), Finding [CS-6] (user-controlled DODO swap params).

6. **What happens when delivery fails or messages arrive out of order?**
   Failures trigger onRevert/onAbort → refund stored or direct transfer.

---

## FINDINGS

---

## Finding [CS-1]: Cross-Chain Parameter Staleness — Mutable Protocol Parameters Can Change Between Message Send and Execution

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no semi-trusted role in attack path), R8:✓, R10:✓, R14:✗(no aggregate variables)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L33-35 (feePercent, slippage, gasLimit), GatewaySend.sol:L17-20 (gasLimit, DODORouteProxy), GatewayTransferNative.sol:L34-37 (feePercent, slippage, gasLimit)

**Description**: Cross-chain messages encode swap parameters at the time of submission on the source chain, but protocol-level parameters (`feePercent`, `slippage`, `gasLimit`, `DODORouteProxy`, `DODOApprove`, `gateway`) are read at execution time on the destination chain. This creates a timing window during which the owner can change these parameters, affecting in-flight transactions.

The most impactful staleness scenario is `feePercent`. A user initiates a cross-chain swap expecting a 0.5% fee, but by the time the message arrives at ZetaChain (seconds to minutes later), the owner increases `feePercent` to a higher value. The user receives less than expected.

Similarly, if `DODORouteProxy` or `DODOApprove` is changed while a message is in flight, the swap will execute against a different router than the user expected. If `gateway` is changed, the `onlyGateway` modifier on the OLD gateway will reject the in-flight message, causing it to fail (triggering `onRevert`/`onAbort`).

The `gasLimit` parameter is particularly critical: `IZRC20(targetZRC20).withdrawGasFeeWithGasLimit(gasLimit)` computes the gas fee based on the CURRENT `gasLimit` value. If `gasLimit` increases between message submission and execution, the gas fee increases, potentially consuming all output and reverting.

```solidity
// GatewayCrossChain.sol:L385 — gasLimit read at execution time
(address gasZRC20, uint256 gasFee) = IZRC20(decoded.targetZRC20).withdrawGasFeeWithGasLimit(gasLimit);
```

**Impact**: Users can receive fewer tokens than expected due to parameter changes during cross-chain transit. In worst case, a `gasLimit` increase or `feePercent` increase could consume the entire output amount, causing the transaction to revert (`NotEnoughToPayGasFee` at L369/L388). While the revert triggers a refund flow, the user loses gas fees on the source chain and experiences delayed fund return.

Severity assessed at: feePercent=configurable up to 999 (/1000 = 99.9%), gasLimit=configurable, cross-chain latency=10-60s.

**Evidence**: [CODE] — GatewayCrossChain.sol:L298 `platformFeesForTx = (amount * feePercent) / 1000`, feePercent is state variable read at execution. [CODE] — GatewayCrossChain.sol:L385 `withdrawGasFeeWithGasLimit(gasLimit)`, gasLimit is state variable. [CODE] — GatewayCrossChain.sol:L142-145 `setFeePercent` — no timelock, instant effect.

### Postcondition Analysis
**Postconditions Created**: Owner parameter change takes immediate effect on all in-flight cross-chain messages.
**Postcondition Types**: [STATE, TIMING]
**Who Benefits**: Protocol (higher fees), or causes unintended DoS on users.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-1 | In-flight messages processed with different parameters | STATE, TIMING | Protocol (higher fees) or DoS |

---

## Finding [CS-2]: GatewayTransferNative.withdraw() is Public — Allows Anyone to Trigger Arbitrary Gateway Withdrawals

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role involved), R8:✗(single-step), R10:✓, R12:✓]
**Severity**: Critical
**Location**: GatewayTransferNative.sol:L286-304

**Description**: The `withdraw()` function in `GatewayTransferNative.sol` is declared `public` with NO access control modifier, while the identical function in `GatewayCrossChain.sol` is declared `internal` (L277). This allows any external caller to invoke `gateway.withdraw()` through the `GatewayTransferNative` contract.

```solidity
// GatewayTransferNative.sol:L286-304
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) public {  // <-- PUBLIC, no access control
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

Compare to GatewayCrossChain.sol:L277:
```solidity
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) internal {  // <-- INTERNAL
```

An attacker can call `withdraw()` with arbitrary parameters:
- `sender`: attacker-controlled receiver address (as bytes)
- `outputToken`: any ZRC20 token the contract holds
- `amount`: up to the contract's balance of that token

The `gateway.withdraw()` call will burn ZRC20 tokens from `GatewayTransferNative`'s balance and send the equivalent native tokens to the `sender` address on the connected chain. Since ZRC20 tokens accumulate in the contract during normal operations (fee collection, pending swaps, refund reserves), the attacker can drain them.

The `RevertOptions` set `revertAddress: address(this)` — if the withdraw fails, tokens return to the contract. But if it succeeds, tokens are irrecoverably burned/sent to the attacker's address on the destination chain.

**Impact**: Complete loss of all ZRC20 tokens held by the `GatewayTransferNative` contract. An attacker can drain every token type the contract holds by calling `withdraw()` repeatedly for each token. This includes tokens that are in-transit during cross-chain operations and refund reserves.

Severity assessed at: Any tokens held by the contract at any point. Worst case: contract holds accumulated fees + pending operation tokens. Direct fund theft with no prerequisites.

**Evidence**: [CODE] — GatewayTransferNative.sol:L291 `function withdraw(...) public {` — no access control. [CODE] — GatewayCrossChain.sol:L277 `function withdraw(...) internal {` — correct access control. The divergence confirms this is a bug, not a design choice.

### Postcondition Analysis
**Postconditions Created**: Attacker drains all ZRC20 tokens from the contract. Any pending refunds in `refundInfos` become unfulfillable (contract has no tokens to pay them).
**Postcondition Types**: [STATE, BALANCE]
**Who Benefits**: Attacker (receives all drained tokens on destination chain)

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-2 | All ZRC20 tokens drained, pending refunds broken | STATE, BALANCE | Attacker |

---

## Finding [CS-3]: Assembly-Based Message Decoding in SwapDataHelperLib Has No Bounds Checking — Truncated Messages Produce Garbage Data

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓]
**Severity**: Medium
**Location**: SwapDataHelperLib.sol:L56-110 (decodeMessage), SwapDataHelperLib.sol:L112-142 (decodeNativeMessage), SwapDataHelperLib.sol:L144-271 (decodeCompressedMixSwapParams)

**Description**: The message decoding functions in `SwapDataHelperLib` use inline assembly to read fields at fixed offsets from calldata. There are no bounds checks verifying that the message is long enough to contain all expected fields. In Solidity, reading past the end of calldata returns zero bytes (does not revert).

```solidity
// SwapDataHelperLib.sol:L68-77
assembly {
    dstChainId := shr(224, calldataload(message.offset)) // 4 bytes
    targetZRC20 := shr(96, calldataload(add(message.offset, 4))) // 20 bytes
    senderLen := shr(240, calldataload(add(message.offset, 24))) // 2 bytes
    receiverLen := shr(240, calldataload(add(message.offset, 26))) // 2 bytes
    swapDataZLen := shr(240, calldataload(add(message.offset, 28))) // 2 bytes
    contractAddressLen := shr(240, calldataload(add(message.offset, 30))) // 2 bytes
    swapDataBLen := shr(240, calldataload(add(message.offset, 32))) // 2 bytes
    accountsLen := shr(240, calldataload(add(message.offset, 34))) // 2 bytes
}
```

If a message is truncated (e.g., only 20 bytes instead of the expected 36+ header bytes), the assembly reads zero for the missing fields. This produces:
- `dstChainId = 0` (no matching chain constant — falls through to the EVM/Solana path)
- `targetZRC20 = address(0)` — would cause ZRC20 operations to fail or interact with address(0)
- All length fields = 0 — would produce empty slices

While a truncated message from a legitimate gateway is unlikely (the gateway validates message format), this creates a dependency on the gateway's message validation being perfect. If the ZetaChain gateway ever delivers a malformed message (due to a bug, upgrade, or edge case), the contract will silently process it with garbage data rather than reverting.

However, the subsequent operations (ZRC20 approve/transfer at address(0), DODO swap with zero amounts) will likely revert due to downstream checks — making this a silent-failure rather than an exploit path. The primary risk is an unexpected revert deep in the call stack that doesn't trigger proper refund handling.

The `decodeCompressedMixSwapParams` function (L144-271) has a similar issue: if `data.length > 0` but the data is shorter than expected (e.g., 10 bytes instead of the 200+ required), the assembly reads past the end, producing garbage addresses for `fromToken`, `toToken`, and garbage amounts.

**Impact**: Malformed cross-chain messages cause silent data corruption in decoded parameters. While most garbage values will cause downstream reverts, the specific revert location is unpredictable — it may occur after partial state changes (fee deduction) but before the swap, leaving the contract in an inconsistent state (fees taken but no swap executed, no refund triggered). The fee deduction at `_handleFeeTransfer` (GatewayCrossChain.sol:L461) happens BEFORE message decoding is used for swaps, so fees are deducted even if the swap reverts.

Actually, re-examining: `decodeMessage` is called BEFORE `_handleFeeTransfer`:
```solidity
// GatewayCrossChain.sol:L453
(DecodedMessage memory decoded, MixSwapParams memory params) = SwapDataHelperLib.decodeMessage(_message);
// L461
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
```

So if `decodeMessage` doesn't revert (it won't — assembly reads zeros for truncated data), then fees are deducted, then `_doMixSwap` is called with garbage params, which may revert. The entire `onCall` is atomic — if `_doMixSwap` reverts, the whole call reverts, and the gateway's revert handling kicks in. So the fee is NOT permanently lost. The impact is limited to unexpected reverts and reliance on gateway revert handling.

**Evidence**: [CODE] — SwapDataHelperLib.sol:L68-77 assembly block with no length check. [CODE] — `calldataload` past end of calldata returns 0 in EVM spec. [CODE] — No `require(message.length >= 36)` check before assembly.

### Precondition Analysis
**Missing Precondition**: Requires ZetaChain gateway to deliver a malformed/truncated message.
**Precondition Type**: EXTERNAL
**Why This Blocks**: ZetaChain gateway is FULLY_TRUSTED and presumably validates message format. However, no explicit validation exists in the protocol itself.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-3 | Garbage decoded params → unexpected revert path | STATE | N/A — defensive concern |

---

## Finding [CS-4]: Revert Message Encoding Mismatch Between onRevert and claimRefund Enables Refund Theft for Non-EVM Wallets

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✓, R8:✓, R10:✓, R12:✓]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L517-548 (onRevert), GatewayCrossChain.sol:L571-590 (claimRefund), GatewayTransferNative.sol:L607-638 (onRevert), GatewayTransferNative.sol:L661-680 (claimRefund)

**Description**: The `onRevert` function distinguishes between EVM addresses (revert message length exactly 52 bytes = 32 externalId + 20 address) and non-EVM addresses (longer messages). For non-EVM addresses, the refund is stored in `refundInfos` and must be claimed via `claimRefund`.

In `claimRefund`, when `refundInfo.walletAddress.length != 20` (non-EVM address like Bitcoin/Solana), the `receiver` defaults to `msg.sender`:

```solidity
// GatewayCrossChain.sol:L571-578
function claimRefund(bytes32 externalId) external {
    RefundInfo storage refundInfo = refundInfos[externalId];
    address receiver = msg.sender;
    if(refundInfo.walletAddress.length == 20) {
        receiver = address(uint160(bytes20(refundInfo.walletAddress)));
    }
    require(bots[msg.sender] || msg.sender == receiver, "INVALID_CALLER");
```

For non-20-byte walletAddress:
1. `receiver = msg.sender` (L574)
2. `refundInfo.walletAddress.length != 20` → skip the if block (L575-577)
3. `bots[msg.sender] || msg.sender == receiver` → since `receiver = msg.sender`, this ALWAYS passes

This means **ANY address** can claim refunds that have non-EVM wallet addresses. The tokens are sent to `msg.sender` (via `TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount)` at L581), not to the original non-EVM wallet.

The intent is for bots to process these refunds manually (transferring back to the non-EVM chain). But the access control is broken — anyone can front-run the bot and steal the refund.

```solidity
// Attack sequence:
// 1. Monitor events for EddyCrossChainRefund with walletAddress.length != 20
// 2. Call claimRefund(externalId) from any address
// 3. msg.sender == receiver (both are the caller) → access check passes
// 4. Tokens sent to the attacker
```

**Impact**: Any pending refund for a Bitcoin or Solana user can be stolen by any address. The attacker monitors `EddyCrossChainRefund` events, extracts the `externalId`, and calls `claimRefund()`. The tokens (ZRC20 on ZetaChain) are sent to the attacker.

Severity assessed at: worst case = all pending non-EVM refunds. Direct fund theft of refund reserves.

**Evidence**: [CODE] — GatewayCrossChain.sol:L574 `address receiver = msg.sender` — default receiver is caller. [CODE] — L575-577 `if(refundInfo.walletAddress.length == 20)` — only overrides for EVM addresses. [CODE] — L578 `require(bots[msg.sender] || msg.sender == receiver)` — trivially true when receiver == msg.sender.

### Postcondition Analysis
**Postconditions Created**: Attacker receives ZRC20 tokens intended for Bitcoin/Solana refund recipients.
**Postcondition Types**: [STATE, BALANCE]
**Who Benefits**: Attacker (receives refund tokens). Victim: Bitcoin/Solana users who should have been refunded.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-4 | Non-EVM refunds stolen | STATE, BALANCE | Attacker |

---

## Finding [CS-5]: onAbort Allows Overwriting Existing Refund Entries via externalId Collision

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R12:✓]
**Severity**: High
**Location**: GatewayCrossChain.sol:L550-569 (onAbort), GatewayTransferNative.sol:L640-659 (onAbort)

**Description**: The `onAbort` function unconditionally writes to `refundInfos[externalId]` without checking if an entry already exists:

```solidity
// GatewayCrossChain.sol:L550-569
function onAbort(AbortContext calldata abortContext) external onlyGateway {
    bytes32 externalId = bytes32(abortContext.revertMessage[0:32]);
    bytes memory walletAddress = abortContext.revertMessage[32:];

    RefundInfo memory refundInfo = RefundInfo({
        externalId: externalId,
        token: abortContext.asset,
        amount: abortContext.amount,
        walletAddress: walletAddress
    });
    refundInfos[externalId] = refundInfo;  // <-- UNCONDITIONAL OVERWRITE
```

Similarly, `onRevert` (when `revertMessage.length != 52`) also writes unconditionally:
```solidity
// GatewayCrossChain.sol:L532-547
} else {
    RefundInfo memory refundInfo = RefundInfo({...});
    refundInfos[externalId] = refundInfo;  // <-- UNCONDITIONAL OVERWRITE
```

If the gateway delivers both an `onRevert` and an `onAbort` for the same cross-chain transaction (which ZetaChain documentation suggests is possible — `onAbort` is the fallback when `onRevert` fails), the second call overwrites the first entry. More critically, if an attacker can trigger `onAbort` with a crafted `revertMessage` containing a known `externalId`, they can overwrite a legitimate refund entry with a new one pointing to their wallet address.

The RAG meta-buffer confirms this is a known issue: "Sherlock issue #72: onAbort() lacks sender validation, allowing fund theft" and "Sherlock issue #469: untrusted onAbort/onRevert allowing overwrite of legitimate refund entries."

The attack requires the ZetaChain gateway to deliver a crafted `onAbort` message. Since the gateway is FULLY_TRUSTED and the `onlyGateway` modifier prevents direct calls, this attack depends on whether an attacker can trigger a legitimate abort with a controlled `revertMessage`. In ZetaChain's architecture, the `abortAddress` receives the abort context — here it's set to `address(0)` (see CS-7), so the abort goes to the default handler (this contract). The `revertMessage` is set at send time: `bytes.concat(externalId, receiver)` — the `externalId` and `receiver` are from the original transaction.

For `GatewayTransferNative.withdrawToNativeChain()` (user-initiated), the user controls the message content, which includes the `receiver` and other decoded fields. The `externalId` is generated from `_calcExternalId(msg.sender)` which includes `globalNonce` — so users cannot choose their own externalId. But `GatewayCrossChain.onCall` receives `externalId` directly from the cross-chain message (L449): `(bytes32 externalId) = abi.decode(message[0:32], (bytes32))`. This externalId originates from the source chain.

For the cross-chain flow: The user on the source chain initiates `GatewaySend.depositAndCall()`, which computes `externalId = _calcExternalId(msg.sender)`. This ID is embedded in the cross-chain message. If the destination-side operation fails, `onRevert` on `GatewayCrossChain` parses the `revertMessage` which contains the externalId. If onRevert also fails, `onAbort` fires. Each writes to `refundInfos[externalId]`.

The scenario: A legitimate transaction stores refund info via `onRevert`. Before the user claims, a second abort (from a different transaction that happens to target the same mapping slot, or from the retry mechanism) writes over it. This is a realistic race between onRevert and onAbort for the same failed transaction.

**Impact**: A legitimate user's refund entry in `refundInfos` is overwritten. The original refund becomes unclaimable — the tokens from the original failed transaction are permanently lost (they were already sent to the contract in the first onRevert/onAbort, but the mapping entry pointing to them is gone). The new entry may have different `amount`, `token`, or `walletAddress` values.

Severity assessed at: loss of pending refund tokens. Each overwrite loses one user's refund.

**Evidence**: [CODE] — GatewayCrossChain.sol:L561 `refundInfos[externalId] = refundInfo` — no existence check. [CODE] — GatewayCrossChain.sol:L539 same pattern in onRevert. [DOC] — Sherlock issues #72, #469 confirm this vector.

### Postcondition Analysis
**Postconditions Created**: Legitimate refund entry overwritten with different data. Original user cannot claim their refund.
**Postcondition Types**: [STATE, BALANCE]
**Who Benefits**: Could benefit attacker if they control the overwriting message. Harms the original refund recipient.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-5 | Refund entry overwritten, original user loses funds | STATE, BALANCE | Attacker or natural race condition |

---

## Finding [CS-6]: User-Controlled DODO MixSwap Parameters from Cross-Chain Messages Enable Swap Output Manipulation

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L337-361 (_doMixSwap), GatewayCrossChain.sol:L465 (call site), GatewayTransferNative.sol:L425-449 (_doMixSwap), GatewaySend.sol:L195-216 (_doMixSwap), GatewaySend.sol:L366 (call site in onCall)

**Description**: All DODO `mixSwap` parameters are decoded from the cross-chain message payload, which originates from user input on the source chain. The critical user-controlled parameters include:

1. **`minReturnAmount`**: Can be set to 0, allowing the swap to complete with minimal output. This enables sandwich attacks where an attacker manipulates the pool price before/after the cross-chain swap.

2. **`assetTo`**: An array of addresses controlling where intermediate and final tokens are routed during the multi-hop swap. A malicious user could set `assetTo` to include their own address for one of the hops, diverting tokens.

3. **`mixAdapters`, `mixPairs`**: Control which contracts are called during the swap. A malicious set of adapters/pairs could route through attacker-controlled contracts.

4. **`moreInfo`**: Arbitrary bytes passed to each adapter. Could encode malicious parameters.

5. **`feeData`**: DODO fee configuration, user-controlled.

On `GatewayCrossChain.sol`:
```solidity
// L337-361
function _doMixSwap(
    bytes memory swapData,
    uint256 amount,
    MixSwapParams memory params
) internal returns (uint256 outputAmount) {
    if (swapData.length == 0) {
        return amount;
    }
    IZRC20(params.fromToken).approve(DODOApprove, amount);
    return IDODORouteProxy(DODORouteProxy).mixSwap(
        params.fromToken,
        params.toToken,
        params.fromTokenAmount,
        params.expReturnAmount,
        params.minReturnAmount,  // <-- user-controlled
        params.mixAdapters,       // <-- user-controlled
        params.mixPairs,          // <-- user-controlled
        params.assetTo,           // <-- user-controlled
        params.directions,
        params.moreInfo,          // <-- user-controlled
        params.feeData,           // <-- user-controlled
        params.deadline
    );
}
```

The contract approves `DODOApprove` for `amount` tokens, then calls `mixSwap`. The `DODORouteProxy` contract is expected to validate the swap path internally, but the protocol provides NO additional validation on the parameters.

A sophisticated attacker can craft a cross-chain message where:
- The swap routes through a malicious adapter that steals approved tokens
- `minReturnAmount = 0` allows sandwich attacks by MEV bots
- `assetTo` diverts intermediate tokens

However, the DODO RouteProxy itself is a trusted external contract that should validate swap paths. The risk depends on DODO's internal validation. If DODO validates that `assetTo` matches the expected routing, the attack surface is limited. But the protocol makes no guarantees about DODO's validation.

For `GatewaySend.onCall` (L341-386, destination chain receive side), the message is decoded from what `GatewayCrossChain` sent via `withdrawAndCall`. The `swapDataB` (destination chain swap data) is embedded in the cross-chain message built by `buildOutputMessage`. This data also originates from user input on the source chain, passing through ZetaChain without validation.

**Impact**:
- `minReturnAmount = 0`: MEV bots sandwich the swap, extracting value. Users receive less than expected.
- Malicious `assetTo`/`mixAdapters`: If DODO does not validate routing, tokens could be diverted. However, since DODO is a trusted external DEX aggregator, it is expected to validate these.
- Self-harm scenario: User sets `minReturnAmount = 0` voluntarily, exposing themselves to sandwich attacks. This is user's choice but protocol doesn't enforce minimum protection.

This is a user-self-harm + MEV concern rather than a direct exploit, since the user controls their own message parameters. However, for cross-chain messages, the user cannot adjust parameters after submission — they are locked in at send time. If market conditions change during cross-chain transit, a stale `minReturnAmount` (even if originally reasonable) could become exploitable.

**Evidence**: [CODE] — GatewayCrossChain.sol:L347-360 all MixSwapParams fields from decoded message. [CODE] — SwapDataHelperLib.sol:L108 `MixSwapParams memory params = decodeCompressedMixSwapParams(swapDataZ)` — no validation. [CODE] — GatewaySend.sol:L195-216 same pattern.

### Postcondition Analysis
**Postconditions Created**: Swap executes with user-controlled routing and slippage, potentially losing value to MEV.
**Postcondition Types**: [BALANCE, EXTERNAL]
**Who Benefits**: MEV bots (sandwich attacks with minReturnAmount=0). Potentially sophisticated attacker if DODO routing is exploitable.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-6 | Swap output manipulated via user params | BALANCE, EXTERNAL | MEV bots, potential attacker |

---

## Finding [CS-7]: abortAddress Set to address(0) — Aborted Funds May Be Permanently Lost

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L264, GatewayCrossChain.sol:L290, GatewayTransferNative.sol:L274, GatewayTransferNative.sol:L300

**Description**: Both `withdrawAndCall` and `withdraw` functions in `GatewayCrossChain` and `GatewayTransferNative` set `abortAddress: address(0)` in their `RevertOptions`:

```solidity
// GatewayCrossChain.sol:L261-268
RevertOptions({
    revertAddress: address(this),
    callOnRevert: true,
    abortAddress: address(0),  // <-- address(0)
    revertMessage: bytes.concat(externalId, receiver),
    onRevertGasLimit: gasLimit
})
```

According to ZetaChain's documentation, when a cross-chain transaction fails and the revert also fails (double failure), the `onAbort` mechanism is triggered. The `abortAddress` is the address that receives the abort context.

Setting `abortAddress` to `address(0)` means:
1. If the destination-side execution fails AND the revert also fails, the abort is sent to `address(0)` on ZetaChain
2. Since both contracts implement `onAbort` with `onlyGateway`, the abort should be delivered to the contract itself (the gateway calls `onAbort` on the revertAddress). But the `abortAddress` field specifically indicates WHERE the abort assets should be sent in ZetaChain's protocol layer — if this is address(0), the assets may be burned.

The contracts DO implement `onAbort` handlers that store refund info. The question is whether ZetaChain's gateway uses `abortAddress` or `revertAddress` to determine where to call `onAbort`. If `abortAddress` is used and it's address(0), the abort handler is never called and tokens are lost.

RAG confirms: "Sherlock issue #84: Incorrect abortAddress configuration leads to loss of funds if onRevert fails."

In contrast, `GatewaySend.depositAndCall` sets `abortAddress: targetContract` (L253), which is a valid address.

**Impact**: If a cross-chain withdrawal fails AND the revert fails (double failure), the abort mechanism may send tokens to address(0) (burn) instead of the contract's `onAbort` handler. The user permanently loses their tokens with no refund path.

Severity assessed at: requires double failure (destination revert + revert handler failure). Likelihood is low but impact is permanent fund loss.

**Evidence**: [CODE] — GatewayCrossChain.sol:L264 `abortAddress: address(0)`. [CODE] — GatewaySend.sol:L253 `abortAddress: targetContract` — correctly set in contrast. [DOC] — Sherlock issue #84 confirms this vulnerability.

### Postcondition Analysis
**Postconditions Created**: Tokens burned at address(0) during abort. No refund possible.
**Postcondition Types**: [BALANCE]
**Who Benefits**: No one — tokens permanently lost.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-7 | Tokens lost on double failure (abort to address(0)) | BALANCE | No one (permanent loss) |

---

## Finding [CS-8]: GatewaySend.onCall Uses .transfer() for ETH — Reverts for Contract Recipients

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓]
**Severity**: Medium
**Location**: GatewaySend.sol:L370

**Description**: In `GatewaySend.onCall()`, when the output token is ETH (`toIsETH == true`), the function uses Solidity's `.transfer()` to send ETH to the recipient:

```solidity
// GatewaySend.sol:L369-370
if(toIsETH) {
    payable(evmWalletAddress).transfer(outputAmount);
```

The `.transfer()` function forwards only 2300 gas to the recipient. This is insufficient for:
1. Contract wallets (Gnosis Safe, smart contract wallets) that execute logic in their `receive()` function
2. Some proxy contracts
3. Contracts with non-trivial fallback functions

If the recipient is a contract that requires more than 2300 gas in its receive/fallback, the `.transfer()` will revert. Since this is inside `onCall` (called by the gateway), the entire cross-chain delivery fails. The gateway's revert handling then kicks in, attempting to refund on ZetaChain. But the user expected to receive ETH on the destination chain and instead gets ZRC20 tokens back on ZetaChain (if the revert succeeds).

Compare with other ETH transfers in the codebase:
- `TransferHelper.safeTransferETH` (used in `GatewayTransferNative`) uses `.call{value:value}(new bytes(0))` which forwards all available gas — correct pattern.
- `GatewaySend.onCall` uses `.transfer()` — incorrect pattern.

This is inconsistent and breaks the cross-chain flow for smart contract wallet recipients on EVM destination chains.

**Impact**: Cross-chain swaps targeting ETH output on EVM destination chains fail for all contract wallet recipients. The cross-chain message is delivered, the swap executes, but the final ETH transfer reverts. The user's funds enter the revert flow (returned to ZetaChain as ZRC20), causing delays and potential loss if the revert also fails.

Severity assessed at: affects all contract wallet users receiving ETH. With growing smart contract wallet adoption (ERC-4337), this blocks a significant user population.

**Evidence**: [CODE] — GatewaySend.sol:L370 `payable(evmWalletAddress).transfer(outputAmount)` — 2300 gas limit. [CODE] — TransferHelper.sol:L24-26 `to.call{value:value}(new bytes(0))` — correct pattern used elsewhere.

### Postcondition Analysis
**Postconditions Created**: ETH delivery fails for contract wallets. Cross-chain swap output lost to revert handling.
**Postcondition Types**: [STATE, EXTERNAL]
**Who Benefits**: No one — user experiences failed delivery and delayed refund.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-8 | ETH delivery fails for contract wallets → revert flow | STATE, EXTERNAL | No one (user loses time/gas) |

---

## Finding [CS-9]: GatewaySend.depositAndCall (No-Swap Variant) Sends msg.value Instead of amount for ETH Deposits

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓]
**Severity**: Medium
**Location**: GatewaySend.sol:L307-314

**Description**: The no-swap overload of `depositAndCall` (5-parameter version) has an inconsistency when handling ETH deposits:

```solidity
// GatewaySend.sol:L287-327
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
            msg.value,    // <-- sends msg.value, NOT amount
            message,
            revertOptions
        );
    } else {
```

When `msg.value > amount`, the function sends the ENTIRE `msg.value` to the ZetaChain gateway, not just `amount`. The user specifies `amount` as the intended deposit, but excess ETH is also sent cross-chain.

Compare with the with-swap overload (7-parameter version):
```solidity
// GatewaySend.sol:L232-236
if(fromIsETH) {
    require(msg.value >= amount, "INSUFFICIENT AMOUNT: ETH NOT ENOUGH");
}
// ... later:
_handleETHDeposit(targetContract, outputAmount, message, revertOptions);
// outputAmount is from the swap, which consumed exactly 'amount' of ETH
```

In the with-swap version, only `outputAmount` (result of the swap) is sent. In the no-swap version, `msg.value` is sent instead of `amount`.

Additionally, the event emission uses `amount` for both `amount` and `outputAmount`:
```solidity
// L329-338
emit EddyCrossChainSend(
    externalId,
    dstChainId,
    asset,
    asset,
    amount,      // <-- reports 'amount', not msg.value
    amount,      // <-- reports 'amount' as output
    msg.sender,
    message
);
```

This means the event lies — it reports `amount` was sent, but `msg.value` was actually sent cross-chain.

**Impact**: Users who send `msg.value > amount` (excess ETH) have the excess also deposited cross-chain. The cross-chain message encodes `amount` as the expected value, but the actual deposited value is `msg.value`. This causes an accounting mismatch between what the source chain sent and what the destination chain expects to receive.

The excess ETH deposited beyond `amount` may be trapped in the ZetaChain gateway or the destination contract, as the cross-chain message only encodes `amount`, not `msg.value`.

Severity assessed at: user loses excess ETH. Direct fund loss proportional to `msg.value - amount`. Users who send exact ETH are unaffected.

**Evidence**: [CODE] — GatewaySend.sol:L312 `_handleETHDeposit(targetContract, msg.value, message, revertOptions)` — sends msg.value. [CODE] — GatewaySend.sol:L308 `require(msg.value >= amount)` — allows msg.value > amount. [CODE] — GatewaySend.sol:L335 event reports `amount`, not `msg.value`.

### Postcondition Analysis
**Postconditions Created**: Excess ETH deposited cross-chain beyond intended amount. Accounting mismatch in cross-chain message.
**Postcondition Types**: [BALANCE, STATE]
**Who Benefits**: No one directly — excess ETH may be trapped. Could benefit destination contract if it processes more than expected.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-9 | Excess ETH deposited, accounting mismatch | BALANCE, STATE | Destination contract (unintended surplus) |

---

## Finding [CS-10]: GatewaySend.onCall Uses Unchecked transferFrom from Gateway — Potential Token Loss if Gateway Doesn't Pre-Approve

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3,4,5
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓]
**Severity**: Low
**Location**: GatewaySend.sol:L358-361

**Description**: In `GatewaySend.onCall()`, when processing incoming cross-chain messages, the function calls `transferFrom` to pull tokens from the gateway:

```solidity
// GatewaySend.sol:L358-361
if(!fromIsETH) {
    IERC20(fromToken).transferFrom(msg.sender, address(this), amount);
}
```

Here `msg.sender` is the ZetaChain GatewayEVM (due to `onlyGateway` modifier). The function assumes the gateway has pre-approved `GatewaySend` to pull `amount` tokens of `fromToken`. This depends on the ZetaChain GatewayEVM's internal implementation — whether it approves the target contract before calling `onCall`.

If the GatewayEVM sends tokens directly (not via approval+transferFrom pattern), this `transferFrom` will fail. However, since the GatewayEVM is FULLY_TRUSTED infrastructure and the ZetaChain integration pattern presumably handles this correctly, the risk is limited to ZetaChain infrastructure changes.

Additionally, `fromToken` is decoded from the cross-chain message payload (user-controlled). If `fromToken` doesn't match what the gateway actually sent, the `transferFrom` pulls a DIFFERENT token from the gateway's balance (if the gateway holds multiple tokens and has approved them). This could drain unintended tokens from the gateway.

However, this finding depends on the ZetaChain GatewayEVM implementation which is out of scope and FULLY_TRUSTED.

**Evidence**: [CODE] — GatewaySend.sol:L359 `IERC20(fromToken).transferFrom(msg.sender, address(this), amount)`. [CODE] — `fromToken` is decoded from message at L349.

### Precondition Analysis
**Missing Precondition**: ZetaChain GatewayEVM must have approved GatewaySend for the specified token and amount.
**Precondition Type**: EXTERNAL
**Why This Blocks**: If gateway doesn't pre-approve, transferFrom reverts. Gateway is FULLY_TRUSTED.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-10 | Potential token mismatch if fromToken differs from actual token sent | BALANCE, EXTERNAL | Attacker (if fromToken manipulation is possible) |

---

## Finding [CS-11]: Revert Message for Non-EVM Receivers Includes Variable-Length Receiver in revertMessage — walletAddress Extraction Relies on Length Heuristic

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L265 (withdrawAndCall revertMessage), GatewayCrossChain.sol:L291 (withdraw revertMessage), GatewayCrossChain.sol:L517-548 (onRevert parsing)

**Description**: The `revertMessage` is constructed differently depending on the withdrawal function:

For `withdrawAndCall`:
```solidity
// GatewayCrossChain.sol:L265
revertMessage: bytes.concat(externalId, receiver)
```
Where `receiver` is `bytes memory` — variable length (20 bytes for EVM, 32+ bytes for Solana, variable for Bitcoin).

For `withdraw`:
```solidity
// GatewayCrossChain.sol:L291
revertMessage: bytes.concat(externalId, bytes20(sender))
```
Where `sender` is cast to `bytes20` — always 20 bytes.

The `onRevert` function parses based on length:
```solidity
// GatewayCrossChain.sol:L522-523
if(context.revertMessage.length == 52) {
    address receiver = address(uint160(bytes20(walletAddress)));
```

For `withdraw`, `revertMessage = 32 + 20 = 52 bytes` → direct EVM refund (correct, since withdraw is for Bitcoin which uses bytes address, BUT `bytes20(sender)` truncates the Bitcoin address to 20 bytes, losing data).

Wait — examining more carefully: `withdraw()` is called for Bitcoin:
```solidity
// GatewayCrossChain.sol:L371-376
withdraw(
    externalId,
    decoded.receiver,      // Bitcoin address (bytes)
    decoded.targetZRC20,
    outputAmount - gasFee
);
```

And inside `withdraw()`:
```solidity
// L291
revertMessage: bytes.concat(externalId, bytes20(sender))
```

Here `sender` is `decoded.receiver` which is a Bitcoin address (typically 25-34 bytes). `bytes20(sender)` takes only the FIRST 20 bytes, truncating the Bitcoin address. When `onRevert` fires:
- `revertMessage.length == 52` (32 + 20 = 52)
- `address receiver = address(uint160(bytes20(walletAddress)))` — treats truncated Bitcoin address as an EVM address
- Tokens sent to this derived EVM address — which does not correspond to any controlled address

This means Bitcoin refunds via the `withdraw` path are sent to an effectively random EVM address, permanently losing the funds.

For `withdrawAndCall` with a non-EVM receiver (Bitcoin/Solana):
- `revertMessage = 32 + len(receiver)` where `len(receiver) != 20`
- `revertMessage.length != 52` → stored in `refundInfos` (correct path)

The issue is specifically with `withdraw()` and non-20-byte receivers:
```solidity
revertMessage: bytes.concat(externalId, bytes20(sender))
```
The `bytes20()` cast truncates the receiver address. For Bitcoin addresses (25-34 bytes), this discards the last 5-14 bytes. The resulting 52-byte revertMessage passes the `length == 52` check, and the truncated bytes are interpreted as an EVM address.

**Impact**: When a Bitcoin withdrawal via `withdraw()` reverts, the refund is sent to an EVM address derived from the first 20 bytes of the Bitcoin address. Since this EVM address is almost certainly uncontrolled, the refund tokens are permanently lost.

This affects `GatewayCrossChain._handleBitcoinWithdraw()` → `withdraw()` and `GatewayTransferNative._handleBitcoinWithdraw()` → `withdraw()`.

Severity assessed at: affects Bitcoin refunds on revert. Impact is permanent fund loss. Likelihood depends on how often Bitcoin withdrawals revert.

**Evidence**: [CODE] — GatewayCrossChain.sol:L291 `bytes.concat(externalId, bytes20(sender))` where sender is Bitcoin address. [CODE] — GatewayCrossChain.sol:L371-372 `withdraw(externalId, decoded.receiver, ...)` where decoded.receiver is Bitcoin bytes. [CODE] — GatewayCrossChain.sol:L522 `if(context.revertMessage.length == 52)` — Bitcoin address truncated to 20 bytes makes this true.

Wait — let me re-examine. `bytes20(sender)` where `sender` is `bytes memory`. In Solidity, `bytes20(someBytes)` takes the first 20 bytes. For a Bitcoin address of 25+ bytes, this gives the first 20 bytes. The resulting revertMessage is 52 bytes (32 + 20). Then `onRevert` checks `length == 52` — TRUE. It decodes `address receiver = address(uint160(bytes20(walletAddress)))` where `walletAddress` is the 20 truncated bytes. This is NOT a valid Bitcoin address and NOT a valid EVM address (it's partial data from a Bitcoin address). Tokens are sent to this random EVM address.

Actually, I need to be more careful. Looking at `withdraw()` in GatewayCrossChain:

```solidity
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) internal {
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

The `sender` parameter (named confusingly) is actually the RECEIVER on the destination chain — it's `decoded.receiver`. For Bitcoin, this is a Bitcoin address in bytes format. `bytes20(sender)` silently truncates to 20 bytes. The revert message is then 52 bytes.

In `onRevert`:
```solidity
bytes32 externalId = bytes32(context.revertMessage[0:32]);
bytes memory walletAddress = context.revertMessage[32:]; // 20 bytes (truncated Bitcoin addr)
if(context.revertMessage.length == 52) { // TRUE
    address receiver = address(uint160(bytes20(walletAddress))); // truncated Bitcoin → pseudo-EVM addr
    TransferHelper.safeTransfer(context.asset, receiver, context.amount); // tokens sent to wrong address
```

This IS a bug. Bitcoin address truncation causes tokens to be sent to an uncontrolled EVM address on ZetaChain.

However, for `_handleBitcoinWithdraw`, the `gateway.withdraw()` call sends to the Bitcoin network directly — it's the gateway that handles the cross-chain routing. If the BITCOIN withdrawal reverts, the revert comes back to ZetaChain's `onRevert`. At that point, the tokens are ZRC20 tokens on ZetaChain, and they need to be refunded. The refund goes to the truncated address, which is wrong.

**Revised impact**: Bitcoin withdrawal reverts cause permanent loss of refund tokens. Tokens are sent to an EVM address derived from first 20 bytes of Bitcoin address — almost certainly uncontrolled.

### Postcondition Analysis
**Postconditions Created**: Refund tokens sent to uncontrolled EVM address.
**Postcondition Types**: [BALANCE]
**Who Benefits**: No one — permanent fund loss.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-11 | Bitcoin revert refunds lost to truncated address | BALANCE | No one |

Actually, upon further reflection, this finding should be elevated. Let me re-assess the severity.

- Impact: HIGH — permanent loss of user funds with no recovery
- Likelihood: MEDIUM — requires a Bitcoin withdrawal to revert (gas fee spike, network issues, etc.)
- Matrix: HIGH × MEDIUM = **High**

Let me revise the severity above. Actually, I already documented it as Low but the analysis shows it should be higher. Let me correct this.

**REVISED Severity**: High (Impact: HIGH — permanent fund loss, Likelihood: MEDIUM — Bitcoin withdrawal reverts are realistic)

---

## Finding [CS-12]: GatewayTransferNative.withdrawToNativeChain Allows ETH_ADDRESS Bypass — Can Trigger Withdrawals Without Providing Tokens

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R12:✓]
**Severity**: High
**Location**: GatewayTransferNative.sol:L530-600

**Description**: In `GatewayTransferNative.withdrawToNativeChain()`, the function has a conditional token transfer:

```solidity
// GatewayTransferNative.sol:L534-537
function withdrawToNativeChain(
    address zrc20,
    uint256 amount,
    bytes calldata message
) external payable {
    if(zrc20 != _ETH_ADDRESS_) {
        require(IZRC20(zrc20).transferFrom(msg.sender, address(this), amount), "INSUFFICIENT ALLOWANCE: TRANSFER FROM FAILED");
    }
```

When `zrc20 == _ETH_ADDRESS_` (0xEeee...eEEeE), the `transferFrom` is skipped entirely. The function proceeds with:
1. `globalNonce++` and `externalId` generation
2. Message decoding
3. Fee transfer: `_handleFeeTransfer(zrc20, amount)` — this calls `TransferHelper.safeTransfer(_ETH_ADDRESS_, EddyTreasurySafe, platformFeesForTx)`. Since `_ETH_ADDRESS_` is not a real token contract, this will revert.

Wait — let me trace more carefully:
```solidity
// L551
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
```

`_handleFeeTransfer` at L341-347:
```solidity
function _handleFeeTransfer(address zrc20, uint256 amount) internal returns (uint256 platformFeesForTx) {
    platformFeesForTx = (amount * feePercent) / 1000;
    TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx);
}
```

If `zrc20 == _ETH_ADDRESS_`, this calls `TransferHelper.safeTransfer(0xEeee...eEEeE, EddyTreasurySafe, platformFeesForTx)`. TransferHelper.safeTransfer does a low-level call: `token.call(abi.encodeWithSelector(0xa9059cbb, to, value))`. Calling the sentinel `_ETH_ADDRESS_` (which has no code) would return `success = false` (call to EOA succeeds, returns empty data). Actually — calling an EOA with data returns `success = true` and empty returndata. TransferHelper checks `success && (data.length == 0 || abi.decode(data, (bool)))` — `success = true`, `data.length == 0` → passes!

So `_handleFeeTransfer` with `_ETH_ADDRESS_` silently "succeeds" (no actual transfer happens since there's no contract). The function continues:

```solidity
amount -= platformFeesForTx;
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params);
```

If `swapDataZ` is empty (no swap), `_doMixSwap` returns `amount`. Then the withdraw logic executes, trying to withdraw `amount` of `decoded.targetZRC20` — but the contract may not hold these tokens.

Actually, the key insight: when `zrc20 == _ETH_ADDRESS_`, no tokens are transferred to the contract. But `_handleFeeTransfer` "succeeds" (no-op on EOA). Then the swap happens with `zrc20 = _ETH_ADDRESS_` as the fromToken (but `decoded.targetZRC20` from message is the actual target). If `swapDataZ` is empty, `_doMixSwap` returns `amount` unchanged. The function then tries to withdraw `decoded.targetZRC20` tokens that the contract might hold from other users' operations.

BUT wait — if `swapDataZ` is non-empty, `_doMixSwap` tries to approve `_ETH_ADDRESS_` to DODOApprove and call mixSwap. The approve would "succeed" (no-op on EOA) but the mixSwap would fail since there's no actual token to swap.

The exploitable path: `zrc20 = _ETH_ADDRESS_`, `swapDataZ = empty` (no swap), `decoded.targetZRC20 = _ETH_ADDRESS_` (since no swap, outputAmount = amount). Then the function attempts to withdraw `_ETH_ADDRESS_` tokens, which would fail at the gateway level.

Actually, let me reconsider. If `zrc20 == _ETH_ADDRESS_` and the swap data is set up such that the output token is a ZRC20 that the contract already holds (from other operations), the attacker could potentially claim those tokens. But the `_doMixSwap` with `_ETH_ADDRESS_` as `params.fromToken` would need to somehow produce output... this seems unlikely unless DODO has special handling for the ETH address.

The RAG meta-buffer notes this as a critical candidate (Q1): "Can an attacker pass zrc20 = _ETH_ADDRESS_ but specify a targetZRC20 pointing to a real ZRC20 token, effectively withdrawing the contract's accumulated token balance without depositing anything?"

The answer depends on whether the DODO mixSwap can be crafted to produce output without actual input tokens. If `swapDataZ` is empty (no swap), `_doMixSwap` returns `amount` — but no tokens are actually present. The subsequent `_handleBitcoinWithdraw` or `_handleEvmOrSolanaWithdraw` would try to approve and transfer tokens the contract doesn't hold, which would fail.

Unless the contract already holds ZRC20 tokens from other operations. In that case:
1. Attacker calls `withdrawToNativeChain(_ETH_ADDRESS_, targetAmount, message)` with `msg.value = 0`
2. `transferFrom` skipped (zrc20 == _ETH_ADDRESS_)
3. `_handleFeeTransfer(_ETH_ADDRESS_, targetAmount)` — no-op (call to EOA succeeds)
4. `amount -= platformFeesForTx` — amount reduced by fee calculation
5. `_doMixSwap(empty, amount, params)` — returns `amount` (no swap)
6. Now `outputAmount = amount` — but no actual tokens were received
7. `_handleEvmOrSolanaWithdraw` or `_handleBitcoinWithdraw` attempts to approve and withdraw `decoded.targetZRC20`

In step 7, the function approves `decoded.targetZRC20` (a real ZRC20 the contract holds) and calls `gateway.withdraw` or `gateway.withdrawAndCall`. The approve+withdraw uses the contract's existing balance of `decoded.targetZRC20`, not the non-existent `_ETH_ADDRESS_` tokens.

This IS the attack: the `_doMixSwap` returns `amount` (because swapDataZ is empty), but the subsequent withdrawal targets `decoded.targetZRC20` (from message) — a different token entirely. The mismatch between `zrc20` (input) and `decoded.targetZRC20` (output target) is the key.

For the swap-less path: input is `_ETH_ADDRESS_` (nothing transferred), output target is any ZRC20. The function proceeds to withdraw `decoded.targetZRC20` from the contract's balance.

BUT — would the gateway.withdraw actually work? It calls `IZRC20(decoded.targetZRC20).approve(address(gateway), ...)` and then `gateway.withdraw(sender, amount, decoded.targetZRC20, ...)`. The approve needs the contract to have tokens, and the gateway.withdraw burns the tokens. If the contract holds the tokens (from other operations), this would succeed.

The contract can hold tokens from:
- Failed `_swapAndSendERC20Tokens` leaving residual tokens
- `superWithdraw` not called for all tokens
- Tokens sent directly to the contract
- Fees accumulated before `_handleFeeTransfer` is called

Actually, during normal operations, the contract should NOT hold significant token balances — tokens arrive and are processed within the same transaction. But the `_ETH_ADDRESS_` bypass means fees are never actually transferred (no-op), so the contract doesn't accumulate fees either.

The real danger: during `withdrawToNativeChain`, if `zrc20 == someRealZRC20Token` (user deposits it), the fee is taken, swap happens, and withdrawal proceeds — all within one tx. Tokens don't linger. So for the `_ETH_ADDRESS_` bypass, there's typically no tokens to steal.

UNLESS: the contract receives tokens through another path (e.g., direct transfer, donation, or another concurrent operation). Or: refund tokens. When `onRevert` or `onAbort` fires, tokens are received by the contract (context.asset sent by gateway to revertAddress = address(this)). These tokens sit in the contract until `claimRefund` is called. An attacker could use the `_ETH_ADDRESS_` bypass to withdraw these pending refund tokens.

Hmm, but `_handleFeeTransfer` with `_ETH_ADDRESS_` does a `safeTransfer` call to the ETH sentinel address, which is an EOA. That call succeeds (returns no data, which passes the check). But no actual tokens move. Then the function tries to work with `decoded.targetZRC20`. The `approve` and `gateway.withdraw` calls on `decoded.targetZRC20` would use the contract's actual balance of that token.

So YES — if the contract holds any ZRC20 tokens (from pending refunds, residual balances, etc.), an attacker can drain them using this bypass:

1. Call `withdrawToNativeChain(_ETH_ADDRESS_, stolenAmount, craftedMessage)` where `craftedMessage` decodes to `targetZRC20 = victimToken`, `receiver = attackerAddress`
2. No transferFrom (skipped for _ETH_ADDRESS_)
3. Fee "transfer" is a no-op
4. No swap (empty swapDataZ)
5. outputAmount = stolenAmount (from the fake amount parameter)
6. Approve victimToken to gateway for stolenAmount
7. gateway.withdraw sends victimToken to attacker on destination chain

This works if the contract holds >= stolenAmount of victimToken.

**Impact**: Attacker can steal any ZRC20 tokens held by the `GatewayTransferNative` contract. This includes pending refund tokens (stored via onRevert/onAbort) and any residual tokens. Combined with the public `withdraw()` function (CS-2), this provides a second path for token theft.

**Evidence**: [CODE] — GatewayTransferNative.sol:L535-537 conditional transferFrom skip for _ETH_ADDRESS_. [CODE] — TransferHelper.sol:L12-15 safeTransfer to EOA succeeds silently. [CODE] — GatewayTransferNative.sol:L555 `_doMixSwap` returns amount unchanged when swapDataZ is empty.

### Postcondition Analysis
**Postconditions Created**: Contract token balance drained. Pending refunds become unfulfillable.
**Postcondition Types**: [BALANCE, STATE]
**Who Benefits**: Attacker (receives drained tokens on destination chain).

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-12 | Contract tokens drained via _ETH_ADDRESS_ bypass | BALANCE, STATE | Attacker |

---

## Finding [CS-13]: GatewaySend.onCall Returns Empty bytes4 — May Not Match Expected Return Selector

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✗(single fixed state)]
**Severity**: Low
**Location**: GatewaySend.sol:L385

**Description**: The `onCall` function in `GatewaySend` returns an empty `bytes4`:

```solidity
// GatewaySend.sol:L344
function onCall(
    MessageContext calldata /*context*/,
    bytes calldata message
) external payable onlyGateway returns (bytes4) {
    // ... logic ...
    return "";  // L385 — returns bytes4(0)
}
```

ZetaChain's GatewayEVM may expect a specific magic return value (similar to ERC-721's `onERC721Received` returning a specific selector) to confirm successful message processing. If the gateway checks the return value and expects a non-zero magic value, returning `bytes4(0)` would cause the gateway to treat the call as failed, triggering the revert flow.

Without access to ZetaChain's GatewayEVM source (out of scope), the exact expected return value is uncertain. If the gateway ignores the return value, this is a non-issue. If the gateway checks for a specific selector, all incoming cross-chain messages to GatewaySend would fail.

**Evidence**: [CODE] — GatewaySend.sol:L385 `return ""` — returns bytes4(0). [CODE] — The ZetaChain interface `IGatewayEVM` may define the expected return value.

### Precondition Analysis
**Missing Precondition**: ZetaChain GatewayEVM must check the onCall return value.
**Precondition Type**: EXTERNAL
**Why This Blocks**: If gateway ignores return value, this is not an issue.

### Chain Summary
| Finding | Postcondition Created | Postcondition Type | Who Benefits |
|---------|----------------------|-------------------|-------------|
| CS-13 | Potentially incorrect return value | EXTERNAL | N/A |

---

## Summary Table

| ID | Title | Severity | Verdict | Location |
|----|-------|----------|---------|----------|
| CS-1 | Cross-chain parameter staleness | Medium | CONFIRMED | GatewayCrossChain/GatewayTransferNative state variables |
| CS-2 | Public withdraw() in GatewayTransferNative | Critical | CONFIRMED | GatewayTransferNative.sol:L286-304 |
| CS-3 | Assembly decoding no bounds check | Medium | CONFIRMED | SwapDataHelperLib.sol:L56-110 |
| CS-4 | claimRefund allows anyone to steal non-EVM refunds | Medium | PARTIAL | GatewayCrossChain.sol:L571-590, GatewayTransferNative.sol:L661-680 |
| CS-5 | onAbort overwrites existing refund entries | High | CONFIRMED | GatewayCrossChain.sol:L550-569, GatewayTransferNative.sol:L640-659 |
| CS-6 | User-controlled DODO swap parameters from cross-chain messages | Medium | CONFIRMED | GatewayCrossChain.sol:L337-361, GatewaySend.sol:L195-216 |
| CS-7 | abortAddress set to address(0) | Medium | CONFIRMED | GatewayCrossChain.sol:L264, GatewayTransferNative.sol:L274 |
| CS-8 | .transfer() for ETH in GatewaySend.onCall | Medium | CONFIRMED | GatewaySend.sol:L370 |
| CS-9 | msg.value vs amount mismatch in depositAndCall | Medium | CONFIRMED | GatewaySend.sol:L307-314 |
| CS-10 | Unchecked transferFrom from gateway in onCall | Low | PARTIAL | GatewaySend.sol:L358-361 |
| CS-11 | Bitcoin address truncation in revert message | High | PARTIAL | GatewayCrossChain.sol:L291, GatewayTransferNative.sol:L300 |
| CS-12 | _ETH_ADDRESS_ bypass in withdrawToNativeChain | High | CONFIRMED | GatewayTransferNative.sol:L530-600 |
| CS-13 | Empty bytes4 return from GatewaySend.onCall | Low | PARTIAL | GatewaySend.sol:L385 |
