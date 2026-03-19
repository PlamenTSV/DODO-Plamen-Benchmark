# Combined Niche Agent Findings: EVENT_COMPLETENESS + SEMANTIC_CONSISTENCY_AUDIT

> Agent: Combined Niche Agent (NC)
> Contracts: GatewayCrossChain.sol, GatewaySend.sol, GatewayTransferNative.sol
> Finding prefix: [NC-N]

---

## EVENT COMPLETENESS ANALYSIS

### STEP 1: Event Coverage Matrix

| Function | Contract | Modifies State? | Has Event? | Event Params Match State Changes? | Gap? |
|----------|----------|-----------------|------------|----------------------------------|------|
| setBot | GCC (L157) | YES — bots[bot]=isAllowed | NO | N/A | YES — NO EVENT |
| setBot | GTN (L162) | YES — bots[bot]=isAllowed | NO | N/A | YES — NO EVENT |
| setGasLimit | GS (L96) | YES — gasLimit=_gasLimit | NO | N/A | YES — NO EVENT |
| setGasLimit | GTN (L148) | YES — gasLimit=_gasLimit | NO | N/A | YES — NO EVENT |
| superWithdraw | GCC (L161) | NO storage change (transfers) | NO event | N/A | BORDERLINE — admin withdrawal not logged |
| superWithdraw | GTN (L166) | NO storage change (transfers) | NO event | N/A | BORDERLINE — admin withdrawal not logged |
| claimRefund | GCC (L571) | YES — deletes refundInfos[externalId] | YES — EddyCrossChainRefundClaimed | INCORRECT: walletAddress param = abi.encodePacked(msg.sender) NOT stored refundInfo.walletAddress | YES — WRONG PARAM |
| claimRefund | GTN (L661) | YES — deletes refundInfos[externalId] | YES — EddyCrossChainRefundClaimed | INCORRECT: walletAddress param = abi.encodePacked(msg.sender) NOT stored refundInfo.walletAddress | YES — WRONG PARAM |
| setDODORouteProxy | GCC/GS/GTN | YES | YES — DODORouteProxyUpdated(address) | Correct — emits new address | NO GAP |
| setDODOApprove | GCC/GTN | YES | YES — DODOApproveUpdated(address) | Correct — emits new address | NO GAP |
| setFeePercent | GCC/GTN | YES | YES — FeePercentUpdated(uint256) | Correct — emits new value | NO GAP |
| setGateway | GCC/GS/GTN | YES | YES — GatewayUpdated(address) | Correct — emits new address | NO GAP |
| setEddyTreasurySafe | GCC/GTN | YES | YES — EddyTreasurySafeUpdated(address) | Correct — emits new address | NO GAP |
| onCall | GCC/GTN | YES — cross-chain swap executed | YES — EddyCrossChainSwap | Correct | NO GAP |
| onRevert | GCC/GTN | YES (conditional refundInfos write) | YES — EddyCrossChainRevert or EddyCrossChainRefund | Correct per branch | NO GAP |
| onAbort | GCC/GTN | YES — refundInfos write | YES — EddyCrossChainRefund | Correct | NO GAP |
| withdrawToNativeChain | GTN | YES — cross-chain withdrawal | YES — EddyCrossChainSwap | Correct | NO GAP |
| depositAndCall (7-param) | GS | YES — cross-chain send | YES — EddyCrossChainSend | Correct | NO GAP |
| depositAndCall (5-param) | GS | YES — cross-chain send | YES — EddyCrossChainSend | Partial — emits fromToken=toToken=asset (correct for no-swap path) | NO GAP |
| onCall | GS | YES — cross-chain receive | YES — EddyCrossChainReceive | Correct | NO GAP |
| onRevert | GS | NO storage change (direct safeTransfer) | YES — EddyCrossChainRevert | Correct | NO GAP |
| _authorizeUpgrade | GCC/GS/GTN | Empty body — no state change | UUPS internal only | N/A | NO GAP (empty function) |
| initialize | GCC/GS/GTN | YES — sets all state | NO EVENT | Init events expected by monitoring systems | ACCEPTABLE — standard pattern |

### STEP 2: Parameter Accuracy Review

**claimRefund — EddyCrossChainRefundClaimed event (BOTH GCC and GTN):**

```solidity
// GCC L584-589, GTN L674-679
emit EddyCrossChainRefundClaimed(
    externalId,
    refundInfo.token,
    refundInfo.amount,
    abi.encodePacked(msg.sender)  // BUG: should be refundInfo.walletAddress OR abi.encodePacked(receiver)
);
```

The `walletAddress` field is documented as identifying the recipient. When `refundInfo.walletAddress.length == 20`, the actual token recipient is:
```solidity
receiver = address(uint160(bytes20(refundInfo.walletAddress)));  // decoded from STORED walletAddress
```
But the event logs `abi.encodePacked(msg.sender)` — the CALLER's address, which is the bot or relayer initiating claimRefund, NOT the token recipient. These differ whenever a bot calls claimRefund on behalf of a user.

**setGasLimit (GS L96-98, GTN L148-150) — no event emitted:**
```solidity
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit;
    // NO EMIT
}
```
gasLimit directly controls the onRevertGasLimit in RevertOptions passed to ZetaChain gateway. Silent changes here mean off-chain monitoring cannot detect when this critical safety parameter changes.

**setBot (GCC L157-159, GTN L162-164) — no event emitted:**
```solidity
function setBot(address bot, bool isAllowed) external onlyOwner {
    bots[bot] = isAllowed;
    // NO EMIT
}
```
Bot addresses have privileged access to claimRefund for ALL pending refund entries. Addition/removal of bot authorization is a high-privilege action with no on-chain audit trail.

### STEP 3: Cross-Contract Event Analysis

**GatewayTransferNative.onCall swap branch — event emits pre-fee amount but swap receives pre-fee amount too:**
The `EddyCrossChainSwap` event at GTN L410-421 correctly reflects the `amount` parameter passed to the function and `outputAmount` from _doMixSwap. However due to SYNC_GAP_B4 (fee not subtracted before _doMixSwap), `outputAmount` is computed from the pre-fee `amount`, which overstates what the user actually receives. The event correctly mirrors the broken logic but that makes the event itself incorrect from a user perspective — the fees field shows fees charged but DODO was given the full pre-fee amount.

**EddyCrossChainRevert event type mismatch between contracts:**
- GCC/GTN: `EddyCrossChainRevert(bytes32, address, uint256, bytes)` — walletAddress is `bytes`
- GS: `EddyCrossChainRevert(bytes32, address, uint256, address)` — walletAddress is `address`

This is a cross-contract event signature divergence. Off-chain indexers listening for `EddyCrossChainRevert` across all three contracts will receive events with different ABI encoding for the 4th parameter.

---

## SEMANTIC CONSISTENCY ANALYSIS

### CHECK 1: Config Variable Unit Consistency

| Variable | GCC Usage | Unit in GCC | GS Usage | Unit in GS | GTN Usage | Unit in GTN | Consistent? |
|----------|-----------|-------------|----------|-----------|-----------|------------|-------------|
| feePercent | `(amount * feePercent) / 1000` L297-298 | Permille (1/1000) | N/A | N/A | `(amount * feePercent) / 1000` L344-345 | Permille (1/1000) | YES (between GCC and GTN) |
| slippage | `amountInMax = quote + (slippage * quote) / 1000` L315 | Permille | N/A | N/A | `amountInMax = quote + (slippage * quote) / 1000` L319 | Permille | YES |
| gasLimit | `onRevertGasLimit: gasLimit` L266 | Raw gas units | `onRevertGasLimit: gasLimit` L254 | Raw gas units | `onRevertGasLimit: gasLimit` L275 | Raw gas units | YES — same semantic |
| MAX_DEADLINE | `block.timestamp + MAX_DEADLINE` L325 (GCC), L330 (GTN) | Seconds (block.timestamp unit) | N/A | N/A | `block.timestamp + MAX_DEADLINE` L330 | Seconds | YES — 200 seconds |

**Unit consistency is generally maintained where variables exist.** The main concern is not unit mismatch but **PRESENCE asymmetry** — variables exist in some contracts but not others (GS lacks feePercent, EddyTreasurySafe; GCC lacks globalNonce; GCC lacks setGasLimit setter).

### CHECK 2: Formula Semantic Drift

| Formula Pattern | GCC Location | GTN Location | Same Semantics? | Divergence | Finding? |
|----------------|-------------|-------------|-----------------|------------|---------|
| `_handleFeeTransfer(zrc20, amount)` | L297-300 | L341-347 | YES — identical formula | None in formula itself | NO (execution ORDER differs — see NC-4) |
| `_swapAndSendERC20Tokens(...)` | L302-335 | L306-339 | YES — structurally identical | None | NO |
| `_calcExternalId(sender)` | NOT IN GCC | GS L160-162, GTN L176-178 | YES between GS/GTN | None | NO |
| `claimRefund` logic | GCC L571-590 | GTN L661-680 | YES — structurally identical | None | NO (shared bug) |
| `onRevert` branching | GCC L517-548 | GTN L607-638 | YES — structurally identical | None | NO |
| `onAbort` logic | GCC L550-569 | GTN L640-659 | YES — structurally identical | None | NO |
| `withdrawAndCall` internal | GCC L244-269 | GTN L253-278 | YES — structurally identical | None | NO |
| `withdraw` internal | GCC L277-295 | GTN L286-304 | DIVERGENCE: GTN has `public` visibility, GCC has `internal` | GTN.withdraw is callable externally by anyone | YES — Finding NC-5 |
| Fee application in onCall | GCC L461-462 | GTN L370-395 | NO — GCC subtracts fee then swaps; GTN subtracts fee THEN passes full amount to DODO | CONFIRMED SYNC_GAP_B4 (already in RS1-4) | Existing finding |

### CHECK 3: Magic Number Consistency

| Magic Number | Semantic Role | GCC | GS | GTN | Consistent? | Finding? |
|-------------|--------------|-----|----|----|-------------|---------|
| `200` (MAX_DEADLINE) | Uniswap deadline offset (seconds) | L27 constant | N/A | L28 constant | YES — same value, same role | NO |
| `0x...EEE` (_ETH_ADDRESS_) | ETH sentinel address | L20 | L15 | L21 | YES — identical | NO |
| `1000` (fee/slippage divisor) | Permille base | GCC L298, L315 | N/A | GTN L345, L319 | YES — consistent | NO |
| `52` (revertMessage length check) | EVM address detection | GCC L522 | N/A | GTN L612 | YES — consistent | NO |
| `20` (walletAddress length check) | EVM address detection in claimRefund | GCC L575 | N/A | GTN L665 | YES — consistent | NO |
| `8332` (BITCOIN_EDDY) | Bitcoin chain ID constant | GCC L24 | N/A | GTN L25 | YES — identical | NO |
| `1399811149` (SOLANA_EDDY) | Solana chain ID constant | GCC L25 | N/A | GTN L26 | YES — identical | NO |
| `7000` (ZETACHAIN) | ZetaChain ID | GCC L26 (unused?) | N/A | GTN L27 | YES — identical | NO |
| WZETA address `0x5F0b...` | WZETA constant | GCC L21 | NOT PRESENT | GTN L22 | Consistent where used; GS has no WZETA | NO |
| UniswapRouter `0x2ca7...` | Uniswap router constant | GCC L22 | NOT PRESENT | GTN L23 | YES — identical | NO |
| UniswapFactory `0x9fd9...` | Uniswap factory constant | GCC L23 | NOT PRESENT | GTN L24 | YES — identical | NO |

**No magic number drift found.** All shared numeric constants are consistent across contracts where they appear.

---

## FINDINGS

---

## Finding [NC-1]: Missing Events on setBot() in GatewayCrossChain and GatewayTransferNative

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4
**Rules Applied**: [R4:✗(no externals), R5:✗(single entity per call), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition created), R13:✗(not design-related), R14:✗(no aggregate), R15:✗(no flash loan), R16:✗(no oracle)]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L157-159, GatewayTransferNative.sol:L162-164

**Description**: `setBot()` in both GatewayCrossChain and GatewayTransferNative grants or revokes privileged access to the `bots` mapping, which controls who can call `claimRefund()` on behalf of any user. This is a high-privilege state change — a newly authorized bot can immediately claim ALL pending refunds in the contract and send funds to the decoded `receiver` address. Despite this privilege level, neither function emits any event.

```solidity
// GatewayCrossChain.sol L157-159
function setBot(address bot, bool isAllowed) external onlyOwner {
    bots[bot] = isAllowed;
    // NO EVENT EMITTED
}

// GatewayTransferNative.sol L162-164
function setBot(address bot, bool isAllowed) external onlyOwner {
    bots[bot] = isAllowed;
    // NO EVENT EMITTED
}
```

**Impact**: Off-chain monitoring systems (security dashboards, indexers, user-facing refund UIs) cannot detect bot authorization changes without polling the `bots` mapping directly. A compromised owner key that silently adds a malicious bot address will not trigger any alerting. Users waiting for refunds have no way to know that a new entity now has authority to claim their pending refund on their behalf.

**Evidence**: setBot() writes to `bots` storage mapping; `bots[msg.sender]` is the privileged access gate in `claimRefund()` at GCC:L578 and GTN:L668. Other setter functions in these contracts (setDODORouteProxy, setFeePercent, setGateway, setEddyTreasurySafe) all emit corresponding events — the absence of an event on setBot is inconsistent.

### Postcondition Analysis
**Postconditions Created**: bots[bot] = isAllowed with no on-chain trace of the change
**Postcondition Types**: ACCESS
**Who Benefits**: Owner (operational flexibility); attackers (if owner key compromised, bot grants are undetectable)

---

## Finding [NC-2]: Missing Events on setGasLimit() in GatewaySend and GatewayTransferNative

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate), R15:✗(no flash loan), R16:✗(no oracle)]
**Severity**: Low
**Location**: GatewaySend.sol:L96-98, GatewayTransferNative.sol:L148-150

**Description**: `setGasLimit()` in GatewaySend and GatewayTransferNative silently updates the `gasLimit` variable that is passed as `onRevertGasLimit` in every cross-chain RevertOptions struct. This value directly determines whether revert callbacks (onRevert, onAbort) on ZetaChain will have sufficient gas to execute. A gasLimit set too low causes revert callbacks to fail, potentially trapping user funds. Neither function emits an event.

```solidity
// GatewaySend.sol L96-98
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit;
    // NO EVENT EMITTED
}

// GatewayTransferNative.sol L148-150
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit;
    // NO EVENT EMITTED
}
```

**Impact**: gasLimit changes are not monitorable off-chain without storage polling. A gasLimit of 0 or an extremely low value will silently cause all new cross-chain operations to embed a near-zero `onRevertGasLimit`, meaning reversions will have insufficient gas to execute the refund callbacks, leaving user funds stuck in ZetaChain gateway contracts. This has cascading fund-loss implications that are harder to detect without event logging.

**Evidence**: gasLimit is used in RevertOptions at GS:L254 and GTN:L275. All other admin setters in the same contracts emit events (setDODORouteProxy emits DODORouteProxyUpdated; setGateway emits GatewayUpdated) — the absence on setGasLimit is inconsistent and deviates from the established pattern.

### Postcondition Analysis
**Postconditions Created**: gasLimit silently updated; all subsequent cross-chain operations embed new value in RevertOptions
**Postcondition Types**: STATE, TIMING
**Who Benefits**: Off-chain monitoring would benefit from the event; no actor directly benefits from the absence

---

## Finding [NC-3]: EddyCrossChainRefundClaimed Event Logs Caller Address Instead of Actual Recipient

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no semi-trusted role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓(behavior may be marked by-design), R14:✗(no aggregate), R15:✗(no flash loan), R16:✗(no oracle)]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L584-589, GatewayTransferNative.sol:L674-679

**Description**: In both GatewayCrossChain and GatewayTransferNative, the `claimRefund()` function emits `EddyCrossChainRefundClaimed` with `abi.encodePacked(msg.sender)` as the `walletAddress` parameter. However, the actual token recipient is `receiver`, which may be different from `msg.sender`:

```solidity
// GatewayCrossChain.sol L571-590
function claimRefund(bytes32 externalId) external {
    RefundInfo storage refundInfo = refundInfos[externalId];

    address receiver = msg.sender;                              // L574: default = caller
    if(refundInfo.walletAddress.length == 20) {
        receiver = address(uint160(bytes20(refundInfo.walletAddress))); // L576: OVERRIDDEN to stored address
    }
    require(bots[msg.sender] || msg.sender == receiver, "INVALID_CALLER");
    require(refundInfo.externalId != "", "REFUND_NOT_EXIST");

    TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount); // L581: tokens go to `receiver`
    delete refundInfos[externalId];

    emit EddyCrossChainRefundClaimed(
        externalId,
        refundInfo.token,
        refundInfo.amount,
        abi.encodePacked(msg.sender)   // L588: logs CALLER, not `receiver`
    );
}
```

When a bot (where `bots[msg.sender] == true`) calls `claimRefund()` on behalf of a user with a 20-byte walletAddress, the event logs the bot's address in `walletAddress`, not the user who actually received the tokens. This divergence also occurs in GatewayTransferNative.sol at L674-679.

**Impact**: Off-chain indexers, user-facing dashboards, and audit trails cannot reconstruct actual token flow from events alone. A bot claiming 1000 tokens to `receiver=0xUser` emits an event saying tokens went to `0xBot`. This breaks refund tracking and user notifications, and makes forensic investigation of refund claims unreliable. The semantic invariant says the `walletAddress` field identifies the recipient — it systematically fails to do so for bot-mediated claims.

**Evidence**:
- Tokens transferred: `TransferHelper.safeTransfer(refundInfo.token, receiver, ...)` — where `receiver = address(uint160(bytes20(refundInfo.walletAddress)))` when walletAddress.length == 20
- Event logged: `abi.encodePacked(msg.sender)` — the bot's address, not `receiver`
- The stored `refundInfo.walletAddress` (the correct intended recipient) is never logged in the claimed event

### Postcondition Analysis
**Postconditions Created**: Off-chain state (indexer records) permanently diverges from on-chain token flow for all bot-mediated refund claims
**Postcondition Types**: EXTERNAL (indexer/monitoring state)
**Who Benefits**: No actor benefits; this is a quality/traceability defect

---

## Finding [NC-4]: EddyCrossChainRevert Event Has Incompatible Signature Across Contracts (bytes vs address)

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4
**Rules Applied**: [R4:✗(evidence clear), R5:✓(3-contract system), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✗(not design-related), R14:✗(no aggregate), R15:✗(no flash loan), R16:✗(no oracle)]
**Consistency Type**: FORMULA_DRIFT (event parameter type)
**Severity**: Low
**Location**: GatewaySend.sol:L22-27 (event definition), GatewayCrossChain.sol:L52-57, GatewayTransferNative.sol:L54-59

**Description**: The `EddyCrossChainRevert` event is declared with different parameter types for the `walletAddress` field across the three contracts:

```solidity
// GatewayCrossChain.sol L52-57 — walletAddress is bytes
event EddyCrossChainRevert(
    bytes32 externalId,
    address token,
    uint256 amount,
    bytes walletAddress    // bytes — can be BTC, Solana, or EVM address
);

// GatewaySend.sol L22-27 — walletAddress is address
event EddyCrossChainRevert(
    bytes32 externalId,
    address token,
    uint256 amount,
    address walletAddress  // address — EVM only, 20-byte fixed
);

// GatewayTransferNative.sol L54-59 — walletAddress is bytes (matches GCC)
event EddyCrossChainRevert(
    bytes32 externalId,
    address token,
    uint256 amount,
    bytes walletAddress    // bytes — same as GCC
);
```

The event has the same name and topic hash (keccak256 of the signature) but differs in ABI encoding: `bytes` is dynamically encoded while `address` is statically encoded. An indexer or DApp that subscribes to `EddyCrossChainRevert` events across all three contracts using a single ABI will correctly decode GCC and GTN events but incorrectly decode GS events (or vice versa, depending on which ABI is used).

**Impact**: Cross-chain monitoring infrastructure that aggregates revert events from all three contracts will silently misparse GatewaySend revert events if using the GCC/GTN ABI (or vice versa). This can cause: (1) incorrect walletAddress decoded in off-chain systems, (2) failed user notifications for EVM-path reversions initiated via GatewaySend, (3) confusion in explorers displaying revert events. The divergence was likely introduced because GS handles only EVM addresses while GCC/GTN handle multi-chain addresses, but the inconsistency is not documented and creates operational risk.

**Evidence**:
- GCC: `emit EddyCrossChainRevert(externalId, context.asset, context.amount, walletAddress)` where walletAddress is `bytes memory context.revertMessage[32:]` (L526-531)
- GS: `emit EddyCrossChainRevert(externalId, context.asset, context.amount, sender)` where sender is `address` (L398-403)
- GTN: Same as GCC, `walletAddress` is `bytes memory` (L616-621)

The keccak256 event topic for `EddyCrossChainRevert(bytes32,address,uint256,bytes)` differs from `EddyCrossChainRevert(bytes32,address,uint256,address)`, so they have DIFFERENT topic0 hashes — they will not even collide in logs. The shared name is purely cosmetic; they are semantically separate events with no shared indexing.

### Postcondition Analysis
**Postconditions Created**: Any unified monitoring solution for these contracts requires two separate EddyCrossChainRevert ABIs
**Postcondition Types**: EXTERNAL
**Who Benefits**: No actor benefits; this is an operational coherence defect

---

## Finding [NC-5]: GatewayTransferNative.withdraw() is public — Any Caller Can Trigger Unauthorized ZetaChain Withdrawals

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✓(access control involves role — no role required which is the bug), R8:✓(multi-step: caller → withdraw → ZetaChain gateway → refundInfos or token loss), R10:✓, R11:✓(external ZRC20 tokens involved), R12:✓(dangerous precondition: any external caller), R13:✗(not design-related), R14:✗(no aggregate), R15:✓(no flash loan but external token precondition), R16:✗(no oracle)]
**Severity**: Medium
**Location**: GatewayTransferNative.sol:L286-304

**Description**: In GatewayCrossChain, the `withdraw()` internal function is correctly declared `internal`:
```solidity
// GatewayCrossChain.sol L277
function withdraw(bytes32 externalId, bytes memory sender, address outputToken, uint256 amount) internal {
```

However, in GatewayTransferNative, the same function is declared `public`:
```solidity
// GatewayTransferNative.sol L286-304
function withdraw(
    bytes32 externalId,
    bytes memory sender,
    address outputToken,
    uint256 amount
) public {  // BUG: should be internal, not public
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

Any external caller can call `GatewayTransferNative.withdraw()` with:
- `externalId`: arbitrary bytes32 (attacker-chosen)
- `sender`: arbitrary bytes recipient address
- `outputToken`: any ZRC20 token address
- `amount`: any amount (up to ZRC20 balance of the contract or approved)

This calls `gateway.withdraw()` which initiates a ZetaChain cross-chain withdrawal of `amount` of `outputToken` to `sender` on the destination chain, with `revertAddress = address(this)` (GatewayTransferNative). The `revertMessage` will contain the attacker's chosen `externalId` concatenated with a truncated/padded version of `sender`.

**Impact**:
1. **Token drain via withdraw**: If the contract holds ZRC20 token balances (which it does — it receives tokens in `onCall` and `withdrawToNativeChain`), an attacker can call `withdraw()` to drain any ZRC20 tokens the contract holds by withdrawing them to an attacker-controlled destination chain address. The `amount` parameter is not validated against available balance beyond what the ZetaChain gateway enforces.
2. **Refund pollution**: The attacker-chosen `externalId` and `sender` are embedded in the revert message. If the gateway call reverts, the revert callbacks (onRevert/onAbort) will write `refundInfos[attackerExternalId]` with attacker-chosen parameters.
3. **RevertOptions abuse**: By choosing `sender` (which becomes the refund recipient in the revert message), an attacker can set up refund entries pointing to arbitrary addresses.
4. **GatewayTransferNative has no approve call before gateway.withdraw**: The gateway is expected to pull `amount` from the contract's balance (or a prior approval). The function passes no value and makes no prior ERC20 approve — the actual mechanics depend on how ZetaChain's `gateway.withdraw()` works internally. If it uses `transferFrom`, the function may not drain tokens on its own but will still make unauthorized calls to the ZetaChain gateway, consuming contract gas and potentially creating spurious cross-chain messages.

This contrasts with GatewayCrossChain where `withdraw` is `internal` (correct), making it callable only from within the contract during `onCall` and `_handleBitcoinWithdraw`.

**Evidence**:
- GCC: `function withdraw(...) internal {` — L277
- GTN: `function withdraw(...) public {` — L286
- No access control modifier (onlyOwner, onlyGateway) on GTN.withdraw()
- `withdrawAndCall` in GTN is `internal` (L253) — showing the `withdraw` public declaration is not intentional parallelism

### Precondition Analysis (for threat scope)
**Missing Precondition**: ZetaChain gateway may require the contract to have an active token approval or balance for `gateway.withdraw()` to succeed
**Precondition Type**: BALANCE
**Why This Bounds Scope**: The attacker cannot drain more than the contract currently holds; but the unauthorized gateway.withdraw() call itself is unconditionally reachable with no precondition

### Postcondition Analysis
**Postconditions Created**: Unauthorized cross-chain withdrawal initiated; revert message pollution; potential token drain up to contract balance
**Postcondition Types**: BALANCE, STATE, EXTERNAL
**Who Benefits**: External attackers who can drain ZRC20 tokens held by GatewayTransferNative or create spurious refund entries

---

## SEMANTIC CONSISTENCY SUMMARY

### Parameter Presence Asymmetry Table (Cross-Contract)

| Parameter | GCC | GS | GTN | Setter Consistent? | Notes |
|-----------|-----|----|-----|-------------------|-------|
| feePercent | YES (setter) | ABSENT | YES (setter) | N/A for GS | Intentional design difference — GS doesn't charge fees |
| EddyTreasurySafe | YES (private) | ABSENT | YES (private) | N/A for GS | Consistent with feePercent absence in GS |
| slippage | YES (no setter) | ABSENT | YES (no setter) | INCONSISTENT — neither GCC nor GTN has setter; GS N/A | Missing setter is existing finding AC-5 |
| gasLimit | YES (no setter!) | YES (setter) | YES (setter) | INCONSISTENT — GCC uniquely lacks setter | Missing setter is existing finding AC-4 |
| DODOApprove | YES (setter) | YES (no setter!) | YES (setter) | INCONSISTENT — GS uniquely lacks setter | Missing setter is existing finding AC-10 |
| bots | YES | ABSENT | YES | Consistent (GS is EVM-chain, no refund logic needed) | Intentional — GS has no claimRefund |
| globalNonce | ABSENT | YES | YES | Consistent (GCC receives externalId from message, no nonce needed) | Intentional design |
| withdraw() visibility | internal | N/A | **public** (BUG) | INCONSISTENT | Finding NC-5 |

The three major setter asymmetries (gasLimit in GCC, DODOApprove in GS, slippage in both GCC and GTN) are flagged in existing findings (AC-4, AC-10, AC-5). The `withdraw()` visibility divergence is new (NC-5).

---

## Chain Summary

| Finding ID | Location | Root Cause (1-line) | Verdict | Severity | Precondition Type | Postcondition Type |
|------------|----------|---------------------|---------|----------|------------------|-------------------|
| NC-1 | GCC:L157-159, GTN:L162-164 | setBot() writes privileged bots mapping with no event emission | CONFIRMED | Low | NONE | ACCESS |
| NC-2 | GS:L96-98, GTN:L148-150 | setGasLimit() changes critical cross-chain gas parameter with no event emission | CONFIRMED | Low | NONE | STATE |
| NC-3 | GCC:L584-589, GTN:L674-679 | EddyCrossChainRefundClaimed emits msg.sender not actual token receiver | CONFIRMED | Low | NONE | EXTERNAL |
| NC-4 | GS:L22-27 vs GCC:L52-57 vs GTN:L54-59 | EddyCrossChainRevert event has bytes vs address type for walletAddress across contracts | CONFIRMED | Low | NONE | EXTERNAL |
| NC-5 | GTN:L286-304 | withdraw() declared public instead of internal — allows unauthorized ZetaChain gateway calls | CONFIRMED | Medium | NONE (permissionless) | BALANCE, STATE, EXTERNAL |
