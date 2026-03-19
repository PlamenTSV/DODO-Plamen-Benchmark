# Design Stress Testing Findings

**Agent**: Design Stress Testing Agent
**Scope**: GatewayCrossChain.sol, GatewaySend.sol, GatewayTransferNative.sol
**Finding IDs**: [DST-1] through [DST-7]

---

## Chain Summary

| Finding ID | Postconditions Created | Postcondition Type | Who Benefits |
|------------|----------------------|-------------------|--------------|
| DST-1 | feePercent >= 1000 leaves zero or underflows output; owner can extract all user funds | STATE | Owner (malicious), attacker who can trigger owner action |
| DST-2 | Repeated onRevert/onAbort entries accumulate refundInfos; no balance accounting creates unmatched debt | STATE, BALANCE | Attacker, benign user confusion |
| DST-3 | Parameter change mid-flight silently applies to in-progress transactions on revert | STATE | Owner (malicious); attacker chaining with DST-1 |
| DST-4 | Concurrent onRevert + onAbort for same externalId: second call overwrites first, destroying the first refund amount | STATE | Attacker who can trigger both callbacks |
| DST-5 | ZetaChain gateway pause leaves funds locked in refundInfos with no recovery path other than superWithdraw | EXTERNAL, STATE | Owner recovery only; users locked out |
| DST-6 | Approval accumulation creates persistent approval grants to DODOApprove; after N transactions the residual approvals are non-zero | STATE | Compromised DODOApprove (if swapped) |
| DST-7 | slippage has no setter; once initialized wrong, all gas-token swaps are permanently misconfigured until upgrade | STATE | — (DoS/loss) |

---

## Finding [DST-1]: Unbounded feePercent Enables Complete Fund Extraction and Arithmetic Confusion

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5 | ✗6(no role beyond owner) | ✓7
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity fee path), R6:✓, R8:✓, R10:✓, R11:✗(no unsolicited transfer), R12:✓, R13:✓, R14:✓, R15:✗(no flash loan access), R16:✗(no oracle)]
**Depth Evidence**: [BOUNDARY:feePercent=999 → platformFee=(amount*999)/1000 ≈ 99.9% of amount], [BOUNDARY:feePercent=1000 → platformFee=amount → outputAmount=0 → _doMixSwap(0)], [VARIATION:feePercent 5→1001 → (amount*1001)/1000 > amount → amount-platformFeesForTx underflows (panics under Solidity ^0.8.20)]
**Severity**: High
**Location**: GatewayCrossChain.sol:298, GatewayTransferNative.sol:345

**Description**:
`feePercent` has no upper bound validation in `setFeePercent()` or in `initialize()`. The fee formula is:

```solidity
// GatewayCrossChain.sol L298
platformFeesForTx = (amount * feePercent) / 1000;
TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx);
```

Followed immediately by:
```solidity
// GatewayCrossChain.sol onCall L462
amount -= platformFeesForTx;
```

Three distinct failure regimes exist depending on the set value:

**Regime 1 — Near-total extraction (feePercent = 999)**: `platformFeesForTx = (amount * 999) / 1000`. Approximately 99.9% of user funds flow to EddyTreasurySafe. The remaining ~0.1% goes to the DODO swap. User receives essentially nothing.

**Regime 2 — Total extraction (feePercent = 1000)**: `platformFeesForTx = amount`. The entire amount is transferred to EddyTreasurySafe. `amount -= platformFeesForTx` sets `amount = 0`. `_doMixSwap` is called with `amount = 0`, which will either fail (DODO minimum check) or return 0. The cross-chain call then attempts to withdraw 0 tokens, likely reverting through the gateway.

**Regime 3 — Arithmetic panic (feePercent > 1000)**: `platformFeesForTx = (amount * feePercent) / 1000 > amount`. The subtraction `amount -= platformFeesForTx` REVERTS with underflow panic under Solidity ^0.8.20. This DoSes the `onCall` handler — the gateway cannot deliver the message, triggering `onRevert`. The revert sends tokens back to the contract itself (`revertAddress: address(this)`), and the refund path activates. However, in the regime-3 case, **no `onRevert` would actually be called by the gateway on onCall failure** because onCall is the handler itself — the gateway has already credited the tokens; the revert means the tokens are effectively lost in the gateway's internal accounting.

The identical pattern exists in GatewayTransferNative.sol:345-346 and in `withdrawToNativeChain` at L551.

The `setFeePercent()` function applies to ALL future transactions immediately:
```solidity
// GatewayCrossChain.sol L142-144
function setFeePercent(uint256 _feePercent) external onlyOwner {
    feePercent = _feePercent;
    emit FeePercentUpdated(_feePercent);
}
```

No time-lock, no maximum, no event verification of bounds.

**Impact**:
- At `feePercent = 999`: Owner captures ~99.9% of all cross-chain swap amounts permanently. Equivalent to a rug-pull mechanism.
- At `feePercent = 1000`: Every cross-chain swap sends ALL user funds to EddyTreasurySafe. Users receive 0 output.
- At `feePercent > 1000`: `onCall` panics; depending on ZetaChain gateway behavior on handler revert, user tokens may be unrecoverable (gateway may lack a recovery path if the handler itself reverts during the gateway's credit-then-call sequence).
- This applies to both GatewayCrossChain (for cross-chain swaps) and GatewayTransferNative (for ZetaChain native transfers and `withdrawToNativeChain`).

**Evidence**:
```solidity
// GatewayCrossChain.sol L297-300
function _handleFeeTransfer(address zrc20, uint256 amount) internal returns (uint256 platformFeesForTx) {
    platformFeesForTx = (amount * feePercent) / 1000; // NO UPPER BOUND ON feePercent
    TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx);
}

// GatewayCrossChain.sol L461-462
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx; // UNDERFLOW if feePercent > 1000
```

### Postcondition Analysis
**Postconditions Created**: feePercent >= 1000 leaves outputAmount = 0 or reverts; feePercent = 999 extracts 99.9% to treasury
**Postcondition Types**: STATE, BALANCE
**Who Benefits**: Malicious owner; any party that can exploit the revert-during-onCall scenario

---

## Finding [DST-2]: Refund State Accumulation Without Token Balance Accounting Creates Phantom Debt

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5 | ✗6(N/A — no role distinction for refundInfos) | ✓7
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single accumulation), R6:✗(no semi-trusted role), R8:✓, R10:✓, R11:✗(no unsolicited token), R12:✓, R13:✗(not design-related), R14:✓, R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [BOUNDARY:N=1000 sequential onRevert calls → refundInfos maps 1000 entries], [TRACE:onRevert(externalId, amount) → refundInfos[externalId].amount set, no balance check → claimRefund attempts safeTransfer → fails if contract lacks tokens]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:533-547, GatewayTransferNative.sol:623-637

**Description**:
The refund system stores refund obligations in `refundInfos` without verifying the contract holds sufficient token balance to satisfy them. When ZetaChain's gateway calls `onRevert()` or `onAbort()`, the contract records the obligation:

```solidity
// GatewayCrossChain.sol L533-547
RefundInfo memory refundInfo = RefundInfo({
    externalId: externalId,
    token: context.asset,
    amount: context.amount,
    walletAddress: walletAddress
});
refundInfos[externalId] = refundInfo;
```

The gateway delivers the actual tokens when calling `onRevert` — the `context.asset` and `context.amount` represent tokens the gateway transfers to the contract at the time of the revert call. Under normal operation, `context.amount` tokens arrive with the call. However, the design creates two failure modes:

**Failure Mode 1 — Gateway delivers less than context.amount**: If ZetaChain's gateway implementation delivers tokens separately from the callback (or if there is any discrepancy between `context.amount` and actual transferred tokens), the mapping records a larger obligation than what the contract holds. `claimRefund()` then calls `safeTransfer(refundInfo.token, receiver, refundInfo.amount)` which fails when the contract has insufficient balance — the user cannot claim their refund.

**Failure Mode 2 — 1000 refunds in rapid succession**: Under sequential stress with N=1000 onRevert calls each for different externalIds, the contract accumulates 1000 `RefundInfo` entries. The `refundInfos` mapping is unbounded — no limit on entries. Each entry independently attempts to claim from the contract's token balance. If the gateway correctly delivered tokens for each, there is no direct accounting issue per-se. However, if a single `safeTransfer` to EddyTreasurySafe in `_handleFeeTransfer` fails (e.g., EddyTreasurySafe is a contract that reverts), then fee transfer fails, `onCall` reverts, the gateway triggers `onRevert`, but the tokens haven't been swept — creating double-counting risk.

**Critical gap**: There is NO check that `address(this).balance of refundInfo.token >= refundInfo.amount` before storing the refund. The mapping records a future obligation based solely on the gateway's reported amount, not the contract's actual balance. If the gateway or an upstream component has a bug and reports a higher amount than delivered, the refund is permanently uncollectable.

```solidity
// GatewayCrossChain.sol L571-590 — claimRefund does no balance check
function claimRefund(bytes32 externalId) external {
    RefundInfo storage refundInfo = refundInfos[externalId];
    // ...
    TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount);
    delete refundInfos[externalId];
}
```

If `safeTransfer` reverts (insufficient balance), the `delete` never executes, so the refundInfo stays stored permanently — a stuck refund with no recovery path for the user other than `superWithdraw` (owner-only).

**Impact**:
- 1000 accumulated refunds with small balance discrepancies → multiple users unable to claim, stuck funds
- No partial-claim mechanism: if the contract has 999 units but refundInfo says 1000, the entire claim reverts
- `superWithdraw` (owner-only) is the only recovery path, requiring trust in the owner to manually correct

**Evidence**:
```solidity
// onRevert — stores obligation, doesn't verify token delivery
refundInfos[externalId] = refundInfo; // records context.amount as owed

// claimRefund — transfers stored amount with no balance pre-check
TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount);
delete refundInfos[externalId]; // only reached if transfer succeeds
```

### Postcondition Analysis
**Postconditions Created**: refundInfos entries persist permanently if claimRefund reverts; no recovery except owner superWithdraw
**Postcondition Types**: STATE, BALANCE
**Who Benefits**: — (this is a loss state, not a gain state for any party)

---

## Finding [DST-3]: Parameter Change During In-Flight Transactions Retroactively Affects Revert Handling

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5,6,7
**Rules Applied**: [R4:✗(evidence clear), R5:✓, R6:✓, R8:✓, R10:✓, R11:✗(no unsolicited token), R12:✓, R13:✓, R14:✓, R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [VARIATION:feePercent 5→999 mid-flight → 100 in-progress transactions that revert now have gasLimit in revertMessage computed with OLD gasLimit but onRevert callback uses NEW gasLimit for any subsequent operations], [TRACE:setFeePercent(999) during 100 in-flight txs → all 100 onRevert calls use new feePercent=999 for any fee-bearing revert operations]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:142-155, GatewayTransferNative.sol:143-164, GatewaySend.sol:96-98

**Description**:
All three contracts expose admin parameter setters that take effect immediately with no transition period, time-lock, or protection for in-flight (already-submitted) cross-chain transactions.

The cross-chain message lifecycle is asynchronous: a user calls `depositAndCall()` on Chain A, the message travels to ZetaChain (minutes to hours), then `onCall()` executes on ZetaChain. During this window, an admin can change:
- `feePercent` (GatewayCrossChain, GatewayTransferNative)
- `gasLimit` (GatewaySend, GatewayTransferNative — NOT GatewayCrossChain which has no setter)
- `DODORouteProxy` (all contracts)
- `DODOApprove` (GatewayCrossChain, GatewayTransferNative)
- `gateway` (all contracts)
- `slippage` (no setter — but this makes recovery impossible if wrong at init)

**Concrete scenario with 100 in-flight transactions**:

1. 100 users submit cross-chain swaps. `revertMessage` in `RevertOptions` contains `gasLimit` at the time of submission (embedded in the ZetaChain protocol's revert routing, not in the message itself — however `onRevertGasLimit: gasLimit` IS recorded at submission time into ZetaChain's revert options).

2. Owner calls `setFeePercent(999)` (near-100% fee). GatewayCrossChain and GatewayTransferNative immediately apply the new rate.

3. All 100 pending `onCall()` handlers execute with `feePercent = 999`. Users who expected 0.5% fee now lose 99.9% to the treasury. The transaction was irreversible from the user's perspective once submitted.

4. If `onCall` reverts for any reason and triggers `onRevert`, the returned `context.amount` is the amount AFTER the gateway's handling — but if the handler reverted before the fee transfer, the full amount reverts back. If it reverted AFTER the fee transfer (fees already sent to treasury), the revert amount is the post-fee amount. Users cannot recover the fee.

**Critical asymmetry**: The `revertMessage` encodes `bytes.concat(externalId, bytes20(msg.sender))` at submission time (GatewaySend). If `gasLimit` changes, the `onRevertGasLimit` stored in ZetaChain's revert options was set at submission. If gasLimit is changed to 0, new transactions would fail but in-flight ones still use the stored value. Conversely, if `DODORouteProxy` is swapped to a malicious contract between submission and execution, the DODO swap in `onCall` is now executed via the malicious router — all in-flight swaps with swapData get routed through the new address.

```solidity
// GatewayCrossChain.sol L337-360
function _doMixSwap(bytes memory swapData, uint256 amount, MixSwapParams memory params) internal returns (uint256 outputAmount) {
    IZRC20(params.fromToken).approve(DODOApprove, amount); // uses current DODOApprove
    return IDODORouteProxy(DODORouteProxy).mixSwap(...); // uses current DODORouteProxy
}
```

**Impact**:
- Fee increase during in-flight window: 100 users each lose up to 99.5% more than expected
- DODORouteProxy swap during in-flight window: all pending cross-chain swaps are routed through the new (potentially malicious) router; approved tokens can be stolen
- No user can detect or prevent this — the parameter change is invisible to them after submission
- Severity escalates to Critical if `DODORouteProxy` is swapped to an attacker-controlled contract

**Evidence**:
```solidity
// No time-lock on any setter:
function setFeePercent(uint256 _feePercent) external onlyOwner { // immediate
    feePercent = _feePercent;
}
function setDODORouteProxy(address _dodoRouteProxy) external onlyOwner { // immediate
    DODORouteProxy = _dodoRouteProxy;
}
// onCall uses current state, not state-at-submission:
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount); // current feePercent
uint256 outputAmount = _doMixSwap(decoded.swapDataZ, amount, params); // current DODORouteProxy
```

### Postcondition Analysis
**Postconditions Created**: All in-flight transactions processed with new parameters; users cannot predict actual output at submission time
**Postcondition Types**: STATE
**Who Benefits**: Owner (if fee raised); attacker (if DODORouteProxy swapped to malicious contract)

---

## Finding [DST-4]: Concurrent onRevert + onAbort for Same externalId Overwrites Refund, Destroying Funds

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5 | ✗6(N/A — gateway-controlled) | ✓7
**Rules Applied**: [R4:✓, R5:✗(single user per externalId), R6:✗(no semi-trusted role path), R8:✓, R10:✓, R11:✗(no unsolicited token), R12:✓, R13:✗(not design-claimed), R14:✗(no aggregate), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [TRACE:onRevert(externalId, tokenA, 100) → refundInfos[externalId]={tokenA,100,addr}], [TRACE:onAbort(externalId, tokenB, 50) → refundInfos[externalId]={tokenB,50,addr}(OVERWRITES)], [BOUNDARY:after overwrite, tokenA-100 is lost — no tracking]
**Severity**: High
**Location**: GatewayCrossChain.sol:517-568, GatewayTransferNative.sol:607-659

**Description**:
Both `onRevert()` and `onAbort()` write to the same `refundInfos[externalId]` mapping slot without checking for existing entries. In ZetaChain's protocol design, `onAbort` is called when the `onRevert` handler itself fails. However, the ZetaChain protocol could theoretically (under race conditions, protocol bugs, or specific gateway implementations) deliver both callbacks for the same `externalId`.

More concretely: the contracts use the same `externalId` derived from the cross-chain message for both `onRevert` and `onAbort`. The `onAbort` always overwrites:

```solidity
// GatewayCrossChain.sol onAbort L555-561
RefundInfo memory refundInfo = RefundInfo({
    externalId: externalId,
    token: abortContext.asset,
    amount: abortContext.amount,
    walletAddress: walletAddress
});
refundInfos[externalId] = refundInfo; // UNCONDITIONAL WRITE — overwrites any existing entry
```

```solidity
// GatewayCrossChain.sol onRevert L533-539 (non-52-byte path)
RefundInfo memory refundInfo = RefundInfo({...});
refundInfos[externalId] = refundInfo; // UNCONDITIONAL WRITE
```

**Attack/failure scenario**:

1. Cross-chain transaction reverts. `onRevert()` is called: stores `refundInfos[externalId] = {tokenA, 100, btcAddress}`. The `onRevert` direct transfer path is NOT taken (walletAddress.length != 52). 100 units of tokenA are now held by the contract, pending claim.

2. ZetaChain's gateway (due to a bug, double-delivery, or protocol-level race) also calls `onAbort()` for the same `externalId`. The `onAbort` path ALWAYS stores to mapping (no direct-transfer path). It overwrites: `refundInfos[externalId] = {tokenB, 50, btcAddress}`.

3. The first refund (tokenA, 100) is now permanently lost — the mapping entry is overwritten, `claimRefund` will return tokenB/50, and tokenA/100 remains stuck in the contract with no reference.

4. `superWithdraw` (owner-only) is the only recovery, requiring the owner to manually identify the discrepancy from event logs.

**Even without double-delivery**: If `onRevert` is called first via the direct-transfer path (length == 52, tokens sent immediately) and then `onAbort` is called for the same externalId (which ZetaChain's protocol guarantees should not happen, but the contracts provide no defense-in-depth), the `onAbort` would store a new refund. An authorized bot could then claim these incorrectly recorded tokens.

**Design gap**: Neither `onRevert` nor `onAbort` checks `require(refundInfos[externalId].externalId == bytes32(0), "ALREADY_REFUNDED")`. The assumption is that ZetaChain guarantees exactly-once delivery, but no on-chain defense validates this.

**Impact**:
- If both callbacks are delivered for the same externalId: one refund is permanently destroyed
- The first-processed refund's tokens remain in the contract but are unreachable via claimRefund
- Loss amount = the first callback's `context.amount` (whatever the user originally sent)
- Recovery requires owner intervention via `superWithdraw`

**Evidence**:
```solidity
// Both functions write to same key without existence check:
// onRevert:
refundInfos[externalId] = refundInfo; // line 539 (GatewayCrossChain)

// onAbort:
refundInfos[externalId] = refundInfo; // line 561 (GatewayCrossChain) — overwrites silently
```

### Precondition Analysis
**Missing Precondition**: ZetaChain guarantees exactly-once onRevert/onAbort delivery per externalId under normal operation
**Precondition Type**: EXTERNAL
**Why This Blocks**: The attack requires either a ZetaChain protocol bug or double-delivery, which is not the normal case

### Postcondition Analysis
**Postconditions Created**: Overwritten refundInfo loses the first refund permanently; tokens stuck in contract
**Postcondition Types**: STATE, BALANCE
**Who Benefits**: — (loss state; owner via superWithdraw recovers tokens but user cannot)

---

## Finding [DST-5]: ZetaChain Gateway Pause Leaves Stored Refunds Permanently Inaccessible Without Owner Intervention

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4 | ✗5(N/A — external dependency) | ✗6(N/A) | ✓7
**Rules Applied**: [R4:✓, R5:✗(single user per externalId), R6:✗(no semi-trusted role in direct path), R8:✓, R10:✓, R11:✗(no unsolicited token), R12:✓, R13:✓, R14:✗(no aggregate variable), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [TRACE:gateway.pause() → onCall/onRevert/onAbort still callable (onlyGateway — not gateway's internal state), claimRefund() still callable, superWithdraw() still callable], [BOUNDARY:gateway replaced via setGateway(newGateway) → old refundInfos still claimable but new onRevert/onAbort go to new contract]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:517-590, GatewayTransferNative.sol:607-680

**Description**:
The protocol's refund system has two distinct layers: (1) tokens physically held by the contract, and (2) `refundInfos` mappings tracking which externalId is owed which amount.

When ZetaChain's gateway is paused or experiences an outage, the following dynamics apply:

**Layer 1 — claimRefund() is NOT gateway-dependent**: `claimRefund()` has no `onlyGateway` modifier. Users can call it directly anytime, regardless of gateway state. The mapping entries written by prior `onRevert`/`onAbort` calls remain in storage and are claimable.

**Layer 2 — New refunds CANNOT be created**: `onRevert` and `onAbort` are `onlyGateway`. If the gateway is paused or permanently replaced, no new refund entries can be created. In-flight transactions that fail during a gateway pause cannot be reverted-and-refunded through the normal path.

**Critical scenario — Gateway replaced via setGateway()**:
```solidity
// GatewayCrossChain.sol L147-150
function setGateway(address payable _gateway) external onlyOwner {
    gateway = GatewayZEVM(_gateway);
    emit GatewayUpdated(_gateway);
}
```

If the owner sets a new gateway address:
1. All future `onRevert`/`onAbort` calls from the old gateway are rejected (onlyGateway now checks the new address)
2. In-flight transactions submitted before the gateway change that subsequently revert via the OLD gateway cannot deliver their refund to the contract
3. Those tokens are effectively lost — the old gateway holds them in its revert pool but the contract now rejects its callbacks

**No recovery path for users**: If in-flight transactions' refund tokens are stranded with the old gateway, neither `claimRefund()` nor `superWithdraw()` can recover them (the tokens never arrive in the contract). Only the ZetaChain team can recover from the old gateway directly.

**Additional concern — abortAddress = address(0)**:
```solidity
// GatewayCrossChain.sol withdraw() L284-293
RevertOptions({
    revertAddress: address(this),
    callOnRevert: true,
    abortAddress: address(0), // Zero abort address — tokens burned if abort triggered
    revertMessage: ...,
    onRevertGasLimit: gasLimit
})
```

If ZetaChain's gateway calls the abort path and `abortAddress = address(0)`, tokens may be sent to `address(0)` (burned) rather than returned. This means transactions that reach the abort state lose funds permanently, with no recourse.

**Impact**:
- Gateway pause (ZetaChain infrastructure event): in-flight transactions cannot be refunded through normal `onRevert`/`onAbort` path
- Gateway replacement (owner action): in-flight transactions stranded with old gateway → user funds lost
- `abortAddress = address(0)`: aborted transactions lose tokens to the zero address
- Existing `refundInfos` remain claimable (positive), but new refunds cannot be recorded (negative)

**Evidence**:
```solidity
// onRevert and onAbort require gateway to call them:
modifier onlyGateway() {
    if (msg.sender != address(gateway)) revert Unauthorized();
    _;
}
// abortAddress hardcoded to address(0) in both contracts:
abortAddress: address(0), // GatewayCrossChain.sol L263, L288; GatewayTransferNative.sol L272, L300
```

### Postcondition Analysis
**Postconditions Created**: In-flight transactions during gateway pause/replace cannot be refunded; aborted transactions burn tokens
**Postcondition Types**: EXTERNAL, STATE
**Who Benefits**: — (loss state)

---

## Finding [DST-6]: Approval Accumulation After N Transactions Creates Persistent Non-Zero Approval Residuals

**Verdict**: PARTIAL
**Step Execution**: ✓1,2,3 | ✓4 | ✓5 | ✗6(N/A) | ✓7
**Rules Applied**: [R4:✓, R5:✗(single approval per token), R6:✓, R8:✓, R10:✓, R11:✗(no unsolicited token), R12:✓, R13:✗(not design-claimed), R14:✗(no aggregate), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [BOUNDARY:N=1 DODO swap for 1000 USDC.e → approve(DODOApprove, 1000) → swap uses 998 → residual approval = 1000-998 = 2 USDC.e to DODOApprove], [VARIATION:N=100 transactions each with residual 2 → total residual accumulation potential if DODOApprove is changed to attacker address → all residuals from all tokens become drainable]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:346, GatewayTransferNative.sol:434

**Description**:
Both `_doMixSwap` implementations approve `DODOApprove` for the FULL swap amount before calling `mixSwap`:

```solidity
// GatewayCrossChain.sol L346
IZRC20(params.fromToken).approve(DODOApprove, amount);
```

```solidity
// GatewayTransferNative.sol L434
IZRC20(params.fromToken).approve(DODOApprove, amount);
```

DODO's `mixSwap` may not consume the ENTIRE approved amount — for example, when slippage tolerance causes the actual swap input to be less than `amount`, or when `fromTokenAmount < amount`. The ERC20 `approve` call sets an ABSOLUTE allowance (not incremental). On most ZRC20 tokens (which follow ERC20 semantics), this replaces any prior allowance with the new value. However, between the approval transaction and the actual transfer by DODOApprove, the approval is live.

**After N=100 transactions**:
- Each `onCall` execution sets `approve(DODOApprove, amount_i)` for the transaction's input amount
- After `mixSwap` executes, any unused approval remains: `allowance(contract, DODOApprove) = amount_i - actual_consumed_i`
- The NEXT transaction calls `approve(DODOApprove, amount_{i+1})`, which RESETS the allowance to `amount_{i+1}` (overwriting the residual)
- Under standard ERC20: no accumulation because each `approve` overwrites. Residual is only the current transaction's unused amount.

**However**: If `DODOApprove` is atomically swapped to a malicious address via `setDODOApprove()` WHILE a transaction is in-flight (approval granted but `mixSwap` not yet called in the same tx), the attacker's address gets the approval. Because `onCall` is atomic within a single transaction, this cannot happen in one tx — but if DODOApprove is changed BETWEEN transactions and a prior approval residual exists (ERC20 approve set to old DODOApprove is not automatically revoked), the old DODOApprove retains its allowance.

**The actual risk**: When `setDODOApprove(newAddress)` is called, ALL prior approvals granted to the OLD DODOApprove address are NOT revoked. The old DODOApprove can still pull tokens if the allowance from a prior transaction's approval is non-zero. After 100 transactions with 100 different tokens, the contract has 100 different active allowances to the OLD DODOApprove address that are never explicitly revoked.

```solidity
// No revocation after setDODOApprove:
function setDODOApprove(address _dodoApprove) external onlyOwner {
    DODOApprove = _dodoApprove;
    emit DODOApproveUpdated(_dodoApprove);
    // Old DODOApprove address still has approval for any token approved in last N transactions
}
```

**Impact**:
- After 100 transactions involving 100 different ZRC20 tokens: up to 100 residual approvals remain for old DODOApprove
- If old DODOApprove is compromised (or IS the attacker), it can drain any residual allowance from the contract for all 100 tokens
- The risk is bounded by the residual amounts (swap rounding, not full amounts) unless the approval was set but `mixSwap` reverted, in which case the FULL approved amount remains accessible to old DODOApprove
- In the revert case: `onCall` transaction atomically approves then calls mixSwap. If mixSwap reverts, entire tx reverts including the approve — no residual. So within-tx revert does not create residual. The risk is specifically at DODOApprove address rotation.

**Impact severity note**: The precondition (owner rotating DODOApprove to a new address AND old address being compromised/malicious) requires owner action, reducing likelihood. However, the design provides no protection.

**Evidence**:
```solidity
// Approval set without post-swap revocation:
IZRC20(params.fromToken).approve(DODOApprove, amount); // set
IDODORouteProxy(DODORouteProxy).mixSwap(...); // may consume < amount
// No: approve(DODOApprove, 0) after swap
```

### Precondition Analysis
**Missing Precondition**: DODOApprove must be rotated (setDODOApprove called) for prior approvals to be exploitable by old address
**Precondition Type**: STATE, ACCESS
**Why This Blocks**: Under normal operation with a fixed DODOApprove address, residual approvals are simply overwritten by the next transaction's `approve()` call

### Postcondition Analysis
**Postconditions Created**: After DODOApprove rotation, old address retains non-revoked allowances for all tokens approved in prior transactions
**Postcondition Types**: STATE
**Who Benefits**: Old DODOApprove address holder (if compromised); attacker who can cause owner to rotate DODOApprove

---

## Finding [DST-7]: Immutable slippage Parameter and Missing gasLimit Setter Create Permanently Broken Configurations

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,4,5 | ✗6(N/A) | ✓7
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single variable), R6:✗(no role), R8:✓, R10:✓, R11:✗(no unsolicited token), R12:✓, R13:✓, R14:✓, R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [BOUNDARY:slippage=0 → amountInMax=amountsQuote[0] (exact, no tolerance) → any gas price spike between quote and swap reverts], [BOUNDARY:slippage=1001 → amountInMax = amountsQuote[0] + (1001*amountsQuote[0])/1000 > 2*quote → contract will spend up to 2x the quoted amount for gas token], [TRACE:GatewayCrossChain.gasLimit=0 (initialized) → withdrawGasFeeWithGasLimit(0) → dynamic gas fee calculation with 0 limit → may return 0 gasFee or revert → all cross-chain withdrawals broken]]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:35, GatewayTransferNative.sol:37, GatewayCrossChain.sol (no setGasLimit)

**Description**:
The protocol has two permanent configuration inadequacy problems:

**Problem 1 — `slippage` has no setter in either ZetaChain contract**:

```solidity
// constraint_variables.md confirms:
// slippage: "initialize ONLY" for both GatewayCrossChain and GatewayTransferNative
// No setter function exists in either contract
```

`slippage` is used exclusively in `_swapAndSendERC20Tokens()`:
```solidity
// GatewayCrossChain.sol L315
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
```

If `slippage` is initialized incorrectly (e.g., `slippage = 0` → exact-price swap that reverts on any market movement; `slippage = 1001` → amountInMax > 2x quoted price → severe sandwich attack exposure), the ONLY fix is a full UUPS upgrade. There is no emergency update path.

**Design stress at slippage = 0**:
- `amountInMax = amountsQuote[0]` exactly
- `swapTokensForExactTokens(gasFee, amountsQuote[0], ...)` will revert if the actual price requires even 1 wei more
- Any gas token price increase between `getAmountsIn()` call and `swapTokensForExactTokens()` execution causes revert
- ALL cross-chain swaps requiring gas token conversion (targetZRC20 != gasZRC20) permanently fail
- Users' tokens are locked pending `onRevert` callbacks; if those fail, tokens go to `refundInfos`

**Design stress at slippage > 1000**:
- `amountInMax` exceeds 2x the quoted price, allowing the Uniswap pool to consume up to `amountInMax` of the user's target tokens
- Effectively reduces the user's output amount by up to `slippage/1000 * amountsQuote[0]` extra tokens
- At `slippage = 999`, the user can lose up to ~50% of output to sandwich attacks on the gas swap

**Problem 2 — GatewayCrossChain has no setGasLimit()**:

```solidity
// GatewaySend.sol — HAS setGasLimit:
function setGasLimit(uint256 _gasLimit) external onlyOwner { gasLimit = _gasLimit; }

// GatewayTransferNative.sol — HAS setGasLimit:
function setGasLimit(uint256 _gasLimit) external onlyOwner { gasLimit = _gasLimit; }

// GatewayCrossChain.sol — NO setGasLimit function
// gasLimit is set only in initialize() and cannot be changed
```

`gasLimit` in GatewayCrossChain is used in:
- `withdrawGasFeeWithGasLimit(gasLimit)` — determines gas fee for cross-chain withdrawals
- `CallOptions({ gasLimit: gasLimit })` — gas limit for the cross-chain call
- `RevertOptions({ onRevertGasLimit: gasLimit })` — gas limit for revert handling

If ZetaChain updates gas requirements (common in actively developed infrastructure), or if the initialized `gasLimit` is set too low (causing all cross-chain operations to fail with out-of-gas) or too high (over-allocating gas fees, consuming excess user funds), the ONLY fix is a UUPS upgrade. There is no emergency path.

**Impact**:
- Wrong `slippage` at initialization: ALL cross-chain swaps requiring gas token conversion (targetZRC20 != gasZRC20) are permanently broken until a UUPS upgrade is performed. This path is required for any non-native-gas-token cross-chain swap.
- Wrong `gasLimit` in GatewayCrossChain: all cross-chain withdrawals are broken with incorrect gas allocations. Cannot be fixed without upgrade.
- Upgrade path exists (UUPS) but: (1) requires owner action and a new implementation, (2) breaks the expectation of configurable operational parameters, (3) other contracts (GatewaySend, GatewayTransferNative) have the setter pattern — this is an inconsistency, not a design choice.

**Evidence**:
```solidity
// GatewayCrossChain.sol — initialize only, no setter for slippage:
function initialize(..., uint256 _slippage, uint256 _gasLimit) public initializer {
    slippage = _slippage;
    gasLimit = _gasLimit;
    // No setSlippage(), no setGasLimit() in this contract
}

// Compared to GatewayTransferNative.sol which has:
function setGasLimit(uint256 _gasLimit) external onlyOwner { gasLimit = _gasLimit; }
// But still no setSlippage() — same problem for slippage in both ZetaChain contracts
```

### Postcondition Analysis
**Postconditions Created**: Wrong slippage/gasLimit at init → permanent DoS of affected swap paths until UUPS upgrade; no runtime correction possible
**Postcondition Types**: STATE
**Who Benefits**: — (operational risk; no attacker benefit beyond DoS)
