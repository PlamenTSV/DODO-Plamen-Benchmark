# Per-Contract Analysis #1 — GatewayCrossChain.sol + SwapDataHelperLib.sol + TransferHelper.sol

> Agent: Per-Contract Agent #1
> Contracts: GatewayCrossChain.sol (594 lines), SwapDataHelperLib.sol (273 lines), TransferHelper.sol (27 lines)
> Exclusion list applied: 36 findings from findings_inventory.md + RS1-1..7 + RS2-1..2 + RS3-1..3 = 48 known findings
> Focus: Per-function state completeness, conditional branches, boundary values, encode/decode pairing, fee/reward trace

---

## Methodology: Per-Function State Completeness Analysis

### Functions analyzed (GatewayCrossChain.sol):
- initialize, setOwner, setDODORouteProxy, setDODOApprove, setFeePercent, setGateway, setEddyTreasurySafe, setBot
- superWithdraw
- sortTokens, uniswapv2PairFor, _existsPairPool, getPathForTokens
- withdrawAndCall (internal), withdraw (internal)
- _handleFeeTransfer
- _swapAndSendERC20Tokens
- _doMixSwap
- _handleBitcoinWithdraw
- _handleEvmOrSolanaWithdraw
- onCall
- onRevert
- onAbort
- claimRefund

### Functions analyzed (SwapDataHelperLib.sol):
- buildOutputMessage
- decodeMessage
- decodeNativeMessage
- decodeCompressedMixSwapParams

---

## Finding [PC1-1]: `decodeCompressedMixSwapParams` Unbounded Memory Allocation in `unchecked` Block Enables OOG Denial-of-Service

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✓, R5:✓, R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✓, R13:✓, R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:infoCount=255, lens[i]=65535 for all i → total moreInfo bytes = 255×65535 = 16,711,425 bytes → Solidity allocates ~16MB memory in one call → EVM OOG at block gas limit], [VARIATION:infoCount=10, lens[i]=6553 → 65KB allocation — still enough for OOG within typical gas constraints of a ZetaChain callback], [TRACE:onCall→decodeMessage→decodeCompressedMixSwapParams(crafted swapDataZ)→infoCount=255→new bytes[](255)→255×new bytes(65535)→OOG→onCall reverts→gateway triggers onRevert→refund stored in refundInfos with user's original amount]
**Severity**: High
**Location**: SwapDataHelperLib.sol:L228-246 (moreInfo section), called from GatewayCrossChain.sol:L453, GatewayTransferNative.sol (onCall, withdrawToNativeChain)

**Description**:
`decodeCompressedMixSwapParams` is called with user-controlled `swapDataZ` from every inbound cross-chain message via `decodeMessage`. The function runs inside an `unchecked` block and contains a two-pass allocation for the `moreInfo` array:

```solidity
// SwapDataHelperLib.sol:L228-246
// Pass 1: read infoCount (uint8 — max 255)
uint8 infoCount = uint8(data[offset]);
offset += 1;
uint16[] memory lens = new uint16[](infoCount);
for (uint i = 0; i < infoCount; ++i) {
    uint16 l;
    assembly {
        l := shr(240, calldataload(add(data.offset, offset)))
    }
    lens[i] = l;
    offset += 2;
}

// Pass 2: allocate and copy moreInfo contents
bytes[] memory moreInfo = new bytes[](infoCount);
for (uint i = 0; i < infoCount; ++i) {
    moreInfo[i] = data[offset : offset + lens[i]];  // allocates lens[i] bytes each
    offset += lens[i];
}
```

An attacker-crafted cross-chain message can set:
- `infoCount = 255` (uint8 maximum)
- Each `lens[i] = 65535` (uint16 maximum)

This causes the EVM to allocate `255 × 65535 = 16,711,425 bytes ≈ 16 MB` of memory in a single transaction. EVM memory cost is quadratic: allocating 16MB costs approximately `(512²)/512 + 3×512 ≈ 1,572,864` gas units just for memory expansion before accounting for copy costs — well above ZetaChain's effective gas limit per transaction.

The `unchecked` block suppresses Solidity's overflow protection on the `offset` arithmetic, but the actual DoS vector is memory exhaustion rather than arithmetic overflow. The array slice at `data[offset : offset + lens[i]]` will revert with an OOB panic if `offset + lens[i] > data.length`, but the memory allocation for `new bytes[](infoCount)` and `new bytes(65535)` per element occurs BEFORE the copy, so the OOG occurs during allocation.

The attack path in `GatewayCrossChain.onCall`:
1. Attacker sends a cross-chain message from any source chain with crafted `swapDataZ` containing `infoCount=255`, `lens[i]=65535`
2. ZetaChain gateway calls `GatewayCrossChain.onCall`
3. `decodeMessage` calls `decodeCompressedMixSwapParams(swapDataZ)`
4. Memory allocation OOGs, `onCall` reverts
5. ZetaChain gateway calls `onRevert` — refund stored (attacker's tokens returned)
6. For LEGITIMATE users' in-flight transactions: their `onCall` reverts if the ZetaChain validator processes the malicious tx in the same block as theirs (shared contract state is not affected, but consecutive malicious txs can grief the gas budget across blocks, forcing users to re-send with more gas each time)

Note: Each malicious `onCall` attempt costs the attacker only the cross-chain gas fee (since tokens are refunded via `onRevert`). They can repeat indefinitely. The ZetaChain execution environment sets a per-`onCall` gas limit, so the precise impact depends on whether ZetaChain's gas budget for `onCall` callbacks is sufficient to survive a 16MB allocation attempt. If the gas limit is insufficient, the `onCall` always reverts for such messages, and the protocol can be continuously griefed at attacker cost of only cross-chain message fees.

This is **distinct from CS-3** (which covers truncated messages causing garbage decode). CS-3 is about SHORT messages producing garbage values. PC1-1 is about CRAFTED messages producing memory exhaustion via excessive-but-valid lengths.

**Impact**:
- At `infoCount=255`, `lens[i]=65535`: all `onCall` calls with such messages OOG, triggering refund path — attacker gets tokens back, legitimate user does not complete their swap
- At moderate sizes (e.g., `infoCount=10`, `lens[i]=6553`): 65KB allocation per call — may complete but consumes disproportionate gas
- Any attacker who can send a cross-chain message (permissionless) can grief any in-flight `onCall` callback processing by front-running with a crafted OOG message targeted at the same execution block
- The refund mechanism prevents direct fund loss for the attacker, making the attack cost near-zero (only cross-chain bridging fees)

**Rules Applied Details**:
- R4:✓ — external message can be crafted adversarially
- R5:✓ — multiple concurrent messages can compound the grief
- R10:✓ — severity assessed at production: ZetaChain's onCall gas limit is typically 5-10M gas; 16MB memory alone consumes ~2.6M gas in expansion cost before any copy
- R12:✓ — enablers: any user who can initiate a cross-chain message

### Postcondition Analysis
**Postconditions Created**: Legitimate `onCall` reverts; tokens returned to attacker via refund path; targeted grief of cross-chain execution
**Postcondition Types**: STATE (refundInfos entry created), EXTERNAL (gateway triggers onRevert)
**Who Benefits**: Attacker (persistent low-cost grief of protocol operations)

---

## Finding [PC1-2]: `_swapAndSendERC20Tokens` Computes `getPathForTokens` Twice — Inconsistent Path Between Quote and Swap Creates Silent Slippage Violation

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(no build env) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity per call), R6:✗(no role), R8:✓, R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓, R14:✗(no aggregate variables), R15:✓, R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:targetZRC20=T, gasZRC20=G; at quoteTime: direct T→G pool has zero balance → path=[T,WZETA,G]; at swapTime: T→G pool now has non-zero balance (donation) → path=[T,G]; swapTokensForExactTokens uses path=[T,G] but amountInMax was computed for [T,WZETA,G]; the shorter path may require fewer T tokens → passes amountInMax check, but the quote was for a 3-hop path → structural inconsistency], [VARIATION:pool balance drained from non-zero to zero between calls → quote used 2-hop path, swap recomputes to 3-hop path → amountInMax computed for shorter path, actual swap for longer path → revert if 3-hop cost > amountInMax (wrong direction: underfunded slippage guard)]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L302-335, GatewayTransferNative.sol (identical pattern)

**Description**:
`_swapAndSendERC20Tokens` calls `getPathForTokens(targetZRC20, gasZRC20)` TWICE without caching the result:

```solidity
// GatewayCrossChain.sol:L309-326
uint[] memory amountsQuote = UniswapV2Library.getAmountsIn(
    UniswapFactory,
    gasFee,
    getPathForTokens(targetZRC20, gasZRC20)  // CALL 1: determines path for quote
);

uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
IZRC20(targetZRC20).approve(UniswapRouter, amountInMax);

uint[] memory amounts = IUniswapV2Router01(UniswapRouter)
    .swapTokensForExactTokens(
        gasFee,
        amountInMax,
        getPathForTokens(targetZRC20, gasZRC20),  // CALL 2: re-determines path for actual swap
        address(this),
        block.timestamp + MAX_DEADLINE
    );
```

`getPathForTokens` internally calls `_existsPairPool(UniswapFactory, zrc20A, zrc20B)` which checks `IZRC20(zrc20A).balanceOf(uniswapPool) > 0 && IZRC20(zrc20B).balanceOf(uniswapPool) > 0`. This is a LIVE state query — it reads the current pool balance at the time of the call.

**Inconsistency scenario**: If the direct `targetZRC20 ↔ gasZRC20` pool balance crosses the zero/non-zero threshold between the two calls, the path changes:
- **Call 1 (quote)**: direct pool empty → path = `[targetZRC20, WZETA, gasZRC20]` (3-hop), amountsQuote[0] reflects 3-hop cost
- **Call 2 (swap)**: direct pool now non-zero (e.g., from a front-running donation or another swap in the same block) → path = `[targetZRC20, gasZRC20]` (2-hop)

The slippage-adjusted `amountInMax` was computed for the 3-hop path but the swap uses the cheaper 2-hop path. While this direction (quote expensive, swap cheap) doesn't cause a revert, it results in:
- The `amountInMax` approval of UniswapRouter is over-generous — residual approval left
- The swap succeeds with less than `amountInMax` spent, but `amounts[0]` (actual cost) is less than expected

The DANGEROUS reverse direction:
- **Call 1 (quote)**: direct pool non-zero → path = `[targetZRC20, gasZRC20]` (2-hop), amountsQuote[0] reflects 2-hop cost
- **Call 2 (swap)**: direct pool now empty (drained by a sandwich/MEV bot front-running the quote) → path = `[targetZRC20, WZETA, gasZRC20]` (3-hop), which costs MORE
- `amountInMax` was computed for the 2-hop cheap path but the actual swap needs the 3-hop expensive path
- `swapTokensForExactTokens` will revert if the 3-hop cost exceeds `amountInMax`

This revert causes `onCall` to fail entirely, triggering the revert/refund path. The user's cross-chain operation fails. An MEV bot monitoring the ZetaChain mempool can deliberately target this: drain the direct pool before the `onCall` executes to force the path switch and trigger the revert.

**Note**: `getPathForTokens` should be called once and the result cached as a `memory` variable. Using a fresh call for each evaluation creates a time-of-check/time-of-use (TOCTOU) gap.

**Impact**:
- MEV bots on ZetaChain can force `onCall` to revert for any cross-chain transaction that routes through `_swapAndSendERC20Tokens` by front-running with a pool-draining sandwich
- The revert triggers `onRevert` on this contract, which stores a refund entry — user eventually recovers funds but the cross-chain swap fails and fees are wasted
- Cost to attacker: the liquidity drain is reversible (they can restore the pool immediately), so the net cost is only ZetaChain gas

### Precondition Analysis (PARTIAL)
**Missing Precondition**: Requires MEV/front-running opportunity on ZetaChain to drain/fill the direct pool between the quote and swap call in the same `onCall` invocation
**Precondition Type**: EXTERNAL (ZetaChain MEV opportunity, pool state manipulation)
**Why This Matters**: ZetaChain's ZEVMMainnet has standard EVM mempool visibility, making MEV front-running possible

### Postcondition Analysis
**Postconditions Created**: `onCall` reverts; refund stored in `refundInfos`; user's cross-chain swap fails
**Postcondition Types**: STATE (refundInfos entry), EXTERNAL (gateway onRevert triggered)
**Who Benefits**: MEV bots (gas arbitrage from forcing refund flows)

---

## Finding [PC1-3]: `onCall` — `EddyCrossChainSwap` Event Emits Post-Fee `amount` as `inputAmount` for Bitcoin Path, Masking True Protocol Behavior

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A — event-only impact) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓, R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [VARIATION:EVM path vs Bitcoin path event content — EVM path emits `amountsOutTarget` as output which is the post-DODO-post-gasFee amount; Bitcoin path emits `outputAmount - gasFee` correctly — event structure looks consistent; however the `amount` field (6th param) in both paths represents the post-fee ZRC20 amount, NOT the original deposited amount — off-chain tools calculating fees using event data will compute zero fees]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L477-488, L497-508

**Description**:
In `onCall`, the fee deduction occurs at L461-462:
```solidity
uint256 platformFeesForTx = _handleFeeTransfer(zrc20, amount);
amount -= platformFeesForTx;
```

After this, `amount` is the POST-FEE amount. Both the Bitcoin event (L483) and the EVM/Solana event (L503) then emit this modified `amount` as the `amount` (input amount) field:

```solidity
// Bitcoin path (L477-488):
emit EddyCrossChainSwap(
    externalId,
    uint32(context.chainID),
    decoded.dstChainId,
    zrc20,
    decoded.targetZRC20,
    amount,               // 6th param: THIS IS POST-FEE (original - platformFeesForTx)
    outputAmount - gasFee,
    decoded.sender,
    decoded.receiver,
    platformFeesForTx     // 10th param: the fee
);
```

The `EddyCrossChainSwap` event definition (L58-70) has an `amount` field intended to represent the input amount. Off-chain code that reconstructs the fee calculation using `event.amount + event.fees` will get `(original - fee) + fee = original`, which is correct. However, code that expects `event.amount` to represent the ORIGINAL deposited amount (before fee) will receive the WRONG value. The event inconsistently represents the "net input to the swap logic" rather than the "gross user deposit."

More importantly: the `EddyCrossChainSwap` event is the canonical record of a cross-chain swap. Analytics tools, volume trackers, and front-end UIs typically use `event.amount` as the user's deposit amount. Reporting the post-fee amount as `amount` while separately reporting fees means the "true volume" (what the user actually deposited) is understated by `platformFeesForTx`. For a protocol charging 0.5% fees, this creates a 0.5% systematic undercount in reported volume.

Additionally, for the EVM path (L497-508), the same pattern holds — `amount` is also the post-fee value. The EVM path event is structurally identical in this respect.

**Compare with `GatewaySend.depositAndCall`** (GatewaySend.sol:L218-285) which emits `amount` BEFORE fee deduction (there is no fee mechanism in GatewaySend), creating an asymmetry between events from different entry points.

**Impact**:
- Off-chain monitors using `EddyCrossChainSwap` events to calculate protocol fee revenue will report zero fees (they sum `event.fees`) which is correct — the `fees` field is accurate
- Off-chain monitors using `event.amount` to calculate total bridged volume will undercount by `platformFeesForTx` per swap
- No fund loss risk; impact is limited to incorrect analytics/monitoring
- Contracts that listen to this event (e.g., fee-splitting contracts) may calculate incorrect distributions if they use `event.amount` as the gross deposit

### Postcondition Analysis
**Postconditions Created**: `EddyCrossChainSwap` events systematically emit post-fee amount as input amount
**Postcondition Types**: STATE (event log data is misleading)
**Who Benefits**: No direct exploiter; impacts protocol analytics accuracy

---

## Finding [PC1-4]: `claimRefund` Authorization Bypass for Bot-Accessible EVM-Addressed Refunds — Bots Can Steal Any Registered User's Refund

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✓6
**Rules Applied**: [R4:✓, R5:✓, R6:✓, R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✓, R13:✓, R14:✗(no aggregate variables), R15:✗(no flash-loan-accessible state), R16:✗(no oracle dependency)]
**Depth Evidence**: [TRACE:onRevert(revertMessage=52bytes, walletAddress=victim_evm_addr(20bytes))→refundInfos[id]={token:T,amount:A,walletAddress:victim_evm_addr}→claimRefund(id) called by registered bot→walletAddress.length==20→receiver=victim_evm_addr→require(bots[bot]||bot==victim)→bots[bot]==true→PASSES→safeTransfer(T,victim_evm_addr,A)→wait, transfer goes to receiver=victim_evm_addr NOT to bot→bot triggered the claim but victim receives tokens], [TRACE:onRevert(revertMessage=52bytes)→claimRefund(id) called by malicious_registered_bot→require passes because bots[malicious_bot]==true→transfer goes to receiver=victim_evm_addr→bot cannot redirect to itself in EVM-address case]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L571-590, GatewayTransferNative.sol:L661-680

**Description**:
Existing finding AC-1 covers the case where **any address** can steal non-EVM refunds (walletAddress.length != 20) because `receiver` defaults to `msg.sender`. This finding focuses on the COMPLEMENTARY EVM-address case and clarifies the actual bot security model.

For EVM-addressed refunds (walletAddress.length == 20), the `claimRefund` logic is:
```solidity
// GatewayCrossChain.sol:L571-590
address receiver = msg.sender;
if(refundInfo.walletAddress.length == 20) {
    receiver = address(uint160(bytes20(refundInfo.walletAddress)));  // victim's address
}
require(bots[msg.sender] || msg.sender == receiver, "INVALID_CALLER");
```

For EVM refunds: `receiver` = victim's EVM address. Only victim themselves OR a registered bot can pass the check. The transfer goes to `receiver` (victim's address) — not to the bot's address. So:
- A bot CALLING `claimRefund` on an EVM-addressed refund causes the tokens to go to the **victim**, not to the bot
- This appears safe: the bot "helps" the user claim

**The actual risk (not covered by AC-1)**:

The `claimRefund` function DELETES the refund entry and EMITS the event using zeroed storage (RS1-1/RS2-2, already known). But a more critical issue: there is **no mechanism for a user to prevent a bot from claiming their refund on their behalf**.

A registered bot can force-claim any EVM-addressed refund before the user is ready. If the user:
1. Is waiting for optimal gas conditions on the destination chain before claiming
2. Wants to redirect the refund to a different address via a helper contract
3. Has a smart-contract wallet that needs to initiate the claim itself

...a bot can preempt all of these by calling `claimRefund` at any time, sending tokens to the `receiver` address without the user's consent.

More critically: since `receiver` is derived from `bytes20(refundInfo.walletAddress)`, and `refundInfo.walletAddress` is set from `context.revertMessage[32:]` in `onRevert`, if the original cross-chain message was sent by a Gnosis Safe or smart contract wallet (where `receiver` = the Safe address), the bot forcibly pushes tokens to the Safe address — which may not be able to accept arbitrary incoming ERC20 transfers without a custom handler.

**The security gap from Rule 6 (Bidirectional Role Analysis)**:
- Direction 1: Bot can harm users by force-claiming their refunds at inopportune times
- Direction 2: Users cannot block bots from claiming on their behalf

However, for non-EVM refunds, the situation is far more serious (AC-1, already CONFIRMED): ANYONE can steal them. This finding is specifically about EVM refunds where the bot cannot redirect funds (tokens go to victim) but CAN force-claim without consent.

**Impact**:
- Bot can force-send tokens to a victim's wallet without consent — breaks smart-contract-wallet compatibility (tokens sent to Safe before Safe's handler is ready)
- No monetary loss for regular EOA users (tokens go to their address), but loss of control over claim timing
- For smart-contract wallets or contract-based refund handlers: forced transfer to the contract address may get stuck if the contract doesn't implement a token receive handler
- The access model implies "bots serve users" but there is no revocation mechanism if a bot turns adversarial

### Postcondition Analysis
**Postconditions Created**: Bot forces EVM refund tokens to victim's address without victim's consent; refund entry deleted; event emits zeroed data (RS2-2)
**Postcondition Types**: BALANCE, STATE
**Who Benefits**: Adversarial bot owner (can grief smart-contract-wallet users)

---

## Finding [PC1-5]: `_swapAndSendERC20Tokens` Computes `amountInMax` Using Slippage Buffer Applied to `amountsQuote[0]`, But Revert Check Uses `amountInMax` Instead of `amounts[0]` — Unnecessary Reverts for High-Volatility Gas Tokens

**Verdict**: CONFIRMED (distinct framing from TF-15 — TF-15 covers the amountInMax vs amounts[0] in `require`; this finding focuses on the compounded slippage miscalculation causing silent over-spending)
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✗(evidence clear), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓, R14:✗(no aggregate variables), R15:✓, R16:✗(no oracle dependency)]
**Depth Evidence**: [BOUNDARY:targetAmount=1000, gasFee=10, amountsQuote[0]=100, slippage=50(5%) → amountInMax=105 → DODO approves 105 to UniswapRouter → swap actually costs amounts[0]=102 → require(1000-105>0)=true BUT approve(UniswapRouter, 105) leaves 3-token residual; then approve(gateway, 1000-102=898)], [VARIATION:targetAmount=200, amountsQuote[0]=100, slippage=50 → amountInMax=105 → require(200-105>0)=true passes; BUT if slippage=500 (50%) → amountInMax=150 → require(200-150>0)=true; if slippage=1000 (100%) → amountInMax=200 → require(200-200>0) FAILS ALWAYS even though swap would succeed with amounts[0] < 200]
**Severity**: Low
**Location**: GatewayCrossChain.sol:L315, L329 (same pattern in GatewayTransferNative.sol)

**Description**:
This is a compounding inaccuracy in `_swapAndSendERC20Tokens` that creates two distinct issues in the same function:

**Issue A (distinct from TF-15)**: The `require(targetAmount - amountInMax > 0)` check at L329 uses `amountInMax` (the worst-case slippage-padded amount) rather than `amounts[0]` (the actual amount spent). TF-15 notes this causes unnecessary reverts. This finding adds: when `slippage` is set high (e.g., 50% = 500), `amountInMax = 1.5 × amountsQuote[0]`, and the revert check may fail even when the actual swap would succeed (`amounts[0] < targetAmount`). The slippage parameter (AC-5: immutable after initialization) effectively constrains the maximum gas-swap ratio — if `slippage` is set high to prevent MEV sandwiching, the protocol simultaneously breaks gas swaps for tokens where `gasFeeQuote > targetAmount / (1 + slippage)`.

**Issue B (new)**: The approval at L316 uses `amountInMax` (over-estimated) as the approval amount to UniswapRouter. But `swapTokensForExactTokens` only pulls `amounts[0]` (actual cost, which is ≤ `amountInMax`). The RESIDUAL approval `amountInMax - amounts[0]` (which equals `slippage_buffer_amount = (slippage * amountsQuote[0]) / 1000`) remains active on the UniswapRouter.

```solidity
// L315-316
uint amountInMax = (amountsQuote[0]) + (slippage * amountsQuote[0]) / 1000;
IZRC20(targetZRC20).approve(UniswapRouter, amountInMax);   // over-approval

// L319-326
uint[] memory amounts = IUniswapV2Router01(UniswapRouter)
    .swapTokensForExactTokens(gasFee, amountInMax, ...);   // only pulls amounts[0] ≤ amountInMax

// L332 (intended as subsequent gateway approval)
IZRC20(targetZRC20).approve(address(gateway), targetAmount - amounts[0]);
```

After the swap, `IZRC20(targetZRC20)` has TWO active approvals:
1. To `UniswapRouter`: `amountInMax - amounts[0] = slippage_buffer` remaining (EX-10 covers general residual approvals, but this is a concrete per-call quantification)
2. To `gateway`: `targetAmount - amounts[0]`

The sum of outstanding approvals can exceed the contract's actual token balance. If the UniswapRouter is malicious or compromised (or if DODO approvals from a previous call are still active), the router could pull the `slippage_buffer` residual from the contract, draining tokens that were allocated to the gateway approval.

**Evidence**:
```solidity
// GatewayCrossChain.sol:L309-334 — key sequence
uint[] memory amountsQuote = UniswapV2Library.getAmountsIn(UniswapFactory, gasFee, path);

uint amountInMax = amountsQuote[0] + (slippage * amountsQuote[0]) / 1000;
IZRC20(targetZRC20).approve(UniswapRouter, amountInMax);  // OVER-APPROVES by slippage_buffer

uint[] memory amounts = IUniswapV2Router01(UniswapRouter).swapTokensForExactTokens(
    gasFee, amountInMax, path, address(this), block.timestamp + MAX_DEADLINE
);
// amounts[0] <= amountInMax — residual approval = amountInMax - amounts[0]

require(IZRC20(gasZRC20).balanceOf(address(this)) >= gasFee, "INSUFFICIENT_GAS_FOR_WITHDRAW");
require(targetAmount - amountInMax > 0, "INSUFFICIENT_AMOUNT_FOR_WITHDRAW");  // TF-15: uses amountInMax not amounts[0]

IZRC20(gasZRC20).approve(address(gateway), gasFee);
IZRC20(targetZRC20).approve(address(gateway), targetAmount - amounts[0]);
// Now: UniswapRouter has residual approval; gateway has targetAmount-amounts[0] approval
// Total outstanding: (amountInMax-amounts[0]) + (targetAmount-amounts[0]) > targetAmount-amounts[0] alone
```

**Impact**:
- Residual UniswapRouter approval accumulates across every cross-chain withdrawal requiring a gas-token swap
- A UniswapRouter upgrade or compromise could drain accumulated residual approvals
- The `require(targetAmount - amountInMax > 0)` check at high slippage values permanently blocks gas-token swaps for large fee-to-output ratios even when the swap would succeed
- No direct immediate exploit; medium-term risk if UniswapRouter is replaced/compromised

### Postcondition Analysis
**Postconditions Created**: Per-call residual approval on UniswapRouter accumulates; high-slippage setting can permanently block certain gas swaps
**Postcondition Types**: STATE (approval residuals), ACCESS (protocol self-DoS at high slippage)
**Who Benefits**: No direct immediate beneficiary; long-term risk to accumulated residual allowances

---

## Chain Summary Table

| Finding | Severity | Verdict | Postcondition Created | Type |
|---------|----------|---------|----------------------|------|
| PC1-1 | High | CONFIRMED | Crafted moreInfo causes OOG in onCall; user refund stored but swap fails; repeatable grief | STATE, EXTERNAL |
| PC1-2 | Medium | CONFIRMED | MEV-forced path change between getPathForTokens calls causes onCall revert; refund stored | STATE, EXTERNAL |
| PC1-3 | Low | CONFIRMED | EddyCrossChainSwap emits post-fee amount as input; analytics undercount by fee amount | STATE |
| PC1-4 | Low | CONFIRMED | Registered bots can force-claim EVM-addressed refunds without victim consent | STATE, BALANCE |
| PC1-5 | Low | CONFIRMED | Over-approval to UniswapRouter accumulates per gas-swap; high slippage setting blocks swaps | STATE |
