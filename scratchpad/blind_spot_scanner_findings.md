# Blind Spot Scanner Findings — DODO Cross-Chain DEX
> Combined Scanner A (Tokens & Parameters) + B (Guards, Visibility & Inheritance) + C (Role Lifecycle & Reachability)
> IDs: [BS-1] through [BS-N]

---

## Scanner A: Token Coverage & Parameter Analysis

### External Token Coverage (CHECK 1)

| External Token | Analyzed by Agent? | Finding IDs | R11-D1: Transferability | R11-D2: Accounting | R11-D3: Op Blocking | R11-D4: Loop/Gas | R11-D5: Side Effects |
|---|---|---|---|---|---|---|---|
| ZRC20 (input) | YES | CS-1, TF-6, RS1-4 | ✓ | ✓ | ✓ | — | ✓ |
| ZRC20 (gas token) | YES | EX-4, AC-5 | ✓ | ✓ | ✓ | — | ✓ |
| WZETA | PARTIAL | PC3-3 | ✓ | PARTIAL | — | — | PARTIAL |
| Native ETH/ZETA | YES | CS-9, PC2-2, PC3-1 | ✓ | ✓ | — | — | ✓ |
| ERC20 (GatewaySend.onCall input) | YES | SLITHER-2, EX-6 | ✓ | ✓ | — | — | ✓ |
| DODO output token (EVM side) | PARTIAL | EX-11 | ✓ | PARTIAL | — | — | ✓ |

**Dimension gap identified**: R11-D2 (Accounting) for WZETA in GatewayTransferNative.onCall — PC3-3 already covers the `IWETH9.withdraw()` non-1:1 path. No additional unanalyzed token blind spot.

**Governance-Changeable Parameter Coverage (CHECK 2)**:

| Parameter | Setter | Affects Active Operations? | Analyzed? | Finding |
|---|---|---|---|---|
| feePercent | setFeePercent | YES — reduces user output | YES | AC-6 (CONFIRMED) |
| slippage | NO setter | YES — sandwich risk | YES | AC-5, EX-4 |
| gasLimit | setGasLimit (GTN, GS) | YES — gateway calls use this | PARTIAL | AC-4 |
| DODORouteProxy | setDODORouteProxy | YES — all swaps | PARTIAL (AC-7) | AC-7 |
| DODOApprove | setDODOApprove | YES — ERC20 allowance target | PARTIAL (AC-7) | AC-7 |
| gateway | setGateway | YES — all gateway calls | PARTIAL (AC-7) | AC-7 |
| EddyTreasurySafe | setEddyTreasurySafe | YES — fee recipient | PARTIAL (AC-7) | AC-7 |

**Apply Rule 13 — Bidirectional parameter impact**:

For `gasLimit` specifically: the setter in GatewayTransferNative/GatewaySend accepts 0 without check. The impact of gasLimit=0 is severe — the RevertOptions passed to gateway callbacks (`onRevertGasLimit: gasLimit`) would be 0, causing all revert callbacks to fail silently with no gas to execute. This specific attack path (gasLimit set to 0 making all refunds unreachable) is NOT covered by AC-4 which focuses on GatewayCrossChain's missing setter. The EXISTING setter in GatewayTransferNative and GatewaySend can be set to 0, permanently bricking the refund/abort callback execution for in-flight messages. → **NEW FINDING [BS-1]**

**Check 2b — msg.value in loops**: No loops with msg.value usage found. `mixSwap{value: msg.value}` is called exactly once per function invocation. NOT A FINDING.

**Check 2c — Unbounded returnbomb**: No raw `.call()` at user-controlled targets that copies return data. `TransferHelper` uses inline assembly with low-level call but data length is bounded by ABI decode. NOT A FINDING.

**Check 2d — Relay/meta-tx gas griefing**: No relay or meta-tx pattern in scope. NOT A FINDING.

---

## Finding [BS-1]: gasLimit=0 Permanently Destroys Refund/Abort Callbacks for All In-Flight Messages

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A — no multi-step) | ✓6,7
**Rules Applied**: [R4:✓, R5:✗(single entity interaction), R6:✓, R8:✗(single-step setter), R10:✓, R11:✗(no external tokens), R12:✓, R13:✓, R14:✓, R15:✗(no flash loan precondition)]
**Depth Evidence**: [BOUNDARY:gasLimit=0 → onRevertGasLimit=0 in RevertOptions], [TRACE:setGasLimit(0)→gateway.withdraw(revertOptions{onRevertGasLimit:0})→gateway invokes onRevert with zero gas → OOG revert → refund unclaimable]
**Severity**: High
**Location**: GatewayTransferNative.sol:L148-L150, GatewaySend.sol:L96-L98; consumed at GatewayTransferNative.sol:L274, L300; GatewaySend.sol:L254, L303
**Description**: Both `GatewayTransferNative.setGasLimit()` and `GatewaySend.setGasLimit()` accept any `uint256` value, including 0, with no lower bound validation. The `gasLimit` variable is used in two critical places:
1. As `CallOptions.gasLimit` in `withdrawAndCall()` — controls gas forwarded to the destination contract callback
2. As `RevertOptions.onRevertGasLimit` in `withdraw()`, `withdrawAndCall()`, and `_handleETHDeposit()/_handleERC20Deposit()` in GatewaySend — controls gas forwarded to the revert handler (`onRevert`/`onRevert`/`onAbort`)

If owner calls `setGasLimit(0)`, ALL subsequent cross-chain operations submit revert options with `onRevertGasLimit=0`. When ZetaChain's gateway tries to invoke the contract's `onRevert`/`onAbort` callback on revert, it forwards 0 gas — the callback reverts with OOG. Affected tokens from reverted operations accumulate in the gateway or are permanently lost. All pending in-flight operations initiated AFTER the gasLimit is set to 0 lose their refund path.

Note: AC-4 covers GatewayCrossChain's MISSING gasLimit setter. This finding covers the OPPOSITE: the EXISTING setters in GatewayTransferNative and GatewaySend that accept 0, creating a bricking path. These are distinct bugs.

**Impact**:
- Owner (or compromised owner key) calling `setGasLimit(0)` prevents all subsequent revert callbacks from executing
- Users initiating cross-chain swaps that fail cannot recover their tokens via `onRevert`
- If set during a period of high failure rates (network congestion, bad swap parameters), many users lose funds simultaneously
- Combined with RS3-2 (renounceOwnership can brick upgrades), a malicious or compromised owner can set gasLimit=0, renounceOwnership(), and permanently trap user funds without an upgrade path

**Evidence**:
```solidity
// GatewayTransferNative.sol:L148-L150
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit; // No lower bound check — accepts 0
}

// Consumed at L274 (withdrawAndCall RevertOptions)
revertMessage: bytes.concat(externalId, receiver),
onRevertGasLimit: gasLimit  // <-- 0 if set to 0

// Consumed at L300 (withdraw RevertOptions)
onRevertGasLimit: gasLimit  // <-- 0 if set to 0

// GatewaySend.sol:L96-98
function setGasLimit(uint256 _gasLimit) external onlyOwner {
    gasLimit = _gasLimit; // No lower bound check — accepts 0
}

// Consumed at GatewaySend.sol:L254 (depositAndCall revertOptions)
onRevertGasLimit: gasLimit  // <-- 0 if set to 0
```

### Postcondition Analysis (CONFIRMED)
**Postconditions Created**: gasLimit=0 creates a state where all future onRevert/onAbort callbacks OOG; refund path is permanently broken for all subsequent operations
**Postcondition Types**: STATE, BALANCE
**Who Benefits**: A griefing owner, or attacker who compromises owner key

---

## Scanner B: Guards, Visibility & Inheritance

### CHECK 3: Admin Function Griefability

| Admin Function | Preconditions | User-Manipulable? | Analyzed? | Finding |
|---|---|---|---|---|
| setFeePercent | onlyOwner | NO (must compromise owner) | YES | AC-6 |
| setGasLimit | onlyOwner | NO | PARTIAL | BS-1 (new) |
| setBot | onlyOwner | NO | YES | AC-8 |
| superWithdraw | onlyOwner | YES — user can front-run if bot | Partial | Not fully analyzed |
| claimRefund | bots[msg.sender] OR msg.sender==receiver | YES — receiver manipulation | YES | AC-1, EX-5 |
| _authorizeUpgrade | onlyOwner | NO | YES | AC-11 |

`superWithdraw` griefability: Owner calls `superWithdraw(token, amount)`. The check is `amount <= IZRC20(token).balanceOf(address(this))`. No user can manipulate this directly — tokens in the contract are locked. NOT A FINDING.

### CHECK 4: Permissionless Function Visibility Audit

| Function | Contract | Access Control | Emits Events? | Modifies State? | Issue? |
|---|---|---|---|---|---|
| `concatBytes(bytes32,bytes)` | GatewaySend.sol:L102 | **NONE — `public pure`** | NO | NO | Visibility concern |
| `uniswapv2PairFor(address,address,address)` | GatewayCrossChain.sol:L185 | **NONE — `public pure`** | NO | NO | Visibility concern |
| `uniswapv2PairFor(address,address,address)` | GatewayTransferNative.sol:L194 | **NONE — `public pure`** | NO | NO | Visibility concern |
| `withdraw(bytes32,bytes,address,uint256)` | GatewayTransferNative.sol:L286 | **NONE — `public`** | NO | External call to gateway | **CRITICAL** (CS-2) |
| `depositAndCall(...)` | GatewaySend.sol:L218 | NONE (user-facing) | YES | YES | Intentional |
| `onCall(...)` | GatewaySend.sol:L341 | `onlyGateway` | YES | YES | OK |
| `onRevert(...)` | GatewayCrossChain.sol:L517 | `onlyGateway` | YES | YES | OK |

**New finding from visibility audit**: `concatBytes` and `uniswapv2PairFor` are marked `public` but should be `internal` or `private`. While `pure` functions cannot directly leak state, there is a subtle attack surface: `uniswapv2PairFor` is a **view into internal path calculations**. Any external caller can call `uniswapv2PairFor(UniswapFactory, tokenA, tokenB)` to check whether a direct pair pool exists in the protocol's Uniswap instance. This is low-risk information exposure. However, `concatBytes` is a `public pure` helper function — it exposes the message format off-chain but poses no on-chain risk since it's pure. Both functions should be `internal` as they are used only by internal callers.

More importantly: **admin setters without events** that were partially analyzed — specifically `setGasLimit` in both GatewaySend and GatewayTransferNative emit NO event. This is covered by AC-8 but let's verify the scope of AC-8.

AC-8 covers: `setBot` (L157/L162) and `setGasLimit` (L148/L96). AC-8 is a CONFIRMED finding that already captures the missing events for both setBot and setGasLimit. The missing events for setGasLimit are within scope of AC-8.

### CHECK 5: Inherited Capability Completeness

| Contract | Inherited Base | Capability | Exposure Function? | Gap? |
|---|---|---|---|---|
| GatewayCrossChain | OwnableUpgradeable | `renounceOwnership()` | YES — inherited public function | CONFIRMED (RS3-2) |
| GatewayCrossChain | UUPSUpgradeable | `upgradeTo(address)` | YES — via proxy | OK |
| GatewayCrossChain | OwnableUpgradeable | `pendingOwner()` | NO — OZ v5 uses two-step | **NEW — see below** |
| GatewayTransferNative | OwnableUpgradeable | Same as above | Same | Same |
| GatewaySend | OwnableUpgradeable | Same as above | Same | Same |

**OZ OwnableUpgradeable behavior**: In OpenZeppelin v5, `OwnableUpgradeable` still uses single-step ownership transfer. The `setOwner()` wrapper calls `transferOwnership()` which immediately sets the new owner without a pending/acceptance step. If the `_owner` parameter is an incorrect address (mistyped, wrong network, contract without accept function), ownership is permanently lost in one step.

This is distinct from AC-7 (zero-address check) — it covers non-zero wrong addresses. However, this is an inherent property of OwnableUpgradeable single-step transfer, not a code bug per se. The risk is mitigated if the owner uses two-step patterns at the multisig level. Flag as informational only.

### CHECK 5b: Override Safety — Virtual Function Analysis

GatewayCrossChain and GatewayTransferNative inherit `UniversalContract` from ZetaChain. UniversalContract defines `onCall`, `onRevert`, and `onAbort` as abstract/virtual functions. Both contracts implement them. Let's check modifier consistency:

| Base | Virtual Function | Base Modifier | Override Modifier | Dropped? |
|---|---|---|---|---|
| UniversalContract | onCall | — (abstract) | `onlyGateway` in GCC/GTN | NO — added |
| UniversalContract | onRevert | — (abstract) | `onlyGateway` in GCC/GTN | NO — added |
| UniversalContract | onAbort | — (abstract, if exists) | `onlyGateway` in GCC/GTN | NO — added |

**GatewayTransferNative.onCall has `override` keyword but GatewayCrossChain.onCall does NOT have `override`**:

```solidity
// GatewayTransferNative.sol:L362
function onCall(...) external override onlyGateway {  // has `override`

// GatewayCrossChain.sol:L442
function onCall(...) external onlyGateway {  // NO `override` keyword
```

This means GatewayCrossChain does NOT explicitly declare it is overriding the abstract UniversalContract function. In Solidity ^0.8.20, omitting `override` on an abstract implementation is a compile-time error — so this would be caught by the compiler. → NOT A RUNTIME FINDING (compile-time check). However, the inconsistency between the two near-identical contracts is a code quality concern (Informational).

---

## Finding [BS-2]: `concatBytes` and `uniswapv2PairFor` Unnecessarily Public — Internal Functions Exposed

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3 | ✗4(N/A) | ✗5(N/A) | ✗6(N/A)
**Rules Applied**: [R4:✗(not adversarial), R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✗(no dangerous state), R13:✓, R14:✗(no settable limits), R15:✗(no flash loan), R16:✗(no oracle)]
**Severity**: Low
**Location**: GatewaySend.sol:L102 (`concatBytes`), GatewayCrossChain.sol:L185 (`uniswapv2PairFor`), GatewayTransferNative.sol:L194 (`uniswapv2PairFor`)
**Description**: Three internal helper functions are declared `public` when they should be `internal`. `concatBytes` in GatewaySend is called only by internal logic (`depositAndCall` at L248, L297) and exposes the message framing format externally — allowing any caller to inspect how messages are assembled. `uniswapv2PairFor` in both ZetaChain contracts is called only internally (`_existsPairPool` at L212/L221) and exposes the pair computation formula, including the hardcoded init code hash, to external callers. While neither function modifies state (`pure` and `pure` respectively), the unnecessary exposure increases the attack surface for message crafting analysis. Additionally, EVM deployments include these as part of the contract's ABI, slightly increasing bytecode size and providing an unintended external interface.

More critically: `uniswapv2PairFor` being `public` makes the hardcoded init code hash (`0x96e8ac42...`) visible as a callable function — off-chain tooling can enumerate this and compare against ZetaChain's actual Uniswap V2 factory init code hash to confirm EX-3 (init code hash mismatch).

**Impact**: Low — no on-chain state modification possible. Off-chain exposure of internal message format and pair computation logic. Minor bytecode overhead.

**Evidence**:
```solidity
// GatewaySend.sol:L102
function concatBytes(bytes32 a, bytes memory b) public pure returns (bytes memory) { ... }
// Should be: internal pure

// GatewayCrossChain.sol:L185
function uniswapv2PairFor(address factory, address tokenA, address tokenB) public pure returns (address pair) { ... }
// Called only by: _existsPairPool(L212) which is internal
// Should be: internal pure

// GatewayTransferNative.sol:L194 — identical issue
```

---

## Scanner C: Role Lifecycle, Capability Exposure & Reachability

### CHECK 6: Role Lifecycle Completeness

| Role | Grant Function | Revoke Function | Revoke Exists? | Circular Dependency? |
|---|---|---|---|---|
| Owner | `initialize` (msg.sender) / `setOwner` | `setOwner` (to new address) / `renounceOwnership()` | YES | NO — single step transfer |
| Bot | `setBot(bot, true)` | `setBot(bot, false)` | YES | NO |
| Gateway | `initialize`/`setGateway` | `setGateway` (to new address) | YES (update only) | NO |
| DODORouteProxy | `initialize`/`setDODORouteProxy` | Update only | YES (update only) | NO |
| DODOApprove | `initialize`/`setDODOApprove` | Update only (GCC, GTN); **NO setter in GS** | PARTIAL — GatewaySend missing | AC-10 |

**Bot lifecycle analysis**: `setBot(bot, false)` is available. However, the `bots` mapping has NO enumeration capability — there is no `botList` array, no event on setBot (AC-8), and no way to query which addresses are currently bots. An off-chain watcher cannot determine which addresses are bots without replaying all setBot calls. This is not a lifecycle completeness bug per se (revoke exists), but creates an operational monitoring gap. This is a sub-aspect of AC-8 (already identified).

**NEW: Bot role can block its own removal — race condition scenario**: If a bot address is a contract, it could theoretically front-run `setBot(bot, false)` with a `claimRefund` call, draining funds before being revoked. This is meaningful because PC1-4 already identified that bots can force-claim EVM-addressed refunds without user consent. The ability to claim refunds right before revocation creates a race: owner decides to revoke a malicious bot, but the bot front-runs with one final unauthorized claim before the revoke transaction. → **NEW FINDING [BS-3]**

### CHECK 7: Inherited Capability Exposure Gaps

| Base Contract | Internal Function | Called by In-Scope? | Externally Reachable? | Gap? |
|---|---|---|---|---|
| OwnableUpgradeable | `_transferOwnership` | YES (via setOwner) | NO (internal) | OK |
| OwnableUpgradeable | `renounceOwnership` | — | YES (inherited public) | CONFIRMED (RS3-2) |
| UUPSUpgradeable | `upgradeToAndCall` | — | YES (proxy interface) | Requires `_authorizeUpgrade` guard |
| UniversalContract | `onCall` | — | YES (onlyGateway) | OK |
| UniversalContract | `onRevert` | — | YES (onlyGateway) | OK |
| UniversalContract | `onAbort` | — | YES (onlyGateway) | OK |

**Unreachable base capability**: `UUPSUpgradeable.__UUPSUpgradeable_init()` is called in `initialize`. The inherited `_authorizeUpgrade(address)` is overridden with an empty body. In OpenZeppelin's UUPS pattern, `upgradeTo(address)` and `upgradeToAndCall(address, bytes)` are called on the PROXY, not the implementation. They call `_authorizeUpgrade` on the implementation. Since `_authorizeUpgrade` is empty (just `onlyOwner`), any valid implementation address can be installed. This is covered by AC-11.

**Unreachable function: `superWithdraw` for ETH in GatewayTransferNative**: `superWithdraw` handles both `_ETH_ADDRESS_` and token cases. For the ETH case, it calls `TransferHelper.safeTransferETH(EddyTreasurySafe, amount)`. However, GatewayTransferNative operates on ZetaChain (ZEVM), where native ETH is actually WZETA. The contract has `receive() external payable {}`, so it can receive native ETH. The question is whether `superWithdraw(_ETH_ADDRESS_, amount)` actually recovers ETH accumulated from failed WZETA.withdraw() calls or msg.value forwarding. This is an inherited capability gap — `superWithdraw` for ETH may not drain all stranded ETH if some ETH arrives via fallback without accounting. → Low-risk operational observation, already covered by PC3-3's scope implicitly.

### CHECK 8: Function Reachability Audit

| Function | Contract | Internal Callers | External Callers | Reachable? | Dead Code? |
|---|---|---|---|---|---|
| `concatBytes` | GatewaySend | `depositAndCall` (×2) | External (but harmless) | YES | NO |
| `decodePackedMessage` | GatewaySend | `onCall` | NONE | YES (internal) | NO |
| `decodePackedData` | GatewaySend | `decodePackedMessage` | NONE | YES (internal) | NO |
| `uniswapv2PairFor` | GCC, GTN | `_existsPairPool` | External (public) | YES | NO |
| `_existsPairPool` | GCC, GTN | `getPathForTokens` | NONE | YES | NO |
| `getPathForTokens` | GCC, GTN | `_swapAndSendERC20Tokens` (×2) | NONE | YES | NO |
| `withdrawAndCall` (internal) | GCC, GTN | `_handleEvmOrSolanaWithdraw` | NONE | YES | NO |
| `withdraw` (internal GCC) | GCC | `_handleBitcoinWithdraw` | NONE | YES | NO |
| `withdraw` (PUBLIC GTN) | GTN | `_handleBitcoinWithdraw` | **ANYONE** | YES — PUBLIC BUG | CS-2 |
| `_handleFeeTransfer` | GCC, GTN | `onCall`, `withdrawToNativeChain` | NONE | YES | NO |
| `_swapAndSendERC20Tokens` | GCC, GTN | `_handleEvmOrSolanaWithdraw` | NONE | YES | NO |
| `_doMixSwap` | GCC, GTN, GS | `onCall`, `withdrawToNativeChain` | NONE | YES | NO |
| `_handleBitcoinWithdraw` | GCC, GTN | `onCall`, `withdrawToNativeChain` | NONE | YES | NO |
| `_handleEvmOrSolanaWithdraw` | GCC, GTN | `onCall`, `withdrawToNativeChain` | NONE | YES | NO |
| `superWithdraw` | GCC, GTN | NONE | `onlyOwner` | YES | NO |
| `claimRefund` | GCC, GTN | NONE | External | YES | NO |
| `_calcExternalId` | GTN, GS | `withdrawToNativeChain`, `depositAndCall` | NONE | YES | NO |
| `_handleETHDeposit` | GS | `depositAndCall` | NONE | YES | NO |
| `_handleERC20Deposit` | GS | `depositAndCall` | NONE | YES | NO |
| `RouteProxyCallFailed` error | ALL | NEVER USED | — | **DEAD** | YES |

**Dead code finding**: `error RouteProxyCallFailed()` is defined in all three contracts (`GatewayCrossChain.sol:L48`, `GatewaySend.sol:L51`, `GatewayTransferNative.sol:L50`) but is **never thrown** anywhere in the codebase. The `_doMixSwap` function calls `IDODORouteProxy(DODORouteProxy).mixSwap(...)` and returns its return value without reverting on failure. If DODO mixSwap returns 0 or an unexpected value, the error is NOT thrown — the zero-output silently propagates. This dead error suggests the original design intended to catch and revert on DODO failure, but the implementation omitted the check. → **NEW FINDING [BS-4]**

---

## Finding [BS-3]: Bot Can Front-Run Its Own Revocation to Execute One Final Unauthorized Refund Claim

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✓6,7
**Rules Applied**: [R4:✓, R5:✗(two-party interaction only), R6:✓, R8:✗(single-step), R10:✓, R11:✗(no external tokens directly), R12:✓, R13:✓, R14:✗(no settable limits), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [TRACE:bot_address=B, owner calls setBot(B,false) in mempool → B front-runs with claimRefund(externalId) → B receives victim's refund tokens → setBot(B,false) executes → B is now un-authorized but already has the tokens]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L157-L159 (`setBot`), L571-L590 (`claimRefund`); GatewayTransferNative.sol:L162-L164 (`setBot`), L661-L680 (`claimRefund`)
**Description**: The `setBot` function has no event emission (AC-8), which means the owner typically relies on off-chain monitoring to detect bot misbehavior. When the owner decides to revoke a bot address — calling `setBot(maliciousBot, false)` — the bot can monitor the mempool for the revocation transaction and front-run it with `claimRefund(targetExternalId)`.

This is particularly impactful because:
1. PC1-4 (confirmed, Low) establishes that bots can claim EVM-addressed refunds that belong to any user
2. Bots can claim ANY pending EVM-addressed refund, including ones for significant amounts
3. The revocation transaction cannot block the front-run because both are separate transactions and the bot executes in the same block with higher gas price
4. After the front-run, the malicious bot has already transferred the user's refund tokens to itself and deleted the refund entry

The attack window: between the owner detecting malicious bot behavior and successfully revoking access, the bot has one guaranteed final claim opportunity. In practice, if the malicious bot has a list of queued profitable refunds to claim, it can drain all of them in a single block before revocation lands.

This is DISTINCT from AC-1 (which covers anyone front-running bot to claim non-EVM refunds) and PC1-4 (which covers the base capability of bots claiming EVM refunds without consent). This specifically covers the RACE between revocation and final claim.

**Impact**:
- A bot that turns malicious can, upon detecting its impending revocation, execute one final batch of unauthorized refund claims
- If the bot monitors pending refundInfos with 20-byte wallet addresses (EVM), it can drain all high-value pending refunds in the same block as its revocation
- Users whose refund entries are targeted receive nothing and cannot re-claim (entry is deleted)
- Severity: Medium — requires bot to become malicious (SEMI_TRUSTED actor), but the window is guaranteed

**Evidence**:
```solidity
// GatewayCrossChain.sol:L157-L159 — no event, no timelock
function setBot(address bot, bool isAllowed) external onlyOwner {
    bots[bot] = isAllowed; // immediate effect, no delay
}

// GatewayCrossChain.sol:L578
require(bots[msg.sender] || msg.sender == receiver, "INVALID_CALLER");
// Bot can front-run setBot(bot,false) with this call in same or prior block
```

### Precondition Analysis (CONFIRMED)
**Missing Precondition**: None — all preconditions are satisfiable
**Precondition Type**: TIMING
**Why This Blocks**: Does not block — the race window is real and guaranteed

### Postcondition Analysis (CONFIRMED)
**Postconditions Created**: Bot transfers victim tokens to itself before losing authorization; refundInfo entry deleted
**Postcondition Types**: STATE, BALANCE, TIMING
**Who Benefits**: Malicious bot

---

## Finding [BS-4]: `RouteProxyCallFailed` Error Defined but Never Thrown — DODO mixSwap Zero-Output Not Reverted

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3 | ✗4(N/A) | ✓5,6
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✗(single-step), R10:✓, R11:✓, R12:✗(no specific dangerous state created), R13:✓, R14:✗(no settable limits), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [TRACE:DODORouteProxy.mixSwap returns 0 → _doMixSwap returns 0 → outputAmount=0 → _handleBitcoinWithdraw(outputAmount=0) → gasFee >= 0 always → NotEnoughToPayGasFee revert OR withdraw(0) → user funds already transferred away at fee transfer step with no recovery]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L47-L48, L337-L361; GatewaySend.sol:L50-L51, L195-L216; GatewayTransferNative.sol:L49-L50, L425-L449
**Description**: All three contracts define `error RouteProxyCallFailed()` but this error is **never thrown** anywhere in the codebase. The `_doMixSwap` function calls `IDODORouteProxy(DODORouteProxy).mixSwap(...)` and returns the return value directly without any validation:

```solidity
// GatewayCrossChain.sol:L337-L361
function _doMixSwap(bytes memory swapData, uint256 amount, MixSwapParams memory params)
    internal returns (uint256 outputAmount) {
    if (swapData.length == 0) { return amount; }
    IZRC20(params.fromToken).approve(DODOApprove, amount);
    return IDODORouteProxy(DODORouteProxy).mixSwap(...);  // return value not validated
    // RouteProxyCallFailed() is NEVER thrown
}
```

This has two consequences:

1. **Zero-output propagation**: If DODO's `mixSwap` returns 0 (due to extreme slippage, empty route, or protocol issue), `outputAmount=0` propagates to callers. In `onCall` for Bitcoin path: `_handleBitcoinWithdraw(externalId, decoded, 0, gasFee)` → `gasFee >= outputAmount` (gasFee >= 0 is always true) → reverts with `NotEnoughToPayGasFee`. The user's tokens have already been transferred away in the fee step (`_handleFeeTransfer`) with no recovery path since there is no zero-output guard before the fee deduction.

2. **Minimum return amount not checked by protocol**: The `params.minReturnAmount` field is passed directly to DODO. If DODO enforces it internally and reverts, the whole `onCall` reverts — which is correct. But if DODO returns less than `minReturnAmount` without reverting (e.g., due to DODO version inconsistency or bug), the protocol has no fallback check.

The dead error `RouteProxyCallFailed` indicates the developers intended to add a check (e.g., `if (outputAmount == 0) revert RouteProxyCallFailed()`) but omitted the actual conditional. This is not only dead code but evidence of missing validation logic.

**Impact**:
- If `mixSwap` returns 0, user tokens are lost: fee already deducted and transferred; swap returned nothing; downstream operations revert or produce zero withdrawals
- The specific failure mode (0-output from DODO) is not recoverable from the user's perspective — no refund is triggered because the failure occurs AFTER fee deduction within `onCall`
- Affects all three contracts wherever `_doMixSwap` is called with non-zero swap data

**Evidence**:
```solidity
// Error defined (GatewayCrossChain.sol:L47-L48)
error RouteProxyCallFailed(); // defined but NEVER thrown

// _doMixSwap — no zero-output guard (GatewayCrossChain.sol:L337-L361)
return IDODORouteProxy(DODORouteProxy).mixSwap(...);
// Missing: if (outputAmount == 0) revert RouteProxyCallFailed();

// Same pattern in GatewayTransferNative.sol:L425-L449 and GatewaySend.sol:L195-L216
```

**Why breadth agents missed this**: The dead error was treated as informational boilerplate. The connection between the dead error and the missing validation was not drawn explicitly.

---

## Finding [BS-5]: GatewaySend.onCall Missing Reentrancy Guard Despite ETH Transfer to Attacker-Controlled Address

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(external dependency on DODO swap state) | ✓6
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role beyond gateway), R8:✗(single-step), R10:✓, R11:✓, R12:✓, R13:✓, R14:✗(no settable limits), R15:✓, R16:✗(no oracle)]
**Depth Evidence**: [TRACE:onCall ETH path → payable(evmWalletAddress).transfer(outputAmount) → evmWalletAddress is attacker contract → attacker's receive() triggers re-entry to onCall → onlyGateway blocks re-entry (msg.sender != gateway) → REVERT on re-entry], [BOUNDARY:reentrancy blocked by onlyGateway at re-entry point]
**Severity**: Low
**Location**: GatewaySend.sol:L341-L386
**Description**: `GatewaySend.onCall()` has no `nonReentrant` modifier. The function performs an ETH transfer at L370:
```solidity
payable(evmWalletAddress).transfer(outputAmount);
```
The `evmWalletAddress` is derived from `bytes20(recipient)` where `recipient` comes from the decoded cross-chain message. An attacker who controls the recipient address can deploy a contract at that address.

However, crucially, the `onlyGateway` modifier provides an effective reentrancy defense: re-entering `onCall` requires `msg.sender == gateway`. An attacker's `receive()` function cannot call `onCall` unless the attacker IS the gateway. The `payable(...).transfer(outputAmount)` call (CS-8 already covers the 2300 gas limit issue) cannot re-enter `onCall` via gateway.

The only reentrancy path would be if the attacker's `receive()` called `claimRefund` or other non-gateway-guarded functions. `claimRefund` does not exist in GatewaySend. `superWithdraw` is `onlyOwner`.

**Self-consistency check**: The reentrancy risk is effectively REFUTED for `onCall` re-entry by `onlyGateway`. The risk for other functions (`claimRefund` in GCC/GTN) is real but not applicable to GatewaySend. This finding should be REFUTED as a standalone reentrancy concern for GatewaySend.

**Verdict**: REFUTED — `onlyGateway` provides effective reentrancy protection for `onCall`. `.transfer()` 2300 gas limit (CS-8) prevents execution of a meaningful re-entry body even for non-`onCall` functions.

---

## Summary: Validated New Blind Spot Findings

| Finding ID | Location | Root Cause (1-line) | Verdict | Severity | Precondition Type | Postcondition Type |
|---|---|---|---|---|---|---|
| [BS-1] | GatewayTransferNative.sol:L148, GatewaySend.sol:L96 | setGasLimit accepts 0, permanently disabling all revert/abort callback execution | CONFIRMED | High | ACCESS (owner action) | STATE, BALANCE |
| [BS-2] | GatewaySend.sol:L102, GCC.sol:L185, GTN.sol:L194 | Internal helpers declared public, exposing internal message format and pair computation | CONFIRMED | Low | EXTERNAL | STATE |
| [BS-3] | GCC.sol:L157-159, GTN.sol:L162-164, L571-590, L661-680 | Bot can front-run its own revocation to execute one final unauthorized refund claim | CONFIRMED | Medium | TIMING | STATE, BALANCE |
| [BS-4] | GCC.sol:L47-48, GS.sol:L50-51, GTN.sol:L49-50 | RouteProxyCallFailed defined but never thrown — zero-output from DODO not validated | CONFIRMED | Medium | EXTERNAL | BALANCE, STATE |
| [BS-5 — REFUTED] | GatewaySend.sol:L341-L386 | onlyGateway provides effective reentrancy protection; .transfer() 2300 gas limit neutralizes re-entry | REFUTED | — | — | — |

---

## Scanner A, B, C Coverage Gaps Cross-Reference

### Already-Known Findings Not Re-Reported

The following areas were examined but findings already exist:
- `withdraw()` public in GatewayTransferNative → CS-2 (Critical)
- Fee transfer to address(0) EddyTreasurySafe → AC-7 (Low)
- renounceOwnership() unguarded → RS3-2 (Medium)
- claimRefund non-EVM bypass → AC-1 (High)
- Bot claiming EVM refunds → PC1-4 (Low)
- Missing events on setBot/setGasLimit → AC-8 (Low)
- Empty _authorizeUpgrade → AC-11 (Low)
- feePercent unbounded → AC-6 (Medium)
- slippage immutable → AC-5 (Medium)
- DODOApprove no setter in GatewaySend → AC-10 (Low)
- GatewayCrossChain no gasLimit setter → AC-4 (Medium)
- UUPS __gap missing → AC-3 (Low)

### New Findings Produced

| Finding | Scanner | Severity | Not Previously Covered Because |
|---|---|---|---|
| BS-1 | A (Parameter) | High | AC-4 covers MISSING setter in GCC; the EXISTING setter in GTN/GS with no lower bound was not examined for its DoS potential |
| BS-2 | B (Visibility) | Low | `public pure` helpers were not flagged as visibility concern |
| BS-3 | C (Role Lifecycle) | Medium | AC-1 and PC1-4 cover the individual capabilities; the front-run race on revocation was not composed |
| BS-4 | C (Reachability) | Medium | Dead error code treated as informational; connection to missing zero-output validation was not drawn |
