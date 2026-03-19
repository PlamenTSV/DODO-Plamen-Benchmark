# Low and Informational Findings

---

## Low Findings

### [L-01] EddyCrossChainRefundClaimed Event Emits Zeroed Data After Storage Deletion [VERIFIED]

**Severity**: Low
**Location**: `GatewayCrossChain.sol:L582-588`, `GatewayTransferNative.sol:L672-678`
**Confidence**: HIGH (4 agents confirmed, PoC: PASS)

**Description**:
In both `claimRefund` implementations, `delete refundInfos[externalId]` is called at L582/L672 before the `EddyCrossChainRefundClaimed` event is emitted at L584/L674. Because `refundInfo` is a storage reference, reading it after deletion yields the zero-initialized struct. The emitted event therefore records `token = address(0)`, `amount = 0`, and `walletAddress = abi.encodePacked(msg.sender)` — not the original wallet address stored when the refund was created.

**Impact**:
Off-chain indexers, analytics systems, and monitoring infrastructure that rely on the `EddyCrossChainRefundClaimed` event to track refund completions receive completely incorrect data. The token address and amount fields are zeroed, making it impossible to attribute which token was refunded or for how much without replaying the blockchain state.

**PoC Result**:
`test_H38_RefundClaimedEventZeroed` — PASS. Verified via `vm.expectEmit` that emitted token=address(0), amount=0, walletAddress=msg.sender.

**Recommendation**:
Capture the relevant fields into local variables before calling `delete`, then emit the event using those local values:
```solidity
address refundToken = refundInfo.token;
uint256 refundAmount = refundInfo.amount;
bytes memory refundWallet = refundInfo.walletAddress;
delete refundInfos[externalId];
emit EddyCrossChainRefundClaimed(externalId, refundToken, refundAmount, refundWallet);
```

---

### [L-02] Missing Event Emissions on setBot and setGasLimit Admin Functions [VERIFIED]

**Severity**: Low
**Location**: `GatewayCrossChain.sol:L157-159`, `GatewaySend.sol:L96-98`, `GatewayTransferNative.sol:L148-150, L162-164`
**Confidence**: HIGH (3 agents confirmed, PoC: PASS)

**Description**:
`setBot` and `setGasLimit` in all three contracts silently mutate privileged protocol state without emitting any events. In contrast, `setFeePercent` correctly emits `FeePercentUpdated`. The `gasLimit` value directly controls the gas forwarded to revert/abort callbacks; unauthorized or accidental changes cannot be detected by off-chain systems without event logs.

**Impact**:
Protocol monitoring tools and off-chain bots cannot track changes to the authorized bot list or the per-call gas limit. An operational incident caused by an incorrect `gasLimit` value — including the `gasLimit=0` fund-trap described in C-03 — would be invisible to alerting infrastructure until funds are already at risk.

**Recommendation**:
Add event definitions and emit them from both setters:
```solidity
event BotUpdated(address indexed bot, bool isAllowed);
event GasLimitUpdated(uint256 newGasLimit);
```
Emit in `setBot(address bot, bool isAllowed)` and `setGasLimit(uint256 _gasLimit)` across all three contracts.

---

### [L-03] EddyCrossChainRevert Event Has Incompatible Signature Across Contracts [VERIFIED]

**Severity**: Low
**Location**: `GatewaySend.sol:L22-27` vs `GatewayCrossChain.sol` / `GatewayTransferNative.sol`
**Confidence**: HIGH (1 agent confirmed, PoC: PASS)

**Description**:
`GatewaySend` declares `event EddyCrossChainRevert(bytes32, address, uint256, address)` — the fourth parameter is `address walletAddress`. The ZetaChain contracts `GatewayCrossChain` and `GatewayTransferNative` declare the same event with `bytes walletAddress` as the fourth parameter. Because the parameter type differs, the keccak256 topic hash differs between the two declarations. Any unified event indexer using the same topic hash will miss events from one of the two contract families.

**Impact**:
Cross-chain swap monitoring dashboards, refund-tracking services, and alert systems that subscribe to `EddyCrossChainRevert` by topic hash will silently drop events from either the EVM-side contract or the ZetaChain-side contracts, producing incomplete operational visibility into revert events.

**Recommendation**:
Standardize on a single event signature across all contracts. Since Bitcoin and Solana wallet addresses cannot be represented as EVM `address` values, prefer `bytes walletAddress` to maintain generality:
```solidity
event EddyCrossChainRevert(bytes32 externalId, address token, uint256 amount, bytes walletAddress);
```
Update `GatewaySend` to use the `bytes` variant and cast the EVM address with `abi.encodePacked(walletAddress)` at the emit site.

---

### [L-04] Missing __gap Storage Variables in All UUPS Upgradeable Contracts [VERIFIED]

**Severity**: Low
**Location**: `GatewayCrossChain.sol:L19`, `GatewaySend.sol:L14`, `GatewayTransferNative.sol:L20`
**Confidence**: HIGH (2 agents confirmed, CODE-TRACE)

**Description**:
None of the three UUPS upgradeable contracts declare a `uint256[N] private __gap` storage reservation array. The OpenZeppelin upgradeable contracts pattern requires this reservation so that future upgrades can introduce new state variables without colliding with storage slots inherited from base contracts (`OwnableUpgradeable`, `UUPSUpgradeable`, `Initializable`). Without it, adding any new state variable in a future upgrade will shift subsequent storage slots and corrupt any variables that follow in the inherited layout.

**Impact**:
Any future upgrade that adds a new state variable to any of the three contracts risks silent storage layout corruption. Affected storage may include fee balances, gateway addresses, bot mappings, and refund records, depending on where the new variable is inserted.

**Recommendation**:
Add a `__gap` reservation at the end of each contract's storage declarations, sized to leave room for future variables (50 slots is the OpenZeppelin convention):
```solidity
uint256[50] private __gap;
```

---

### [L-05] Admin Setters Accept address(0) for Critical Protocol Addresses [VERIFIED]

**Severity**: Low
**Location**: Multiple setters across `GatewayCrossChain.sol`, `GatewaySend.sol`, and `GatewayTransferNative.sol`
**Confidence**: HIGH (1 agent confirmed, PoC: PASS)
**Note**: Severity adjusted from Medium — setting an address to zero requires the owner to act, which falls within the protocol's stated trust assumption for the owner role. The operational risk remains real.

**Description**:
`setGateway`, `setDODORouteProxy`, and `setDODOApprove` in all three contracts accept `address(0)` as a valid input without any zero-address validation. Setting any of these addresses to zero disables the corresponding protocol functionality: `setGateway(address(0))` causes all gateway-guarded callbacks to revert; `setDODORouteProxy(address(0))` causes all swap operations to revert; `setDODOApprove(address(0))` causes all DODO approvals to silently no-op.

**Impact**:
A misconfiguration during an upgrade, operational rotation, or scripted deployment can permanently brick swap or cross-chain functionality until corrected via another owner transaction. In combination with H-07 (renounceOwnership), a zero-address setter mistake followed by ownership renouncement would be irrecoverable.

**Recommendation**:
Add `require(_addr != address(0), "ZERO_ADDRESS")` guards to all address setters that handle operationally critical addresses.

---

### [L-06] Residual Token Approvals Not Revoked After Swap Operations [VERIFIED]

**Severity**: Low
**Location**: `GatewayCrossChain.sol:L316-332`, `GatewayTransferNative.sol:L320-336`
**Confidence**: HIGH (4 agents confirmed, CODE-TRACE)

**Description**:
After gas-fee swap operations in `_swapAndSendERC20Tokens`, the contracts grant `approve(UniswapRouter, amountInMax)` and `approve(gateway, targetAmount - amounts[0])` to external contracts. These approvals are not reset to zero after the swap completes. On subsequent calls or under error conditions, unconsumed approvals accumulate. Over time, the Uniswap router and the ZetaChain gateway hold standing approvals for ZRC20 tokens held by both contracts.

**Impact**:
If either the UniswapRouter or the gateway contract is exploited or upgraded with a malicious implementation (however unlikely given their trusted status), standing approvals could be exercised to drain ZRC20 tokens from the contracts without further user interaction. The risk is low under normal operational conditions but represents unnecessary exposure that the approve-then-revoke pattern eliminates at zero cost.

**Recommendation**:
Reset approvals to zero after each swap completes:
```solidity
IZRC20(targetZRC20).approve(UniswapRouter, 0);
IZRC20(gasZRC20).approve(address(gateway), 0);
```

---

### [L-07] Missing DODOApprove Setter in GatewaySend — Cannot Update Without Upgrade [VERIFIED]

**Severity**: Low
**Location**: `GatewaySend.sol` (setter absent)
**Confidence**: HIGH (1 agent confirmed, CODE-TRACE)

**Description**:
`GatewaySend` stores a `DODOApprove` address in state and uses it for ERC20 token approvals before DODO swap calls. Unlike `DODORouteProxy` (which has `setDODORouteProxy`), there is no `setDODOApprove` function. If the DODO approval contract is redeployed, migrated, or the address needs to be corrected, the only path is a full UUPS contract upgrade. The ZetaChain contracts (`GatewayCrossChain` and `GatewayTransferNative`) have the same pattern with the same missing setter.

**Impact**:
Protocol operations that depend on DODO swap routing become permanently frozen if the `DODOApprove` address becomes stale and cannot be updated without a contract upgrade. Upgrades carry non-zero operational risk and require governance coordination.

**Recommendation**:
Add a setter with the same pattern used for `DODORouteProxy`:
```solidity
function setDODOApprove(address _dodoApprove) external onlyOwner {
    require(_dodoApprove != address(0), "ZERO_ADDRESS");
    DODOApprove = _dodoApprove;
    emit DODOApproveUpdated(_dodoApprove);
}
```

---

### [L-08] uint16 Truncation of swapDataB Length for Data Exceeding 65535 Bytes [VERIFIED]

**Severity**: Low
**Location**: `GatewaySend.sol` (`buildOutputMessage`)
**Confidence**: HIGH (2 agents confirmed, CODE-TRACE)

**Description**:
When constructing outbound cross-chain messages, `buildOutputMessage` casts `swapDataB.length` to `uint16` before encoding it into the message payload. If `swapDataB` exceeds 65535 bytes, the cast silently truncates the length field. The receiving contract reads this truncated length and decodes fewer bytes than the actual data, producing garbage decoded parameters for the trailing portion of the swap data.

**Impact**:
Any cross-chain swap operation with encoded `swapDataB` exceeding 65535 bytes produces a silently malformed message. The ZetaChain-side decoder reads the wrong number of bytes, leading to garbage swap parameters, incorrect token addresses, or truncated DODO routing paths — all without a revert or error signal.

**Recommendation**:
Add an explicit bounds check before casting:
```solidity
require(swapDataB.length <= type(uint16).max, "SWAP_DATA_TOO_LARGE");
uint16 swapDataBLength = uint16(swapDataB.length);
```

---

### [L-09] amountInMax Used in Require Instead of Actual Swap Cost Causes Unnecessary Reverts [VERIFIED]

**Severity**: Low
**Location**: `GatewayCrossChain.sol:L329`, `GatewayTransferNative.sol:L333`
**Confidence**: HIGH (3 agents confirmed, CODE-TRACE)

**Description**:
In `_swapAndSendERC20Tokens`, after the Uniswap V2 `swapTokensForExactTokens` call, the check `require(targetAmount - amountInMax > 0, "INSUFFICIENT_AMOUNT_FOR_WITHDRAW")` uses `amountInMax` (the pre-swap quoted maximum) rather than `amounts[0]` (the actual cost paid). Since `amountInMax` incorporates the slippage buffer, and the actual swap cost `amounts[0]` is typically less than `amountInMax`, the require triggers unnecessarily when `amountInMax >= targetAmount` even though the user has sufficient funds after accounting for the actual cost.

**Impact**:
Legitimate cross-chain withdrawal operations revert with "INSUFFICIENT_AMOUNT_FOR_WITHDRAW" when the actual swap consumed less than the quoted maximum. Users are denied service even when their input amount is sufficient, particularly on volatile swaps or during high-slippage conditions.

**Recommendation**:
Replace `amountInMax` with the actual swap cost in the sufficiency check:
```solidity
require(targetAmount - amounts[0] > 0, "INSUFFICIENT_AMOUNT_FOR_WITHDRAW");
```

---

### [L-10] GatewaySend.onCall Returns Empty bytes4 — May Signal Failure to Gateway [VERIFIED]

**Severity**: Low
**Location**: `GatewaySend.sol:L385`
**Confidence**: MEDIUM (2 agents, PARTIAL verdict — gateway return value handling is external)

**Description**:
`GatewaySend.onCall` returns `""` (empty bytes, coerced to `bytes4(0x00000000)`) at L385. The EVM-side ZetaChain gateway contract may interpret this return value as a failure indicator. The ZetaChain gateway documentation specifies that `onCall` should return the function selector of a registered callback to indicate success; returning `bytes4(0)` may trigger fallback or revert handling on the gateway side.

**Impact**:
If the ZetaChain gateway treats `bytes4(0)` as a failure signal, all EVM-to-ZetaChain swap completions handled by `GatewaySend.onCall` would be treated as failures by the gateway, potentially triggering unintended revert flows. The actual behavior depends on the gateway implementation, hence the PARTIAL verdict.

**Recommendation**:
Return the function selector as is conventional for `onCall` implementations in ZetaChain contracts, or confirm with ZetaChain documentation that an empty return is the intended success indicator. If a specific selector is expected, use:
```solidity
return this.onCall.selector;
```

---

## Informational Findings

### [I-01] Empty _authorizeUpgrade — No Implementation Validation Beyond onlyOwner [VERIFIED]

**Severity**: Informational
**Location**: `GatewayCrossChain.sol:L99`, `GatewaySend.sol:L100`, `GatewayTransferNative.sol:L100`
**Confidence**: HIGH (1 agent confirmed, CODE-TRACE)
**Note**: Severity adjusted from Low — any upgrade action requires the owner to act, which falls within the protocol's stated trust assumption. This is a quality observation about upgrade safety practices.

**Description**:
All three contracts implement `_authorizeUpgrade` with an empty body that relies solely on the `onlyOwner` modifier. No implementation address validation, storage layout checks, version gating, or timelock is performed. An owner can instantaneously upgrade any contract to any arbitrary implementation address, including one that destroys all contract state or self-destructs.

**Impact**:
If the owner key is compromised, an attacker can replace any contract implementation immediately without delay. Additionally, a mistaken upgrade to a broken implementation provides no recovery window. This is an operational and key-management concern rather than a direct exploit path.

**Recommendation**:
Consider adding a minimum delay (e.g., a two-step propose-and-execute pattern) and optionally validating that the new implementation satisfies a known interface before allowing the upgrade to proceed.

---

### [I-02] concatBytes and uniswapv2PairFor Unnecessarily Declared Public [VERIFIED]

**Severity**: Informational
**Location**: `GatewaySend.sol:L102` (`concatBytes`), `GatewayCrossChain.sol` and `GatewayTransferNative.sol` (`uniswapv2PairFor`)
**Confidence**: HIGH (1 agent confirmed, PoC: PASS)

**Description**:
`concatBytes` and `uniswapv2PairFor` are utility helper functions used internally by protocol logic. Both are declared `public`, exposing them as part of the external contract interface. For `uniswapv2PairFor`, this allows any caller to query pair addresses from the hardcoded factory parameters, which leaks protocol internals without providing utility. For `concatBytes`, external accessibility increases the contract's attack surface unnecessarily.

**Impact**:
No direct exploit is possible through the exposure alone, but declaring internal helpers as `public` inflates the contract ABI, complicates auditing, and may allow callers to probe internal address computation logic.

**Recommendation**:
Change both functions to `internal` (or `private` if not used across inheritance boundaries). This is a zero-cost change with no behavioral impact on existing protocol logic.

---

### [I-03] No-Swap depositAndCall Emits Identical from/to Token in Event [VERIFIED]

**Severity**: Informational
**Location**: `GatewaySend.sol:L329-338`
**Confidence**: HIGH (1 agent confirmed, CODE-TRACE)

**Description**:
The no-swap variant of `depositAndCall` (which handles direct asset transfers without a swap) emits `EddyCrossChainSend(externalId, dstChainId, asset, asset, amount, amount, msg.sender, message)` — using `asset` for both the `fromToken` and `toToken` fields. When the intent is a passthrough transfer (no swap), emitting identical from/to tokens is arguably correct; however, the event schema implies a swap occurred from `asset` to `asset`, which is misleading to analytics consumers expecting the event to describe a token transformation.

**Impact**:
Volume analytics, bridge monitoring tools, and event-driven integrations may misclassify no-swap deposits as same-token swaps, slightly overstating swap volume or producing incorrect token-flow attribution.

**Recommendation**:
Either document the no-swap case explicitly (e.g., use a distinct event type `EddyCrossChainDeposit`) or emit a zero address for `toToken` when no swap occurs, making it clear to consumers that the operation was a direct deposit rather than a swap.

---

### [I-04] EddyCrossChainSwap Emits Post-Fee Amount as Input — Analytics Undercount Volume [VERIFIED]

**Severity**: Informational
**Location**: `GatewayCrossChain.sol:L497-508`
**Confidence**: HIGH (2 agents confirmed, CODE-TRACE)

**Description**:
In `GatewayCrossChain.onCall`, `amount` is decremented by `platformFeesForTx` at L462 (`amount -= platformFeesForTx`). The `EddyCrossChainSwap` event at L497-508 then emits this reduced `amount` as the input amount alongside `platformFeesForTx` as a separate field. Off-chain analytics that compute volume as `emitted_amount + platformFeesForTx` would recover the correct gross amount, but analytics tools that read `emitted_amount` directly as the input volume will systematically undercount gross volume by the fee component.

**Impact**:
Analytics dashboards tracking protocol volume may undercount total input volume unless they explicitly account for the fee component. This is an informational data quality issue with no security implication.

**Recommendation**:
Emit the original pre-fee amount as the input amount for clarity:
```solidity
emit EddyCrossChainSwap(externalId, ..., originalAmount, amountsOutTarget, ..., platformFeesForTx);
```
where `originalAmount` is captured before the `amount -= platformFeesForTx` decrement.

---

### [I-05] No Fee Mechanism in GatewaySend — Economic Asymmetry With ZetaChain Contracts [VERIFIED]

**Severity**: Informational
**Location**: `GatewaySend.sol`
**Confidence**: HIGH (1 agent confirmed, CODE-TRACE)

**Description**:
`GatewaySend` (the EVM source-chain contract) has no `feePercent`, no `_handleFeeTransfer`, and no `EddyTreasurySafe` address. All EVM-side cross-chain swap initiations are effectively fee-free for users. In contrast, `GatewayCrossChain` and `GatewayTransferNative` (the ZetaChain contracts) collect a percentage fee on every operation they process. This means users initiating from EVM chains pay no protocol fee, while users whose swaps are completed on ZetaChain always pay.

**Impact**:
This is a design asymmetry rather than a vulnerability. It may result in unintended subsidy for EVM-initiated operations and could create user experience inconsistency if fee collection is intended to be uniform across all chain directions. No funds are at risk.

**Recommendation**:
Decide intentionally whether EVM-side operations should be fee-bearing. If fees are intended for `GatewaySend`, add the same `feePercent`, `EddyTreasurySafe`, and `setFeePercent` pattern used in the ZetaChain contracts. If EVM-side operations are intentionally free, document this design decision to prevent future confusion.
