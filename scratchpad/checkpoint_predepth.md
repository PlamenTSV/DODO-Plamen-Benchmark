# THOROUGH CHECKPOINT: Pre-Depth

## Pipeline Step Completion Status

| Step | Status | Evidence |
|------|--------|---------|
| invariant_fuzz_results.md exists | YES | feePercent violated [POC-PASS] — forge fuzz found feePercent=17141 and confirmed feePercent=1000 (100% drain), feePercent>1000 (DoS via underflow) |
| medusa_fuzz_findings.md exists | YES | 5.2M calls, 0 violations across 4 properties [MEDUSA-PASS] — refundInfos consistency, globalNonce monotonicity, claimRefund completeness all held |
| semantic_invariants.md Pass 1 | COMPLETED | 11 variables, 9 SYNC_GAPs, 26 gaps, 6 clusters |
| semantic_invariants.md Pass 2 | COMPLETED | 4 CLUSTER_GAPs, 2 new MISSED_WRITE_SITEs, 5 BRANCH_ASYMMETRIEs (3 new), 3 DEEP_PROPAGATIONs |

## Pass 2 New Findings Summary

| Flag | Count | Most Critical |
|------|-------|--------------|
| CLUSTER_GAP (new) | 3 | CG-P2-3: slippage+gasLimit compound blocking; CG-P2-2: feePercent+EddyTreasurySafe co-validation |
| MISSED_WRITE_SITE (new) | 2 | MW-P2-1: EVM onRevert path no storage fallback; MW-P2-2: EddyTreasurySafe private with no getter |
| BRANCH_ASYMMETRY (new) | 3 | BA-P2-9: GTN.withdrawToNativeChain ETH path DoS (HIGH); BA-P2-5: claimRefund event records wrong address |
| DEEP_PROPAGATION (new) | 3 | DP-P2-1: feePercent>=1000 arithmetic underflow; DP-P2-9: ETH path DoS |

## Critical Pre-Depth Signals

### Signal 1: BA-P2-9 (NEW — HIGH)
`GatewayTransferNative.withdrawToNativeChain` with `zrc20 == _ETH_ADDRESS_` calls
`_handleFeeTransfer(_ETH_ADDRESS_, amount)` → `TransferHelper.safeTransfer(_ETH_ADDRESS_, treasury, fee)`.
`safeTransfer` is an ERC20 transfer call to address 0xEEEE...EEEE which has no code.
Result: revert → entire ETH path of withdrawToNativeChain is DoS'd whenever feePercent > 0.
Location: GatewayTransferNative.sol:535+551

### Signal 2: DP-P2-1 (CONFIRMED — HIGH)
feePercent >= 1000: for feePercent == 1000, `amount - platformFeesForTx` = 0 → 100% fund drain.
For feePercent > 1000, arithmetic underflow (Solidity 0.8.x) → revert → full protocol DoS.
[POC-PASS] from invariant_fuzz_results.md.

### Signal 3: DP-P2-6 (CONFIRMED — HIGH)
`GatewayTransferNative.onCall` swap branch: fee already transferred to treasury at L370,
then `_doMixSwap(amount, ...)` called with full pre-fee `amount` at L395.
Contract balance is `amount - fee`. DODO approval is for `amount`. Token pull fails → swap reverts.
Entire GTN.onCall swap path is DoS'd.

### Signal 4: MW-P2-1 (NEW — MEDIUM)
`onRevert` EVM branch: direct safeTransfer to receiver. If receiver is a contract that reverts on receipt,
tokens are permanently lost — no fallback refundInfos entry written.

## Status

**Status**: COMPLETED

All mandatory pre-depth steps have been executed:
- Invariant fuzz campaign: DONE (Foundry, [POC-PASS] violations found)
- Medusa stateful fuzz: DONE (5.2M calls, [MEDUSA-PASS] all properties held)
- Semantic invariant Pass 1: DONE (26 SYNC_GAPs, 6 clusters, Phase 4a.5)
- Semantic invariant Pass 2: DONE (reverse analysis, 3 new BA, 2 new MW, 3 DP)

Proceeding to Phase 4b depth loop.
