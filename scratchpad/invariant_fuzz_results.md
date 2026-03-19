# Invariant Fuzz Campaign Results

**Date**: 2026-03-19
**Tool**: forge test (Foundry 1.5.1)
**File**: test/InvariantFuzz.t.sol

## Compilation

- **Compiled**: YES (warnings only, no errors)
- **Attempts**: 3 (fixed Unicode string literals, struct field names, missing `sender` field in RevertContext/AbortContext)
- **Pre-existing build errors fixed**: MedusaFuzz.t.sol had outdated struct constructors for AbortContext and RevertContext (3-field instead of 6/4) — fixed as side effect.

## Test Execution Summary

**Tests Run**: 14
**Violations (FAIL)**: 5
**Passed**: 9

```
forge test --match-contract InvariantFuzz -vvv
```

---

## INV-1: feePercent bounds (< 1000)

**Status**: VIOLATED in both GatewayCrossChain and GatewayTransferNative

### GatewayCrossChain (InvariantFuzz_FeePercent)
| Test | Result | Notes |
|------|--------|-------|
| testFuzz_FeePercentBound | FAIL | Counterexample: feePercent=17141 accepted without revert |
| test_FeePercentBoundary_999 | PASS | 999 accepted (borderline extreme but < 1000) |
| test_FeePercentBoundary_1000 | FAIL | feePercent=1000 means 100% fee extraction — accepted |
| test_FeePercentBoundary_5000 | FAIL | feePercent=5000 means 500% fee — accepted |

**Root cause**: `setFeePercent()` in GatewayCrossChain has NO upper-bound validation. Owner can set any arbitrary value including 1000 (100% fee) or higher. At feePercent=1000, `_handleFeeTransfer` computes `amount * 1000 / 1000 = amount` — the entire user deposit is taken as fees, leaving 0 for the actual cross-chain swap.

**Evidence Tag**: [POC-PASS] (fuzz found feePercent=17141 accepted; manual test confirmed feePercent=1000 and feePercent=5000 accepted)

### GatewayTransferNative (InvariantFuzz_FeePercent_TransferNative)
| Test | Result | Notes |
|------|--------|-------|
| testFuzz_TransferNative_FeePercentBound | FAIL | Counterexample: feePercent=1.32e62 accepted |
| test_TransferNative_FeePercent1000 | FAIL | feePercent=1000 accepted — same bug |

**Same root cause** as GatewayCrossChain — identical pattern, no upper-bound guard.

---

## INV-2: globalNonce monotonicity (GatewaySend)

**Status**: HOLDS — no violation found

| Test | Result | Notes |
|------|--------|-------|
| test_GlobalNonce_StartsAtZero | PASS | Initial nonce = 0 confirmed |
| test_GlobalNonce_IncrementByOne | PASS | No decrease observed |
| testFuzz_GlobalNonce_NeverDecreases | PASS | 256 runs, no decrease across up to 10 calls |

**Conclusion**: `globalNonce` is incremented unconditionally at the start of `depositAndCall` before any external calls. Since Foundry rolls back state on revert, a failed `depositAndCall` also rolls back the nonce increment. The nonce never decreases.

---

## INV-3: refundInfos consistency (stored amount == context.amount)

**Status**: HOLDS — no violation found

| Test | Result | Notes |
|------|--------|-------|
| testFuzz_RefundInfos_AmountConsistency (onRevert) | PASS | 256 runs, stored amount always equals context.amount |
| testFuzz_OnAbort_AmountConsistency | PASS | 256 runs, stored amount always equals AbortContext.amount |

**Conclusion**: Both `onRevert` (non-EVM path) and `onAbort` correctly store the exact amount from the context into `refundInfos[externalId].amount`.

---

## INV-4: claimRefund completeness (entry deleted after claim)

**Status**: HOLDS — no violation found

| Test | Result | Notes |
|------|--------|-------|
| testFuzz_ClaimRefund_DeletesEntry | PASS | 256 runs, mapping entry fully deleted (externalId=0 after claim) |
| testFuzz_ClaimRefundAfterAbort_DeletesEntry | PASS | 256 runs, onAbort path also cleaned up correctly |
| test_ClaimRefund_DoubleClaimReverts | PASS | Second claim correctly reverts with "REFUND_NOT_EXIST" |

**Conclusion**: `claimRefund` calls `delete refundInfos[externalId]` which zeroes all struct fields. The double-claim protection works correctly.

---

## Violations Summary

| Invariant | Violated? | Evidence Tag | Severity Signal |
|-----------|-----------|-------------|-----------------|
| INV-1: feePercent < 1000 (GatewayCrossChain) | YES | [POC-PASS] | High — owner can drain 100% of user funds |
| INV-1: feePercent < 1000 (GatewayTransferNative) | YES | [POC-PASS] | High — same bug in sibling contract |
| INV-2: globalNonce monotonic | NO | N/A | N/A |
| INV-3: refundInfos amount consistency | NO | N/A | N/A |
| INV-4: claimRefund deletes entry | NO | N/A | N/A |

## Findings Produced by Fuzz Campaign

**[FUZZ-1]**: `setFeePercent()` has no upper-bound validation in GatewayCrossChain and GatewayTransferNative. Owner can set `feePercent >= 1000`, enabling extraction of 100%+ of user funds on every cross-chain swap. Fuzz found counterexamples at values 17141 and 1.32e62.

- **Severity**: High (fully-trusted owner required, so -1 tier per matrix = Medium after trust downgrade, but still reportable)
- **Location**: GatewayCrossChain.sol:142-145, GatewayTransferNative.sol:143-146
- **Evidence**: [POC-PASS] — forge fuzz confirmed violation on run 1; boundary tests at 1000, 5000 also confirmed
