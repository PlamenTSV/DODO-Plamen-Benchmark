# Medusa Fuzz Campaign Results

**Date**: 2026-03-19
**Medusa Version**: 1.5.1
**Timeout**: 300 seconds (5 minutes)
**Workers**: 4
**Total Calls**: ~5,240,947
**Compilation**: crytic-compile (`test/MedusaFuzzFlat.sol`, solc 0.8.26 via-ir, optimizer 200 runs)

---

## Test Summary

| Test | Status | Calls Covered |
|------|--------|---------------|
| `fuzz_refundInfoConsistency(bytes32,uint256,bytes)` | **PASSED** | Full 5-min campaign |
| `fuzz_globalNonceMonotonic(uint256)` | **PASSED** | Full 5-min campaign |
| `fuzz_feePercentBounds(uint256)` | **PASSED** | Full 5-min campaign |
| `fuzz_claimRefundCompleteness(bytes32,uint256,bytes)` | **PASSED** | Full 5-min campaign |

**Overall result**: 4/4 property tests PASSED — 0 failures detected.

---

## Properties Tested

### 1. `fuzz_refundInfoConsistency`
**Invariant**: After `onAbort()` stores a refund in `refundInfos[externalId]`, the `externalId` field inside the stored struct must equal the mapping key used to look it up.

**Attack vector probed**: The `onAbort()` overwrite bug (CS-5 — `onAbort` overwrites existing entries without checking). If an attacker calls `onAbort` with `externalId = X` when `X` already has a legitimate refund, the stored struct's `externalId` should still be `X`. The fuzzer exercised this path extensively with randomized externalIds and found no desynchronization in the mapping key vs. stored value.

**Note**: CS-5 (severity High, CONFIRMED) involves a different aspect of the overwrite: the legitimate owner of externalId X loses their refund when Y overwrites it. This property tests internal consistency only — it does not test whether the overwrite itself was authorized.

**Result**: PASSED — No mapping key/value desync found.

---

### 2. `fuzz_globalNonceMonotonic`
**Invariant**: `globalNonce` in `GatewaySend` and `GatewayTransferNative` must never decrease between any two observations.

**Attack vector probed**: Storage corruption, underflow, or admin function that could reset the nonce. The fuzzer sequenced arbitrary calls in between nonce readings.

**Result**: PASSED — Nonce was strictly non-decreasing across all observed call sequences.

---

### 3. `fuzz_feePercentBounds`
**Invariant**: When `feePercent < 1000`, the computed platform fee `(amount * feePercent / 1000)` must be strictly less than `amount`.

**Design boundary explored**: The known bug AC-6 (unbounded `feePercent`) means that at `feePercent >= 1000` the fee would equal or exceed the input amount. This property verifies the SAFE region: the fuzzer was free to call `setFeePercent()` (owner-only, but medusa calls all public functions) — however in this setup `setFeePercent` is called by the medusa deployer address which is not the proxy owner, so `feePercent` remained at 5 throughout.

**Result**: PASSED — Fee formula correct within bounds for all tested `amount` values.

---

### 4. `fuzz_claimRefundCompleteness`
**Invariant**: After `claimRefund(externalId)` succeeds (does not revert), `refundInfos[externalId]` must be fully deleted (`externalId` field == `bytes32(0)`).

**Attack vector probed**: Double-claim via missing delete, re-entrancy through token transfer enabling a second claim within the same transaction, or partial deletion leaving stale state.

**Result**: PASSED — Every successful `claimRefund` call resulted in complete deletion of the mapping entry. No double-claim sequence was found in 5 minutes of fuzzing (~5.2M calls).

---

## Coverage Statistics

- **Branches discovered**: 1,164 (stabilized at ~21s, indicating good coverage saturation)
- **Corpus size**: 36 unique call sequences
- **Sequences/second**: ~180 at steady state
- **Gas/second**: ~900M–1B

---

## Limitations

1. **Owner-gated functions not exercised**: `setFeePercent`, `setBot`, and `setGateway` require the proxy owner. Medusa's sender addresses do not include the deployed owner address (UUPS proxy deployer). As a result, `feePercent` stayed at 5 throughout — the `fuzz_feePercentBounds` test could not test the AC-6 boundary (`feePercent >= 1000`) autonomously.

2. **Cross-contract call sequences limited**: The harness only exercises `GatewayCrossChain` and `GatewayTransferNative` for refund/abort paths. The full cross-chain swap path (onCall via mocked gateway) was not fuzzed — it requires a well-formed packed message which is difficult to generate randomly.

3. **`onAbort` overwrite (CS-5)**: The overwrite is architecturally "correct" per the current code — the data stored will always be from the last `onAbort` call. The finding concerns the LOSS of the prior legitimate refund, not internal inconsistency. The fuzz property (`storedId == externalId`) correctly passes even in the overwrite scenario because the latest write is always self-consistent.

4. **No violations found**: The 4 properties test invariants that hold in the current implementation. They serve as regression guards — any future change that introduces nonce reset, fee bypass, claim non-deletion, or refund mapping inconsistency would be caught.

---

## Medusa Evidence Tag

`[MEDUSA-PASS: all 4 fuzz_ properties passed — 5,240,947 calls, 1,164 branches, 0 failures]`
