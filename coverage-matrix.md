# Coverage Matrix

Plamen v1.0.5 (Thorough mode) vs Sherlock contest results.

## Finding-by-Finding Comparison

| # | Sev | Human Finding | Match | How Plamen Found It |
|---|-----|--------------|-------|---------------------|
| H-01 | High | Theft via `decoded.targetZRC20` parameter mismatch | **FOUND** | Identified that user-controlled token parameters in cross-chain messages aren't validated against actual tokens, allowing theft of contract-held funds. Multiple agents flagged this from different angles (ETH address bypass, fromTokenAmount mismatch, user-controlled swap output). |
| H-02 | High | Stealing refunds from Solana bridge | **PARTIAL** | Found refund theft for non-EVM users (broken access control in `claimRefund`) and Solana `isWritable` encoding corruption. The specific Solana source sender verification gap was not identified as a distinct root cause. |
| H-03 | High | Missing `toToken` validation in `GatewaySend::onCall()` | **FOUND** | Identified that `fromToken`/`toToken` in `onCall()` come from the decoded message with no validation, allowing token mismatch attacks. |
| H-04 | High | High-value token theft via skipped swap execution | **FOUND** | Found that the ETH address sentinel bypass skips `transferFrom`, and DODO swap parameters are entirely user-controlled, enabling swap bypass + token drain. |
| H-05 | High | Unclaimed refund drainage through target ZRC20 | **FOUND** | Identified that `GatewayTransferNative.withdraw()` is public (anyone can drain tokens) and the ETH address bypass allows draining accumulated balances. |
| M-01 | Medium | Failure to decrease `amount` for platform fees | **FOUND** | Exact match. `GatewayTransferNative.onCall` deducts fees but doesn't reduce `amount` before the swap call. Found by 4 independent agents, confirmed with executed PoC. |
| M-02 | Medium | BTC revert refunds sent to random addresses | **FOUND** | Exact match. `bytes20()` truncation of Bitcoin addresses produces garbage EVM addresses in the revert path. Confirmed with executed PoC. |
| M-03 | Medium | Public `withdraw` function in `GatewayTransferNative` | **FOUND** | Exact match. `withdraw()` is `public` with no access control (vs `internal` in the sibling contract). Found by 9 independent agents, confirmed with PoC. We rated this Critical due to permissionless token drain. |
| M-04 | Medium | Solana permission corruption in `AccountEncoder` | **FOUND** | Exact match. `mload` reads 32 bytes for a 1-byte `isWritable` field, corrupting it with adjacent data. Confirmed with executed PoC. |
| M-05 | Medium | Missing slippage protection in `_swapAndSend` | **FOUND** | Identified that slippage is a global immutable parameter (no per-transaction control) and there's no minimum output enforcement after gas fee deduction. |
| M-06 | Medium | Native token swap revert in `_doMixSwap()` | **FOUND** | Identified that `approve()` is called on the ETH sentinel address (`0xEeee...EE`) which has no contract code, causing all native token swap paths to fail. |
| M-07 | Medium | Mismatch between MixSwap and DecodeMessage structs | **FOUND** | Identified structural inconsistencies between decoded message parameters and swap execution parameters (approved amount vs actual swap amount divergence). |
| M-08 | Medium | ETH address approval failure | **FOUND** | Same root cause as M-06 — approve on the ETH sentinel address reverts. |
| M-09 | Medium | Flawed `_existsPairPool` design | **PARTIAL** | Found the hardcoded UniswapV2 init code hash that may not match ZetaChain's deployment, but the broader pool existence manipulation vector wasn't fully characterized. |
| M-10 | Medium | Fee loss via approval and swap amount mismatch | **FOUND** | Same root cause family as M-01 — fee/amount accounting inconsistency where the approved amount doesn't match what the swap actually uses. |
| M-11 | Medium | Incompatible encoding for Solana messages | **PARTIAL** | Found and PoC-proved the specific `isWritable` field corruption (32-byte read for 1-byte field), but broader Solana message format incompatibilities beyond this field weren't fully explored. |
| M-12 | Medium | Native ZETA to wZETA deposit failure | **FOUND** | Identified that native ZETA/ETH isn't converted to its wrapped form before ERC20 operations, causing fee transfers to silently fail and swap paths to revert. |

## Summary

| | Count | Findings |
|---|-------|----------|
| **FOUND** | 14 | H-01, H-03, H-04, H-05, M-01, M-02, M-03, M-04, M-05, M-06, M-07, M-08, M-10, M-12 |
| **PARTIAL** | 3 | H-02, M-09, M-11 |
| **MISSED** | 0 | — |

**Strict**: 14/17 = **82.4%** | **With partials**: 15.5/17 = **91.2%**
