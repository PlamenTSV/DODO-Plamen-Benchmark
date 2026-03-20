# DODO Cross-Chain DEX — Plamen Audit Benchmark

Autonomous security audit of the [DODO Cross-Chain DEX](https://audits.sherlock.xyz/contests/1058) (Sherlock contest), compared against the human-judged results.

## Results

| Metric | Value |
|--------|-------|
| **Strict coverage** | **82.4%** (14/17 found) |
| **With partials** | **91.2%** (14 found + 3 partial) |
| **Missed** | **0** |
| **Total findings produced** | 52 |
| **PoC-proven** | 35 (executed Foundry tests) |

## What Was Tested

The contest produced **17 valid findings** (5 High, 12 Medium). Plamen independently analyzed the same codebase (~2,360 lines of Solidity across 3 gateway contracts) and produced 52 findings. We then compared each human finding against Plamen's output.

- **FOUND** = same root cause, same fix needed
- **PARTIAL** = overlapping but different root cause
- **MISSED** = not identified at all

See [coverage-matrix.md](coverage-matrix.md) for the detailed comparison.

## Was It a Fair Test?

**Yes.** The RAG validation sweep (which queries historical vulnerability databases) returned **0 matches** — the database had no indexed data for this protocol. No prior audit results influenced the analysis. This is confirmed in `scratchpad/rag_validation.md` (all scores = 0.3 floor).

## What's in This Repo

| File | Description |
|------|-------------|
| [coverage-matrix.md](coverage-matrix.md) | Finding-by-finding comparison with evidence |
| [ground-truth.md](ground-truth.md) | The 17 human-judged findings from Sherlock |
| [PROCESS_LOG.md](PROCESS_LOG.md) | Step-by-step narrative of what the pipeline did and why |
| [AUDIT_REPORT.md](AUDIT_REPORT.md) | Full audit report (52 findings) |
| `scratchpad/` | Raw analysis artifacts (63 files — for deep verification) |
| `tests/` | Foundry PoC and fuzz tests (78 tests, all passing) |

## Reproducing the PoC Tests

```bash
git clone https://github.com/sherlock-audit/2025-05-dodo-cross-chain-dex
cd 2025-05-dodo-cross-chain-dex/omni-chain-contracts
git submodule update --init --recursive && npm install

# Copy test files
cp <this-repo>/tests/*.sol test/

# Run
forge test --match-contract VerifyCritHigh -vvv
forge test --match-contract VerifyMedLowInfo -vvv
forge test --match-contract InvariantFuzz -vvv
```

## The 3 Partial Misses

The same 3 findings were partially but not fully matched:

1. **H-02 (Solana sender verification)** — We found refund theft for non-EVM users and Solana encoding bugs, but the specific source sender verification gap has a different root cause.
2. **M-09 (Pool existence design)** — We found the hardcoded init code hash mismatch, but the broader pool manipulation vector has additional aspects.
3. **M-11 (Solana encoding format)** — We found and PoC-proved the `isWritable` field corruption, but broader Solana message format issues beyond this field weren't fully characterized.

All three require deep Solana/ZetaChain integration knowledge that general-purpose code analysis partially but not fully covers.

## About Plamen

[Plamen](https://github.com/PlamenTSV/plamen) is an autonomous Web3 security auditor built on Claude. It runs ~45 specialized agents across recon, analysis, fuzzing, verification, and reporting phases. This benchmark used v1.0.5 in Thorough mode.
