# DODO Cross-Chain DEX — Plamen Audit Benchmark

**Plamen v1.0.5** autonomous security audit of the [DODO Cross-Chain DEX](https://audits.sherlock.xyz/contests/1058) (Sherlock contest `2025-05-dodo-cross-chain-dex`).

## Results

| Metric | Value |
|--------|-------|
| **Strict coverage** | **82.4%** (14/17 FOUND) |
| **With partials** | **91.2%** (14 FOUND + 3 PARTIAL) |
| **Missed** | **0** |
| **RAG contamination** | **None** (all RAG scores = 0.3 floor) |
| **Pipeline agents** | ~45 |
| **Pipeline version** | v1.0.5 |
| **Mode** | Thorough |
| **PoC-proven findings** | 35 (25 [POC-PASS] via Foundry) |

## What Is This?

This repo contains the **complete, unmodified artifacts** from an autonomous security audit run by [Plamen](https://github.com/PlamenTSV/plamen), an AI-powered Web3 security auditor built on Claude Opus 4.6. The audit was compared against the human-judged Sherlock contest results (17 valid findings: 5 High, 12 Medium).

**This is a clean, unbiased run** — the RAG validation sweep returned 0 matches from both the local vulnerability database and Solodit API. No historical audit data influenced the analysis. Coverage is driven entirely by code analysis methodology.

## Repository Structure

```
├── README.md                 # This file
├── ground-truth.md           # The 17 human-judged findings (Sherlock)
├── coverage-matrix.md        # Finding-by-finding comparison with evidence
├── AUDIT_REPORT.md           # Full Plamen audit report (52 findings, 1531 lines)
├── medusa.json               # Medusa fuzzer configuration
├── scratchpad/               # All 63 pipeline artifacts
│   ├── recon_summary.md      # Recon phase summary
│   ├── findings_inventory.md # Master finding inventory (60 unique findings)
│   ├── hypotheses.md         # 54 grouped hypotheses
│   ├── chain_hypotheses.md   # 8 compound attack chains
│   ├── verify_batch1.md      # Critical+High verification (22 POC-PASS)
│   ├── verify_batch2.md      # Medium+Low+Info verification (13 POC-PASS)
│   ├── skeptic_judge_results.md # Adversarial re-verification of HIGH/CRIT
│   ├── rag_validation.md     # RAG sweep results (0 matches — clean run)
│   └── ... (63 files total)
└── tests/                    # Foundry PoC and fuzz test files
    ├── InvariantFuzz.t.sol   # Invariant fuzz tests (2 violations found)
    ├── MedusaFuzz.t.sol      # Medusa stateful fuzz harness
    ├── MedusaFuzzFlat.sol    # Flattened Medusa harness
    ├── VerifyCritHigh.t.sol  # Critical+High PoC tests (30 tests, all pass)
    └── VerifyMedLowInfo.t.sol # Medium+Low PoC tests (48 tests, all pass)
```

## Pipeline Phases Executed

| Phase | Agents | Output |
|-------|--------|--------|
| Recon (4 agents) | 1A RAG (background), 1B Docs+External (opus), 2 Build+Slither (sonnet), 3 Patterns+Surface (opus) | 19 artifacts |
| Breadth (4 opus) | Cross-chain, Token flow, External, Access control | 50 raw findings |
| Re-scan (5 sonnet, 2 iterations) | Attention saturation countermeasure | 12 new findings |
| Per-contract (3 sonnet) | GatewayCrossChain, GatewaySend, GatewayTransferNative | 14 new findings |
| Semantic invariants (2 sonnet) | Pass 1 + Pass 2 (recursive trace) | 26 gaps, 9 SYNC_GAPs |
| Invariant fuzz (sonnet) | Foundry invariant tests | 2 violations (feePercent unbounded) |
| Medusa fuzz (sonnet) | 5.2M calls, 300s campaign | 0 violations (4 properties held) |
| Depth loop (8 agents) | 4 depth (opus+sonnet) + scanners + validation + niche + design stress | ~45 findings |
| Chain analysis (2 security-analyzer) | Enabler enumeration + chain matching | 8 chains, 4 severity upgrades |
| Verification (2 security-verifier) | 78 tests executed, all passed | 35 POC-PASS, 33 CODE-TRACE |
| Skeptic-Judge (sonnet) | Adversarial challenge of HIGH/CRIT | 10 agree, 1 disagree, 5 qualified |
| Report (5 agents) | Index + 3 tier writers + assembler | 52 findings, quality PASS |

## The 3 Partial Misses

These same 3 findings were partially matched in both Run 1 and Run 2:

1. **H-02 (Solana sender verification)**: We found refund theft for non-EVM users (claimRefund bypass) and AccountEncoder corruption, but the specific *source sender verification* gap on Solana-originated transactions has a different root cause.

2. **M-09 (Pool existence design)**: We found the hardcoded UniswapV2 init code hash mismatch, but the broader `_existsPairPool` manipulation vector may have additional aspects beyond the hash.

3. **M-11 (Solana encoding format)**: We found and PoC-proved the `isWritable` 32-byte mload corruption, but broader Solana message format incompatibilities beyond this specific field were not fully characterized.

All three are **domain-specific integration bugs** requiring deep Solana/ZetaChain protocol knowledge that the pipeline's general-purpose code analysis methodology partially but not fully covers.

## Reproducing

The original audit was run using Claude Code with Plamen v1.0.5. To verify the PoC tests:

```bash
# Clone the original contest repo
git clone https://github.com/sherlock-audit/2025-05-dodo-cross-chain-dex
cd 2025-05-dodo-cross-chain-dex/omni-chain-contracts

# Install dependencies
git submodule update --init --recursive
npm install

# Copy test files from this benchmark
cp <this-repo>/tests/*.sol test/

# Run PoC tests
forge test --match-contract VerifyCritHigh -vvv
forge test --match-contract VerifyMedLowInfo -vvv
forge test --match-contract InvariantFuzz -vvv
```

## License

This benchmark is provided for research and transparency purposes. The audit methodology is proprietary to [Plamen](https://github.com/PlamenTSV/plamen). The audited codebase belongs to DODO and was part of a public Sherlock contest.
