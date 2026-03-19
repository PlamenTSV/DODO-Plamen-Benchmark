# Phase 4b Depth Loop Manifest

> Status: PLACEHOLDER — Populated before depth agents spawn in Phase 4b Iteration 1.
> This file serves as the compaction-resilient manifest for depth agent assignments.
> Source: findings_inventory.md, semantic_invariants.md (Pass 1 + Pass 2), confidence_scores.md (post-iteration)

## Manifest Purpose

This file is the single source of truth for:
1. Which depth agents are assigned which findings
2. Which output files each agent writes to
3. Current iteration number
4. Mandatory niche agent assignments (flag-triggered)

## Iteration 1 Agent Assignments (Pre-populated from semantic invariant analysis)

| Agent ID | Type | Domain | Output File | Key Findings |
|----------|------|--------|-------------|-------------|
| DA-1 | depth-token-flow | Fee logic, token balance tracking | depth_token_flow_findings.md | SYNC_GAP_B1/B4, DP-P2-1, DP-P2-6, BA-P2-9, TF-9, TF-10, RS1-4 |
| DA-2 | depth-state-trace | Refund state machine, event correctness | depth_state_trace_findings.md | CS-5, RS1-1, BA-P2-5, MW-P2-1, EX-5, AC-1, SYNC_GAP_E1 |
| DA-3 | depth-edge-case | Boundary conditions, immutable parameters | depth_edge_case_findings.md | AC-4, AC-5, AC-6, CG-P2-3, DP-P2-1, slippage-gasLimit compound, PC1-5 |
| DA-4 | depth-external | DODO integration, cross-chain message decode | depth_external_findings.md | RS2-1, SYNC_GAP_C1/C4, AC-10, CS-1, TF-15 |
| DA-5 | niche-semantic-gap | SYNC_GAP and ACCUMULATION_EXPOSURE flags | niche_semantic_gap_findings.md | All SYNC_GAP flags from semantic_invariants.md |
| DA-6 | niche-event-completeness | Event emission coverage and accuracy | niche_event_completeness_findings.md | BA-P2-5, RS1-1, MISSING_EVENT flags |

## Flag-Triggered Niche Agents

| Niche Agent | Trigger Flag | Status |
|-------------|-------------|--------|
| SEMANTIC_GAP_INVESTIGATOR | sync_gaps >= 1 (9 confirmed) | REQUIRED |
| EVENT_COMPLETENESS | MISSING_EVENT (setter_list vs emit_list gap) | REQUIRED |
| SPEC_COMPLIANCE_AUDIT | HAS_DOCS — check build_status.md | TBD |
| SIGNATURE_VERIFICATION_AUDIT | HAS_SIGNATURES — not detected in recon | NOT REQUIRED |

## Key SYNC_GAP / CLUSTER_GAP Inputs for Depth Agents

### From Pass 1
- SYNC_GAP_B4: GTN.onCall swap branch — full amount to DODO, fee already sent (HIGH)
- SYNC_GAP_A2: onAbort overwrites unconditionally (HIGH)
- SYNC_GAP_E1: renounceOwnership not overridden → upgrade lockout (MEDIUM)
- SYNC_GAP_C4: swapDataB token address decode offset wrong in GS (HIGH)

### From Pass 2 (new)
- BA-P2-9: GTN.withdrawToNativeChain ETH path → safeTransfer(_ETH_ADDRESS_) → DoS (HIGH)
- DP-P2-1: feePercent=1000 → 100% drain; feePercent>1000 → arithmetic underflow → DoS (HIGH, [POC-PASS])
- DP-P2-6: GTN.onCall swap branch execution order bug — fee sent before swap (HIGH)
- CG-P2-3: slippage + gasLimit compound blocking (MEDIUM)
- MW-P2-1: EVM onRevert path has no storage fallback (MEDIUM)
- BA-P2-5: claimRefund event records msg.sender not actual receiver (LOW)
- MW-P2-2: EddyTreasurySafe is private with no getter and initial value unemitted (INFO)

## Compaction Notes

If context is compacted after this file is written:
1. Re-read this manifest to restore agent assignments
2. Re-read semantic_invariants.md Pass 2 section for gap details
3. Re-read findings_inventory.md for full finding list
4. Do NOT re-run recon or breadth phases

## Phase 4b Prerequisite Checklist

- [x] invariant_fuzz_results.md — feePercent violations [POC-PASS]
- [x] medusa_fuzz_findings.md — 0 violations [MEDUSA-PASS]
- [x] semantic_invariants.md — Pass 1 (26 gaps) + Pass 2 (new flags) complete
- [x] findings_inventory.md — populated from breadth + rescan + per-contract phases
- [x] checkpoint_predepth.md — written
- [ ] confidence_scores.md — to be written by scoring agent after Iteration 1
- [ ] rag_validation.md — to be written by RAG Validation Sweep (Phase 4b.5)
