# Adaptive Depth Loop Log

> Status: PLACEHOLDER — Phase 4b depth loop has not yet started.
> This file will be populated by the orchestrator after each depth iteration.

## Loop Configuration

| Parameter | Value |
|-----------|-------|
| Hard iteration cap | 3 |
| Iteration 1 status | PENDING |
| Iteration 2 status | PENDING (conditional) |
| Iteration 3 status | PENDING (conditional) |
| Exit condition triggered | — |

## Depth Spawn Budget

| Formula Component | Value |
|------------------|-------|
| actual_breadth_count | 4 (analysis_access_control, analysis_cross_chain, analysis_external, analysis_token_flow) |
| depth_floor | 12 + max(0, 4-4) = 12 |
| total_findings | TBD (from findings_inventory.md) |
| max_depth_spawns | min(max(12, ceil(findings/5)+7), 20) |

## Iteration 1 (Pending)

Spawn all depth agents in parallel:
- DA-1: token-flow (feePercent drain, fee-order bug in GTN.onCall swap branch, ETH-path DoS)
- DA-2: state-trace (refundInfos overwrite, claimRefund event bug, EVM revert no-fallback)
- DA-3: edge-case (feePercent boundaries, slippage immutability, compound blocking)
- DA-4: external (DODO proxy pairing, swapDataB decode offset bug, RS2-1)
- Niche: SEMANTIC_GAP_INVESTIGATOR (for SYNC_GAP flags from semantic invariants)
- Niche: EVENT_COMPLETENESS (for MISSING_EVENT flags)

## Iteration 2 (Conditional)

Trigger: any finding with composite confidence < 0.7 and severity >= Medium after Iteration 1.

## Iteration 3 (Conditional)

Trigger: progress made in Iteration 2 (at least one confidence upgrade).

## Post-Loop Assertions (to be filled by orchestrator)

- [ ] All UNCERTAIN findings >= Medium received targeted depth agents
- [ ] No mandatory step skipped without documented fallback
- [ ] phase4b_manifest.md populated before depth agents spawn
