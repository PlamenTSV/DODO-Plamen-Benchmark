# Build Status

RAG_TOOLS_AVAILABLE: true
unified_vuln_db_probe: SUCCESS (4100 entries)
solodit_live: AVAILABLE (returns results with broad keywords)
date: 2026-03-19

## Recon Agent 2: Build Environment, Static Analysis, Tests

### Forge Build
- **Forge Version**: 1.5.1-stable (commit b0a9dd9ceda36f63e2326ce530c10e6916f4b8a2)
- **Solidity Version**: 0.8.26 (via-ir: true, optimizer: true, optimizer_runs: 200)
- **Status**: SUCCESS — `No files changed, compilation skipped` (artifacts already current)
- **Lint warnings** (non-blocking):
  - `named-struct-fields`: AccountEncoder.sol:16
  - `unaliased-plain-import`: GatewayTransferNative.sol, UniswapV2Library.sol
  - `screaming-snake-case-const`: GatewayTransferNative.sol:23 (UniswapRouter constant)

### Dependencies
- `lib/forge-std/` — present (sole git-submodule lib)
- `node_modules/@openzeppelin/` — present
- `node_modules/@zetachain/` — present
- `node_modules/@uniswap/` — present
- `node_modules/@pythnetwork/` — present

### Static Analysis
- **Slither MCP** (`mcp__slither-analyzer__list_contracts`): FAILED — `Failed to load project: Unexpected error during analysis`
- **Farofino Slither** (`mcp__farofino__slither_audit`):
  - GatewaySend.sol: TIMEOUT after 300s
  - GatewayCrossChain.sol: exit code 1 (analysis failed)
  - GatewayTransferNative.sol: TIMEOUT after 300s
- **Fallback**: grep-based static analysis — see static_analysis.md
- **Aderyn**: not attempted (farofino infrastructure unavailable)

### Medusa
- **MEDUSA_AVAILABLE**: true
- **Medusa Version**: 1.5.1
- **Corpus dir**: medusa-corpus/ (present)
- **Logs dir**: medusa-logs/ (present)
- **trident_available**: false (Solana framework, not applicable — EVM project)

### Test Suite
- **Total**: 13 tests — 9 PASSED, 4 FAILED
- See test_results.md for details
- Failing tests require fork URL (hardcoded UniswapRouter at 0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe on ZetaChain mainnet)
