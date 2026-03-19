# Template Recommendations

## Protocol Classification
- **Type**: Cross-chain DEX aggregator / Bridge
- **Language**: EVM (Solidity ^0.8.20)
- **Chains**: ZetaChain (ZEVM), EVM chains, Bitcoin, Solana
- **External Protocols**: ZetaChain Gateway, DODO Route Proxy, Uniswap V2

---

## BINDING MANIFEST

### Required Templates

| Template | Trigger | Priority | Instantiation Parameters |
|----------|---------|----------|-------------------------|
| CROSS_CHAIN_MESSAGE_INTEGRITY | `CROSS_CHAIN_MSG = true` — lzReceive-equivalent pattern via ZetaChain's onCall/withdrawAndCall/depositAndCall | **CRITICAL** | Contracts: GatewayCrossChain, GatewaySend, GatewayTransferNative. Message encoding: SwapDataHelperLib (decodeMessage, decodeNativeMessage, decodeCompressedMixSwapParams, buildOutputMessage). Focus: message encoding/decoding mismatches between encode and decode, revertMessage parsing (52-byte vs variable-length), missing length validation in assembly decoding, cross-chain message replay, Solana account compression in AccountEncoder. |
| CROSS_CHAIN_TIMING | `CROSS_CHAIN = true` — multi-chain swap with dynamic gas fees | **HIGH** | Focus: gas fee staleness between message send and execution (withdrawGasFee/withdrawGasFeeWithGasLimit called at execution, not at send), Uniswap deadline = block.timestamp + 200 (MEV window), externalId generation using block.timestamp, revert/abort timing windows. |
| SEMI_TRUSTED_ROLES | `SEMI_TRUSTED_ROLE = true` — Owner, Bots, Gateway | **HIGH** | Owner: full control over DODORouteProxy, DODOApprove, gateway, fee, slippage, gasLimit, treasury, bots, upgrade. No zero-address validation on any setter. No upper bound on feePercent (can extract 100%+ of user funds). Bots: can claim refunds. Gateway: single trust anchor for all cross-chain operations. |
| TOKEN_FLOW_TRACING | `BALANCE_DEPENDENT = true` — balanceOf-based pool checks, multi-hop swap paths | **HIGH** | Focus: _existsPairPool uses raw balanceOf (manipulable), fee deduction before swap (amount modified in place), gas fee deduction paths (same token vs different token), approval flows (DODO approve + gateway approve + Uniswap approve), token accounting in _swapAndSendERC20Tokens (amountInMax vs actual amounts[0]). |
| TEMPORAL_PARAMETER_STALENESS | `TEMPORAL = true` — block.timestamp usage | **MEDIUM** | Locations: _calcExternalId (block.timestamp in hash), Uniswap swap deadline (block.timestamp + MAX_DEADLINE=200), no time-based parameter staleness checks. |
| STORAGE_LAYOUT_SAFETY | `STORAGE_LAYOUT = true` — UUPS upgradeable contracts | **MEDIUM** | All 3 contracts use UUPS. Check: storage variable ordering consistency, gap variables (MISSING — no __gap), inheritance chain storage compatibility, _authorizeUpgrade has no implementation validation. |
| EXTERNAL_PRECONDITION_AUDIT | External interactions with DODO, Uniswap, ZetaChain gateway | **MEDIUM** | External calls: IDODORouteProxy.mixSwap (user-controlled params), IUniswapV2Router01.swapTokensForExactTokens, GatewayZEVM.withdrawAndCall/withdraw, GatewayEVM.depositAndCall, IZRC20.withdrawGasFee. Focus: return value handling, failure modes, reentrancy through external calls. |
| ECONOMIC_DESIGN_AUDIT | `MONETARY_PARAMETER = true` — fee/slippage/gasLimit | **MEDIUM** | Fee: (amount * feePercent) / 1000, no upper bound on feePercent. Slippage: (slippage * amountsQuote[0]) / 1000, no upper bound, immutable after init. GasLimit: affects gas fee calculation for cross-chain withdrawal. Sandwich attack vector via global slippage parameter. |

### Optional Templates

| Template | Trigger | Priority | Notes |
|----------|---------|----------|-------|
| EVENT_CORRECTNESS | `MISSING_EVENT = true` (4 setters without events) | LOW | setBot, setGasLimit missing events. Low severity but relevant for monitoring. |
| VERIFICATION_PROTOCOL | Always | MEDIUM | Standard verification protocol for all findings. |

### Not Applicable Templates

| Template | Reason |
|----------|--------|
| FLASH_LOAN_INTERACTION | No flash loan integration |
| ORACLE_ANALYSIS | No oracle dependencies |
| STAKING_RECEIPT_TOKENS | No staking/receipt tokens |
| ZERO_STATE_RETURN | No vault/share patterns |
| MIGRATION_ANALYSIS | Upgrade is UUPS (covered by STORAGE_LAYOUT_SAFETY) |
| SHARE_ALLOCATION_FAIRNESS | No share allocation |

---

## Injectable Skills

| Skill | Trigger | Inject Into |
|-------|---------|-------------|
| DEX_INTEGRATION_SECURITY | `dex_integration` — protocol integrates DODO and Uniswap V2 for swaps (is NOT itself a DEX) | Breadth agents, depth-external, depth-edge-case |

---

## Niche Agents

| Niche Agent | Trigger Flag | Justification |
|-------------|-------------|---------------|
| EVENT_COMPLETENESS | `MISSING_EVENT = true` — 4 setters missing events | Monitor bot/gasLimit changes |
| SEMANTIC_CONSISTENCY_AUDIT | `HAS_MULTI_CONTRACT = true` — 3 contracts share feePercent/slippage/gasLimit formulas with inconsistent setter availability | GatewayCrossChain missing gasLimit setter, GatewaySend missing DODOApprove setter |

---

## Agent Focus Areas (Recommended Breadth Agent Scoping)

### Agent 1: Cross-Chain Message Flow & Integrity
- Focus: Message encoding/decoding in SwapDataHelperLib, GatewayCrossChain.onCall, GatewaySend.onCall/depositAndCall, GatewayTransferNative.onCall/withdrawToNativeChain
- Key areas: assembly-based decoding, length field parsing, revertMessage encoding, Solana account compression
- Cross-chain message replay, externalId uniqueness

### Agent 2: Token Flow, Fee Accounting & Access Control
- Focus: _handleFeeTransfer, _swapAndSendERC20Tokens, _doMixSwap, approval flows, claimRefund access control
- Key areas: GatewayTransferNative.withdraw() is PUBLIC (vs internal in GatewayCrossChain), refund claim access control for non-EVM addresses, fee calculation bounds, DODO swap parameter injection
- Token accounting: fee deducted before swap but amount passed to swap params from decoded message (params.fromTokenAmount vs actual amount)

### Agent 3: Upgradeability, Admin Functions & Economic Parameters
- Focus: UUPS upgrade safety, storage layout, setter validation, fee/slippage/gasLimit bounds
- Key areas: Missing __gap variables, empty _authorizeUpgrade, no timelock on critical changes, inconsistent setter availability across contracts
