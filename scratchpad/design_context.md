# Design Context — DODO Cross-Chain DEX (Eddy Finance)

## Protocol Purpose

Eddy Finance is a cross-chain DEX supporting both same-chain and cross-chain swaps. It integrates:
1. **DODO Router** (DODORouteProxy) for on-chain token swap routing via `mixSwap()`
2. **ZetaChain's cross-chain infrastructure** for cross-chain token bridging (GatewayZEVM for ZetaChain, GatewayEVM for connected chains)
3. **Uniswap V2** on ZetaChain for gas fee token swaps (when the target ZRC20 is different from the gas ZRC20)

The protocol operates across three contract types:
- **GatewaySend.sol** (deployed on EVM connected chains: Ethereum, Polygon, Arbitrum, Base, BNB Chain) — Initiates cross-chain swaps from source chain, receives tokens on destination chain
- **GatewayCrossChain.sol** (deployed on ZetaChain) — Receives cross-chain messages, executes swaps on ZetaChain, and forwards tokens to the destination chain
- **GatewayTransferNative.sol** (deployed on ZetaChain) — Handles native token transfers from ZetaChain to other chains, plus receives cross-chain transfers to ZetaChain

## Deployment Chains

ZetaChain (7000), Ethereum, Polygon, Arbitrum, Base, BNB Chain.

## Token Support

Only tokens inside ZetaChain supported asset list (ZRC20 tokens). No weird tokens.
Reference: https://www.zetachain.com/docs/developers/tokens/zrc20/#supported-assets

## Key Flows

### Flow 1: Cross-Chain Swap (Chain A -> ZetaChain -> Chain B)
1. User calls `GatewaySend.depositAndCall()` on Chain A with tokens + swap data
2. Tokens deposited to ZetaChain Gateway (GatewayEVM)
3. ZetaChain Gateway calls `GatewayCrossChain.onCall()` on ZetaChain
4. GatewayCrossChain: deducts platform fee, executes DODO swap (if needed), handles gas fee, calls `gateway.withdrawAndCall()` to Chain B
5. On Chain B, `GatewaySend.onCall()` receives tokens, optionally swaps via DODO, sends to recipient

### Flow 2: Transfer from ZetaChain to Native Chain
1. User calls `GatewayTransferNative.withdrawToNativeChain()` on ZetaChain
2. Platform fee deducted, DODO swap executed (if needed), tokens withdrawn via gateway to destination

### Flow 3: Transfer to ZetaChain (Native)
1. Cross-chain deposit arrives at `GatewayTransferNative.onCall()` on ZetaChain
2. Fee deducted, swap executed if needed, tokens sent to receiver on ZetaChain

### Revert/Abort Handling
- `onRevert()`: Called when a cross-chain transaction fails
  - If revertMessage is 52 bytes (32 externalId + 20 address): direct refund to EVM address
  - If revertMessage is longer (non-EVM receiver e.g. Bitcoin/Solana): stored in `refundInfos` mapping for manual claim
- `onAbort()`: Called when revert itself fails; always stores in `refundInfos` for manual claim
- `claimRefund()`: Allows receiver or authorized bots to claim stored refunds

## Key Invariants (Documented)

No explicit invariants documented by the team. However, implicit invariants include:
1. Platform fees should always be correctly deducted and sent to EddyTreasurySafe
2. Cross-chain tokens should arrive at the correct recipient
3. Reverted/aborted transactions should be refundable
4. Only authorized parties can claim refunds (receiver or bot)
5. Only gateway can call onCall/onRevert/onAbort

## Trust Assumption Table

| # | Actor | Trust Level | Assumption | Source |
|---|-------|-------------|------------|--------|
| 1 | Owner | FULLY_TRUSTED | Can set all protocol parameters (feePercent, slippage, gasLimit, DODORouteProxy, DODOApprove, gateway, EddyTreasurySafe), upgrade contracts (UUPS), withdraw all funds (superWithdraw), set bots. Trusted to not act maliciously. | "Owner and Bot are trusted" (short doc.txt L15) |
| 2 | Bot | SEMI_TRUSTED(bounds: can claim refunds on behalf of non-EVM users) | Bots are trusted to collect tokens and process refunds manually for non-EOA receivers. They can call claimRefund() for any externalId. | "Owner and Bot are trusted" (short doc.txt L15), "refund bots collect the tokens and process the refund manually" (short doc.txt L28) |
| 3 | EddyTreasurySafe | SEMI_TRUSTED(bounds: receives platform fees only) | Trusted ONLY to collect fees correctly. NOT fully trusted. | "EddyTreasurySafe is only trusted to collect the fees correctly" (short doc.txt L16) |
| 4 | ZetaChain Gateway (GatewayZEVM / GatewayEVM) | FULLY_TRUSTED | External infrastructure contract that controls cross-chain message routing. The protocol's `onlyGateway` modifier trusts it to correctly deliver messages with valid context. | Architectural dependency — contracts are built on ZetaChain's infrastructure |
| 5 | DODO RouteProxy | SEMI_TRUSTED(bounds: executes swaps with protocol-approved tokens) | Tokens are approved to DODOApprove before swap. The protocol trusts the swap output amount but does enforce minReturnAmount via swap params. | Architectural dependency — used for all swaps |
| 6 | Uniswap V2 Router/Factory (on ZetaChain) | SEMI_TRUSTED(bounds: used only for gas token swaps) | Hardcoded addresses on ZetaChain (Router: 0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe, Factory: 0x9fd96203f7b22bCF72d9DCb40ff98302376cE09c). Used to swap target ZRC20 for gas ZRC20 when they differ. | Hardcoded constants in contracts |
| 7 | External Users | UNTRUSTED | Users interact via GatewaySend.depositAndCall() with arbitrary swap data. Message data is user-controlled on the source chain. | Standard assumption |
| 8 | Cross-chain message sender (context.sender) | PRECONDITION | Only trusted if message arrives via the gateway (onlyGateway modifier). The sender's identity comes from ZetaChain's cross-chain message context. | onlyGateway modifier on all onCall/onRevert/onAbort functions |

## External Dependencies

| Dependency | Type | Location | Usage |
|-----------|------|----------|-------|
| ZetaChain GatewayZEVM | Infrastructure | @zetachain/protocol-contracts | Cross-chain message routing on ZetaChain (withdrawAndCall, withdraw) |
| ZetaChain GatewayEVM | Infrastructure | @zetachain/protocol-contracts | Cross-chain deposits from EVM chains (depositAndCall) |
| IZRC20 | Token standard | @zetachain/protocol-contracts | ZRC20 tokens on ZetaChain (withdrawGasFee, withdrawGasFeeWithGasLimit) |
| DODO RouteProxy | DEX Aggregator | External (configurable) | Token swaps via mixSwap() |
| DODO Approve | Approval proxy | External (configurable) | Token approval for DODO swaps |
| Uniswap V2 Router | DEX | Hardcoded on ZetaChain | Gas token swaps (swapTokensForExactTokens) |
| Uniswap V2 Factory | DEX Factory | Hardcoded on ZetaChain | Pool existence checks, pair address computation |
| OpenZeppelin UUPS | Proxy pattern | @openzeppelin/contracts-upgradeable | Upgradeable proxy pattern |
| OpenZeppelin Ownable | Access control | @openzeppelin/contracts-upgradeable | Owner-only administrative functions |
| WETH9 (WZETA) | Wrapped native | Hardcoded: 0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf | Wrap/unwrap ZETA native token |

## Fee Mechanism

- `feePercent`: Platform fee in basis points where denominator is 1000 (e.g., feePercent=5 means 0.5%)
- Formula: `platformFeesForTx = (amount * feePercent) / 1000`
- Fees sent to `EddyTreasurySafe` via `TransferHelper.safeTransfer()`
- Fee is deducted from the input token BEFORE any swap
- GatewaySend does NOT charge fees (no feePercent or fee logic)

## Slippage Mechanism (ZetaChain contracts only)

- `slippage` state variable used in gas token swap calculations
- Formula: `amountInMax = amountsQuote[0] + (slippage * amountsQuote[0]) / 1000`
- Only used in `_swapAndSendERC20Tokens()` for Uniswap V2 gas swaps

## Gas Fee Handling

Cross-chain withdrawals require gas tokens on the destination chain:
- `IZRC20.withdrawGasFee()` — returns (gasZRC20, gasFee) for Bitcoin
- `IZRC20.withdrawGasFeeWithGasLimit(gasLimit)` — returns (gasZRC20, gasFee) for EVM/Solana
- If targetZRC20 == gasZRC20: deduct gasFee from output directly
- If targetZRC20 != gasZRC20: swap targetZRC20 -> gasZRC20 via Uniswap V2, then send remaining

## Refund System

Two paths:
1. **Direct refund** (EVM addresses, revertMessage length == 52): tokens transferred immediately to decoded address
2. **Stored refund** (non-EVM addresses like Bitcoin/Solana, or abort): stored in `refundInfos[externalId]` mapping, claimed via `claimRefund()`

claimRefund access:
- If walletAddress is 20 bytes: receiver = decoded address, caller must be receiver or bot
- If walletAddress is NOT 20 bytes: receiver = msg.sender (bot claims and processes manually)

## Architecture Notes

- All three contracts use UUPS upgradeable proxy pattern
- GatewayCrossChain and GatewayTransferNative share nearly identical code for: sortTokens, uniswapv2PairFor, _existsPairPool, getPathForTokens, withdrawAndCall, withdraw, _swapAndSendERC20Tokens, _handleFeeTransfer, _handleBitcoinWithdraw, _handleEvmOrSolanaWithdraw, onRevert, onAbort, claimRefund
- GatewaySend has two overloaded `depositAndCall()` functions: one with swap data, one without
- Message encoding uses packed encoding (not ABI encoding) for cross-chain messages to minimize gas
- ExternalId generation: `keccak256(abi.encodePacked(address(this), sender, globalNonce, block.timestamp))` — used for tracking and refund lookup
- Note: GatewayCrossChain does NOT have globalNonce — externalId is passed FROM the source chain message
- GatewayTransferNative.withdraw() is marked `public` (not `internal` like GatewayCrossChain.withdraw())
- Solana account encoding uses custom compression/decompression in AccountEncoder.sol

## EIP Compliance

No specific EIP compliance required.

## Known Design Decisions

- The project uses ZetaChain's onRevert and onAbort for failed transaction handling (see: https://www.zetachain.com/docs/developers/chains/zetachain/#revert-transactions)
- Refund bots handle non-EOA refunds manually
- Init code hash for Uniswap V2 pair computation is hardcoded (standard Uniswap V2)
