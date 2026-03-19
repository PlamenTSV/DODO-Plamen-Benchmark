# External Contract Verification — DODO Cross-Chain DEX

## 1. ZetaChain GatewayZEVM

**Production Address**: Referenced in ZetaChain protocol contracts (not hardcoded in audit scope — set via `initialize()`)
**Deployment Script Reference**: GatewaySend uses `0x0c487a766110c85d301D96E33579C5B317Fa4995` (from `DeployGatewaySend.s.sol:10`)

**Interface Expectations**:
- `gateway.withdrawAndCall(contractAddress, outputAmount, targetZRC20, message, CallOptions, RevertOptions)` — initiates cross-chain withdrawal with a call on the destination chain
- `gateway.withdraw(sender, amount, outputToken, RevertOptions)` — simple withdrawal (e.g., Bitcoin)
- Calls `onCall(MessageContext, address zrc20, uint256 amount, bytes message)` on the universal contract when a cross-chain deposit arrives
- Calls `onRevert(RevertContext)` when the destination chain transaction reverts
- Calls `onAbort(AbortContext)` when the revert itself fails

**Token Transferability**: ZRC20 tokens are transferred by the gateway. The gateway handles the actual cross-chain bridging logic. Tokens arrive at the contract via the gateway calling onCall with the zrc20 and amount parameters.

**Trust**: The contracts trust the gateway completely via `onlyGateway` modifier. The gateway is the sole entry point for cross-chain messages.

**Known Security Concerns**:
- ZetaChain has been audited by Halborn (2023), Zellic (2023 x3), Cantina (2025), Trail of Bits (2025 Solana Gateway), and Sherlock (2025 public contest)
- The Sherlock DODO cross-chain DEX contest (contest #991) has 938 issues, indicating significant community scrutiny
- Known issues from the judging repo include: onAbort lacks sender validation (issue #72), incorrect abortAddress configuration (issue #84), untrusted onAbort/onRevert allowing overwrite of legitimate refunds (issue #469)

## 2. ZetaChain GatewayEVM

**Production Address**: Set via `initialize()` on GatewaySend
**Deployment Script Reference**: `0x0c487a766110c85d301D96E33579C5B317Fa4995` (DeployGatewaySend.s.sol:10)

**Interface Expectations**:
- `gateway.depositAndCall{value: amount}(targetContract, message, RevertOptions)` — deposits ETH with a cross-chain call
- `gateway.depositAndCall(targetContract, amount, asset, message, RevertOptions)` — deposits ERC20 with a cross-chain call
- Calls `onCall(MessageContext, bytes message)` on GatewaySend when receiving from ZetaChain
- Returns tokens via `onRevert(RevertContext)` when the cross-chain transaction fails

**Token Transferability**: GatewaySend approves ERC20 tokens to the gateway before calling depositAndCall. For ETH, value is sent with the call. On receiving side (onCall), the gateway transfers tokens before calling and sends ETH as msg.value.

## 3. DODO RouteProxy (DODORouteProxy)

**Production Address**: `0x5fa9e06111814840398ceF6E9563d400F6ed3a8d` (from DeployGatewaySend.s.sol:11)
**Configurable via**: `setDODORouteProxy()` (owner only)

**Interface Expectations**:
- `mixSwap(fromToken, toToken, fromTokenAmount, expReturnAmount, minReturnAmount, mixAdapters, mixPairs, assetTo, directions, moreInfo, feeData, deadline)` — executes a multi-hop token swap
- Returns `uint256` output amount
- Accepts `payable` for ETH swaps

**Token Transferability**: Tokens are approved to DODOApprove (separate approval proxy), not directly to RouteProxy. The RouteProxy pulls tokens via the approval proxy.

**Security Note**: DODO has been audited multiple times (SlowMist, PeckShield, CertiK, Sherlock). The mixSwap function is the primary swap entry point. All swap parameters (adapters, pairs, directions, moreInfo) come from user-supplied or cross-chain-relayed data.

## 4. DODO Approve (DODOApprove)

**Production Address**: `0x66c45FF040e86DC613F239123A5E21FFdC3A3fEC` (from DeployGatewaySend.s.sol:12)
**Configurable via**: `setDODOApprove()` (owner only)

**Interface Expectations**:
- Acts as a token approval proxy for DODO RouteProxy
- Contracts approve tokens to DODOApprove, and DODORouteProxy pulls tokens through DODOApprove

**Security Note**: The protocol approves tokens to DODOApprove with the exact swap amount (not unlimited approval). This limits exposure if DODOApprove is compromised.

## 5. Uniswap V2 Router (on ZetaChain)

**Production Address**: `0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe` (hardcoded constant)

**Interface Expectations**:
- `swapTokensForExactTokens(amountOut, amountInMax, path, to, deadline)` — swaps tokens to get exact output amount
- Used ONLY for gas fee token swaps on ZetaChain (when targetZRC20 != gasZRC20)
- `addLiquidity()` — used in tests for pool setup

**Token Transferability**: Tokens approved to UniswapRouter with `amountInMax` before swap.

## 6. Uniswap V2 Factory (on ZetaChain)

**Production Address**: `0x9fd96203f7b22bCF72d9DCb40ff98302376cE09c` (hardcoded constant)

**Interface Expectations**:
- Used indirectly via `UniswapV2Library.getReserves()` and `UniswapV2Library.getAmountsIn()`
- Pair address computation uses standard Uniswap V2 init code hash: `0x96e8ac4277198ff8b6f785478aa9a39f403cb768dd02cbee326c3e7da348845f`
- **CRITICAL NOTE**: The init code hash is the standard Ethereum Uniswap V2 hash. This MUST match the ZetaChain Uniswap V2 factory deployment — if ZetaChain's Uniswap fork uses a different init code hash, all pair address computations will be wrong.

## 7. WETH9 / WZETA

**Production Address**: `0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf` (hardcoded constant)

**Interface Expectations**:
- Standard WETH9 interface: `deposit()`, `withdraw(wad)`, standard ERC20 functions
- Used in GatewayTransferNative when targetZRC20 == WZETA: unwraps WZETA to native ZETA and sends via ETH transfer
- Used as intermediate hop in Uniswap V2 path when no direct pair exists

## 8. IZRC20 (ZRC20 Tokens on ZetaChain)

**Production Address**: Various ZRC20 tokens on ZetaChain (per supported asset list)

**Interface Expectations**:
- Standard ERC20 + ZRC20 extensions:
  - `withdrawGasFee()` returns `(address gasZRC20, uint256 gasFee)` — gas info for Bitcoin withdrawals
  - `withdrawGasFeeWithGasLimit(uint256 gasLimit)` returns `(address gasZRC20, uint256 gasFee)` — gas info with custom gas limit for EVM/Solana
  - `approve()`, `balanceOf()`, `transferFrom()`, `transfer()` — standard ERC20

**Token Transferability**: ZRC20 tokens are standard transferable ERC20 tokens on ZetaChain. They represent wrapped versions of assets from connected chains.

## Summary of Production Addresses

| Contract | Address | Source | Chain |
|----------|---------|--------|-------|
| ZetaChain Gateway | 0x0c487a766110c85d301D96E33579C5B317Fa4995 | DeployGatewaySend.s.sol | Multiple |
| DODO RouteProxy | 0x5fa9e06111814840398ceF6E9563d400F6ed3a8d | DeployGatewaySend.s.sol | Multiple |
| DODO Approve | 0x66c45FF040e86DC613F239123A5E21FFdC3A3fEC | DeployGatewaySend.s.sol | Multiple |
| Uniswap V2 Router | 0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe | Hardcoded constant | ZetaChain |
| Uniswap V2 Factory | 0x9fd96203f7b22bCF72d9DCb40ff98302376cE09c | Hardcoded constant | ZetaChain |
| WZETA | 0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf | Hardcoded constant | ZetaChain |
