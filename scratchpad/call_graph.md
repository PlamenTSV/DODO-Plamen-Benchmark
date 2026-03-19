# Call Graph (grep fallback)

## GatewaySend.sol — External Call Graph

### depositAndCall (7-param, with swap)
User → depositAndCall
  → IERC20(fromToken).transferFrom(msg.sender, this, amount)  [if ERC20]
  → _doMixSwap(swapData)
      → IDODORouteProxy(DODORouteProxy).mixSwap{value}(...)   [external, payable]
  → _handleETHDeposit / _handleERC20Deposit
      → IERC20(asset).approve(gateway, amount)                [if ERC20]
      → gateway.depositAndCall{value} / gateway.depositAndCall [GatewayEVM external]

### depositAndCall (5-param, no swap)
User → depositAndCall
  → IERC20(asset).transferFrom(msg.sender, this, amount)  [if ERC20]
  → _handleETHDeposit / _handleERC20Deposit
      → IERC20(asset).approve(gateway, amount)
      → gateway.depositAndCall{value} / gateway.depositAndCall

### onCall (receive side, EVM destination)
GatewayEVM → onCall
  → IERC20(fromToken).transferFrom(msg.sender, this, amount)  [if !fromIsETH]
  → _doMixSwap / skip (if fromToken == toToken)
      → IDODORouteProxy.mixSwap{value}(...)
  → payable(evmWalletAddress).transfer(outputAmount)         [if toIsETH, uses transfer — 2300 gas]
  → IERC20(toToken).transfer(evmWalletAddress, outputAmount) [if ERC20]

### onRevert
GatewayEVM → onRevert
  → TransferHelper.safeTransfer(context.asset, sender, context.amount)

---

## GatewayCrossChain.sol — External Call Graph

### onCall (ZetaChain ZEVM, receive side)
GatewayZEVM → onCall
  → _handleFeeTransfer(zrc20, amount)
      → TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFee)
  → _doMixSwap(swapData, amount, params)
      → IZRC20(fromToken).approve(DODOApprove, amount)
      → IDODORouteProxy(DODORouteProxy).mixSwap(...)
  [BTC branch] → IZRC20(targetZRC20).withdrawGasFee()
               → _handleBitcoinWithdraw
                   → IZRC20(targetZRC20).approve(gateway, outputAmount+gasFee)
                   → withdraw() → gateway.withdraw(...)
  [EVM/SOL branch] → _handleEvmOrSolanaWithdraw
                      → IZRC20(targetZRC20).withdrawGasFeeWithGasLimit(gasLimit)
                      [same token] → IZRC20.approve(gateway)
                                   → withdrawAndCall() → gateway.withdrawAndCall(...)
                      [diff token] → _swapAndSendERC20Tokens
                                       → UniswapV2Library.getAmountsIn(UniswapFactory,...)
                                       → IZRC20(targetZRC20).approve(UniswapRouter, amountInMax)
                                       → IUniswapV2Router01(UniswapRouter).swapTokensForExactTokens(...)
                                       → IZRC20(gasZRC20).approve(gateway, gasFee)
                                       → IZRC20(targetZRC20).approve(gateway, targetAmount-amounts[0])
                                   → withdrawAndCall() → gateway.withdrawAndCall(...)

### claimRefund
Anyone → claimRefund(externalId)
  → TransferHelper.safeTransfer(refundInfo.token, receiver, refundInfo.amount)

---

## GatewayTransferNative.sol — External Call Graph

### withdrawToNativeChain (user-facing entry on ZetaChain)
User → withdrawToNativeChain(zrc20, amount, message)
  → IZRC20(zrc20).transferFrom(msg.sender, this, amount)  [if not ETH]
  → _handleFeeTransfer(zrc20, amount)
  → _doMixSwap(swapDataZ, amount, params)
      → IZRC20(fromToken).approve(DODOApprove, amount)
      → IDODORouteProxy.mixSwap{value}(...)
  [BTC] → IZRC20(targetZRC20).withdrawGasFee()
        → _handleBitcoinWithdraw
            → IZRC20(targetZRC20).approve(gateway, outputAmount+gasFee)
            → withdraw() → gateway.withdraw(...)
  [EVM/SOL] → _handleEvmOrSolanaWithdraw (same as GatewayCrossChain)

### onCall (receive native token/swap on ZetaChain)
GatewayZEVM → onCall
  → _handleFeeTransfer(zrc20, amount)
  [same token] → TransferHelper.safeTransfer(targetZRC20, receiver, amount-fees)
  [diff token, not WZETA] → _doMixSwap → DODORouteProxy.mixSwap
                           → TransferHelper.safeTransfer(targetZRC20, receiver, outputAmount)
  [targetZRC20 == WZETA] → IWETH9(WZETA).withdraw(outputAmount)
                          → TransferHelper.safeTransferETH(receiver, outputAmount)

### withdraw() — PUBLIC, no access control
Anyone → withdraw(externalId, sender, outputToken, amount)
  → gateway.withdraw(sender, amount, outputToken, RevertOptions)

---

## Cross-Contract Trust Relationships

| Caller | Callee | Trust Level |
|--------|--------|-------------|
| GatewaySend | GatewayEVM | Trusted (ZetaChain gateway) |
| GatewayCrossChain | GatewayZEVM | Trusted (ZetaChain gateway) |
| GatewayTransferNative | GatewayZEVM | Trusted (ZetaChain gateway) |
| GatewaySend | DODORouteProxy | Semi-trusted (admin-controlled) |
| GatewayCrossChain | DODORouteProxy | Semi-trusted |
| GatewayTransferNative | DODORouteProxy | Semi-trusted |
| GatewayCrossChain | UniswapV2Router | Fixed constant address |
| GatewayTransferNative | UniswapV2Router | Fixed constant address |
| GatewayCrossChain | IZRC20 (ZRC20 tokens) | External, trusted per ZetaChain protocol |
| GatewayTransferNative | IWETH9(WZETA) | Fixed constant address |
