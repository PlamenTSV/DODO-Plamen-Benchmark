# Constraint Variables

## GatewayCrossChain.sol

| Variable | Type | Set By | Used By | Constraint | Current Validation |
|----------|------|--------|---------|------------|-------------------|
| feePercent | uint256 | initialize, setFeePercent | _handleFeeTransfer (L298) | Should be 0-1000 (0-100%) | NONE — no upper bound |
| slippage | uint256 | initialize ONLY | _swapAndSendERC20Tokens (L315) | Should be 0-1000 (0-100%) | NONE — no upper bound, no setter |
| gasLimit | uint256 | initialize ONLY | withdrawAndCall (L259), withdraw (L293), _handleEvmOrSolanaWithdraw (L385), onRevert revert message | Should be reasonable gas limit | NONE — no bounds check, no setter (BUG: no setter unlike GatewayTransferNative) |
| DODORouteProxy | address | initialize, setDODORouteProxy | _doMixSwap (L347) | Must be valid DODO proxy | NONE — no zero check |
| DODOApprove | address | initialize, setDODOApprove | _doMixSwap (L346) | Must be valid DODO approve | NONE — no zero check |
| gateway | GatewayZEVM | initialize, setGateway | onlyGateway modifier, withdrawAndCall, withdraw | Must be valid ZetaChain gateway | NONE — no zero check |
| EddyTreasurySafe | address | initialize, setEddyTreasurySafe | _handleFeeTransfer (L299), superWithdraw | Must be valid treasury address | NONE — no zero check |
| MAX_DEADLINE | uint256 (constant) | hardcoded = 200 | _swapAndSendERC20Tokens (L325) | Deadline for Uniswap swaps | Constant — 200 seconds/blocks |

## GatewaySend.sol

| Variable | Type | Set By | Used By | Constraint | Current Validation |
|----------|------|--------|---------|------------|-------------------|
| globalNonce | uint256 | auto-incremented in depositAndCall | _calcExternalId (L161) | Monotonically increasing | Auto-increment |
| gasLimit | uint256 | initialize, setGasLimit | RevertOptions in depositAndCall | Should be reasonable gas limit | NONE — no bounds check |
| DODORouteProxy | address | initialize, setDODORouteProxy | _doMixSwap (L202) | Must be valid DODO proxy | NONE — no zero check |
| DODOApprove | address | initialize ONLY (no setter) | _doMixSwap (L199) | Must be valid DODO approve | NONE — no zero check, NO SETTER |
| gateway | GatewayEVM | initialize, setGateway | onlyGateway modifier, depositAndCall | Must be valid EVM gateway | NONE — no zero check |

## GatewayTransferNative.sol

| Variable | Type | Set By | Used By | Constraint | Current Validation |
|----------|------|--------|---------|------------|-------------------|
| feePercent | uint256 | initialize, setFeePercent | _handleFeeTransfer (L345) | Should be 0-1000 (0-100%) | NONE — no upper bound |
| slippage | uint256 | initialize ONLY | _swapAndSendERC20Tokens (L319) | Should be 0-1000 (0-100%) | NONE — no upper bound, no setter |
| gasLimit | uint256 | initialize, setGasLimit | withdrawAndCall, withdraw, _handleEvmOrSolanaWithdraw | Should be reasonable gas limit | NONE — no bounds check |
| globalNonce | uint256 | auto-incremented in withdrawToNativeChain | _calcExternalId (L177) | Monotonically increasing | Auto-increment |
| DODORouteProxy | address | initialize, setDODORouteProxy | _doMixSwap (L435) | Must be valid DODO proxy | NONE — no zero check |
| DODOApprove | address | initialize, setDODOApprove | _doMixSwap (L434) | Must be valid DODO approve | NONE — no zero check |
| gateway | GatewayZEVM | initialize, setGateway | onlyGateway modifier, withdrawAndCall, withdraw | Must be valid ZetaChain gateway | NONE — no zero check |
| EddyTreasurySafe | address | initialize, setEddyTreasurySafe | _handleFeeTransfer (L346), superWithdraw | Must be valid treasury address | NONE — no zero check |
| MAX_DEADLINE | uint256 (constant) | hardcoded = 200 | _swapAndSendERC20Tokens (L329) | Deadline for Uniswap swaps | Constant — 200 seconds/blocks |

## Cross-Contract Constraint Consistency

| Parameter | GatewayCrossChain | GatewaySend | GatewayTransferNative | Consistent? |
|-----------|-------------------|-------------|----------------------|-------------|
| feePercent | Yes (setter) | N/A | Yes (setter) | YES — same formula /1000 |
| slippage | Yes (NO setter) | N/A | Yes (NO setter) | YES — same formula /1000, but both lack setter |
| gasLimit | Yes (NO setter!) | Yes (setter) | Yes (setter) | **INCONSISTENT**: GatewayCrossChain has NO gasLimit setter but GatewaySend and GatewayTransferNative do |
| DODOApprove | Yes (setter) | Yes (NO setter!) | Yes (setter) | **INCONSISTENT**: GatewaySend has NO DODOApprove setter |

## Constraint Violation Risks

1. **feePercent unbounded**: Owner can set to any uint256. At >=1000, fee equals or exceeds the full amount, leaving 0 or underflowing for the swap.
2. **slippage unbounded + immutable**: Set once in initialize, cannot be changed. If set incorrectly, requires contract upgrade to fix.
3. **gasLimit = 0**: Would cause all cross-chain operations to fail or use minimal gas.
4. **Address(0) for critical addresses**: Setting gateway, DODORouteProxy, DODOApprove, or EddyTreasurySafe to address(0) would cause reverts or send tokens to burn address.
5. **GatewayCrossChain.gasLimit**: Cannot be changed after initialization — requires contract upgrade. This is likely a bug since both other contracts have a setter.
