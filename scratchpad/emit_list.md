# Event Emit List

## GatewayCrossChain.sol

| Event | Locations (Lines) | Emitted In |
|-------|-------------------|------------|
| DODORouteProxyUpdated(address) | 134 | setDODORouteProxy |
| DODOApproveUpdated(address) | 139 | setDODOApprove |
| FeePercentUpdated(uint256) | 144 | setFeePercent |
| GatewayUpdated(address) | 149 | setGateway |
| EddyTreasurySafeUpdated(address) | 154 | setEddyTreasurySafe |
| EddyCrossChainSwap(bytes32,uint32,uint32,address,address,uint256,uint256,bytes,bytes,uint256) | 477, 497 | onCall (Bitcoin path, EVM/Solana path) |
| EddyCrossChainRevert(bytes32,address,uint256,bytes) | 526 | onRevert (EVM path, 52-byte revertMessage) |
| EddyCrossChainRefund(bytes32,address indexed,uint256,bytes) | 541, 563 | onRevert (non-EVM path), onAbort |
| EddyCrossChainRefundClaimed(bytes32,address indexed,uint256,bytes) | 584 | claimRefund |

## GatewaySend.sol

| Event | Locations (Lines) | Emitted In |
|-------|-------------------|------------|
| DODORouteProxyUpdated(address) | 88 | setDODORouteProxy |
| GatewayUpdated(address) | 93 | setGateway |
| EddyCrossChainSend(bytes32,uint32,address,address,uint256,uint256,address,bytes) | 275, 329 | depositAndCall (with swap), depositAndCall (without swap) |
| EddyCrossChainReceive(bytes32,address,address,uint256,uint256,address,bytes) | 375 | onCall |
| EddyCrossChainRevert(bytes32,address,uint256,address) | 398 | onRevert |

## GatewayTransferNative.sol

| Event | Locations (Lines) | Emitted In |
|-------|-------------------|------------|
| DODORouteProxyUpdated(address) | 135 | setDODORouteProxy |
| DODOApproveUpdated(address) | 140 | setDODOApprove |
| FeePercentUpdated(uint256) | 145 | setFeePercent |
| GatewayUpdated(address) | 154 | setGateway |
| EddyTreasurySafeUpdated(address) | 159 | setEddyTreasurySafe |
| EddyCrossChainSwap(bytes32,uint32,uint32,address,address,uint256,uint256,bytes,bytes,uint256) | 381, 410, 567, 587 | onCall (same token, diff token), withdrawToNativeChain (BTC, EVM/Solana) |
| EddyCrossChainRevert(bytes32,address,uint256,bytes) | 616 | onRevert (52-byte EVM path) |
| EddyCrossChainRefund(bytes32,address indexed,uint256,bytes) | 631, 653 | onRevert (non-EVM path), onAbort |
| EddyCrossChainRefundClaimed(bytes32,address indexed,uint256,bytes) | 674 | claimRefund |

## Missing Event Summary

| Contract | Function | State Change | Missing Event |
|----------|----------|-------------|---------------|
| GatewayCrossChain | setBot | bots mapping | YES |
| GatewaySend | setGasLimit | gasLimit | YES |
| GatewayTransferNative | setBot | bots mapping | YES |
| GatewayTransferNative | setGasLimit | gasLimit | YES |
| GatewaySend | (no setter for DODOApprove) | DODOApprove | N/A — no setter exists |
| GatewayCrossChain | (no setter for slippage) | slippage | N/A — no setter exists |
| GatewayTransferNative | (no setter for slippage) | slippage | N/A — no setter exists |
