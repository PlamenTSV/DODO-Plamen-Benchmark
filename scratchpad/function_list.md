# Function List (grep fallback — Slither MCP unavailable)

## GatewaySend.sol

| Function | Visibility | Modifiers | Returns |
|----------|-----------|-----------|---------|
| constructor() | public | — | — |
| initialize(address payable, address, address, uint256) | public | initializer | — |
| setOwner(address) | external | onlyOwner | — |
| setDODORouteProxy(address) | external | onlyOwner | — |
| setGateway(address) | external | onlyOwner | — |
| setGasLimit(uint256) | external | onlyOwner | — |
| _authorizeUpgrade(address) | internal | onlyOwner | — |
| concatBytes(bytes32, bytes) | public | pure | bytes |
| decodePackedMessage(bytes) | internal | pure | (bytes32, uint256, bytes, address, address, bytes) |
| decodePackedData(bytes) | internal | pure | (address, address, bytes) |
| _calcExternalId(address) | internal | view | bytes32 |
| _handleETHDeposit(address, uint256, bytes, RevertOptions) | internal | — | — |
| _handleERC20Deposit(address, uint256, address, bytes, RevertOptions) | internal | — | — |
| _doMixSwap(bytes) | internal | — | uint256 |
| depositAndCall(address,uint256,bytes,address,address,uint32,bytes) [7-param, with swap] | public | payable | — |
| depositAndCall(address,uint256,address,uint32,bytes) [5-param, no swap] | public | payable | — |
| onCall(MessageContext, bytes) | external | payable, onlyGateway | bytes4 |
| onRevert(RevertContext) | external | onlyGateway | — |
| receive() | external | payable | — |
| fallback() | external | payable | — |

Notes:
- Two overloads of depositAndCall: with-swap (7 params) and no-swap (5 params)
- _doMixSwap forwards msg.value to DODORouteProxy
- onCall is the RECEIVE side on EVM chain (destination-side)
- onRevert recovers funds to sender extracted from revertMessage[32:]

---

## GatewayCrossChain.sol

| Function | Visibility | Modifiers | Returns |
|----------|-----------|-----------|---------|
| constructor() | public | — | — |
| initialize(address payable, address, address, address, uint256, uint256, uint256) | public | initializer | — |
| setOwner(address) | external | onlyOwner | — |
| setDODORouteProxy(address) | external | onlyOwner | — |
| setDODOApprove(address) | external | onlyOwner | — |
| setFeePercent(uint256) | external | onlyOwner | — |
| setGateway(address payable) | external | onlyOwner | — |
| setEddyTreasurySafe(address) | external | onlyOwner | — |
| setBot(address, bool) | external | onlyOwner | — |
| superWithdraw(address, uint256) | external | onlyOwner | — |
| _authorizeUpgrade(address) | internal | onlyOwner | — |
| sortTokens(address, address) | internal | pure | (address, address) |
| uniswapv2PairFor(address, address, address) | public | pure | address |
| _existsPairPool(address, address, address) | internal | view | bool |
| getPathForTokens(address, address) | internal | view | address[] |
| withdrawAndCall(bytes32, bytes, address, uint256, bytes, bytes) | internal | — | — |
| withdraw(bytes32, bytes, address, uint256) | internal | — | — |
| _handleFeeTransfer(address, uint256) | internal | — | uint256 |
| _swapAndSendERC20Tokens(address, address, uint256, uint256) | internal | — | uint256 |
| _doMixSwap(bytes, uint256, MixSwapParams) | internal | — | uint256 |
| _handleBitcoinWithdraw(bytes32, DecodedMessage, uint256, uint256) | internal | — | — |
| _handleEvmOrSolanaWithdraw(bytes32, DecodedMessage, uint256, bytes) | internal | — | uint256 |
| onCall(MessageContext, address, uint256, bytes) | external | onlyGateway | — |
| onRevert(RevertContext) | external | onlyGateway | — |
| onAbort(AbortContext) | external | onlyGateway | — |
| claimRefund(bytes32) | external | — | — |
| receive() | external | payable | — |
| fallback() | external | payable | — |

Notes:
- ZetaChain ZEVM-side contract (implements UniversalContract)
- Handles BTC, Solana, EVM destination withdrawals
- claimRefund accessible by bots OR wallet matching stored walletAddress
- EddyTreasurySafe is private (not publicly readable)

---

## GatewayTransferNative.sol

| Function | Visibility | Modifiers | Returns |
|----------|-----------|-----------|---------|
| constructor() | public | — | — |
| initialize(address payable, address, address, address, uint256, uint256, uint256) | public | initializer | — |
| setOwner(address) | external | onlyOwner | — |
| setDODORouteProxy(address) | external | onlyOwner | — |
| setDODOApprove(address) | external | onlyOwner | — |
| setFeePercent(uint256) | external | onlyOwner | — |
| setGasLimit(uint256) | external | onlyOwner | — |
| setGateway(address payable) | external | onlyOwner | — |
| setEddyTreasurySafe(address) | external | onlyOwner | — |
| setBot(address, bool) | external | onlyOwner | — |
| superWithdraw(address, uint256) | external | onlyOwner | — |
| _authorizeUpgrade(address) | internal | onlyOwner | — |
| _calcExternalId(address) | internal | view | bytes32 |
| sortTokens(address, address) | internal | pure | (address, address) |
| uniswapv2PairFor(address, address, address) | public | pure | address |
| _existsPairPool(address, address, address) | internal | view | bool |
| getPathForTokens(address, address) | internal | view | address[] |
| withdrawAndCall(bytes32, bytes, address, uint256, bytes, bytes) | internal | — | — |
| withdraw(bytes32, bytes, address, uint256) | PUBLIC (not internal) | — | — |
| _swapAndSendERC20Tokens(address, address, uint256, uint256) | internal | — | uint256 |
| _handleFeeTransfer(address, uint256) | internal | — | uint256 |
| onCall(MessageContext, address, uint256, bytes) | external | override, onlyGateway | — |
| _doMixSwap(bytes, uint256, MixSwapParams) | internal | — | uint256 |
| _handleBitcoinWithdraw(bytes32, DecodedMessage, uint256, uint256) | internal | — | — |
| _handleEvmOrSolanaWithdraw(bytes32, DecodedMessage, uint256, bytes) | internal | — | uint256 |
| withdrawToNativeChain(address, uint256, bytes) | external | payable | — |
| onRevert(RevertContext) | external | onlyGateway | — |
| onAbort(AbortContext) | external | onlyGateway | — |
| claimRefund(bytes32) | external | — | — |
| receive() | external | payable | — |
| fallback() | external | payable | — |

CRITICAL NOTE: withdraw() is PUBLIC in GatewayTransferNative (vs internal in GatewayCrossChain).

---

## Libraries

### SwapDataHelperLib.sol
- buildOutputMessage(bytes32, uint256, bytes, bytes) — pure
- decodeMessage(bytes calldata) — pure, returns (DecodedMessage, MixSwapParams)
- decodeNativeMessage(bytes calldata) — pure, returns (DecodedNativeMessage, MixSwapParams)
- decodeCompressedMixSwapParams(bytes calldata) — pure, returns MixSwapParams

### AccountEncoder.sol
- encodeInput(Account[], bytes) — pure, ABI-encodes Solana accounts + data
- decompressAccounts(bytes) — pure, decompresses packed Solana account list (assembly)

### TransferHelper.sol
- safeApprove(address, address, uint256) — internal
- safeTransfer(address, address, uint256) — internal
- safeTransferFrom(address, address, address, uint256) — internal
- safeTransferETH(address, uint256) — internal

### UniswapV2Library.sol
- sortTokens, pairFor, getReserves, quote, getAmountOut, getAmountIn, getAmountsOut, getAmountsIn

### BytesHelperLib.sol
- bytesToAddress, bytesToUint32, addressToBytes, bytesToBool

### SafeMath.sol
- add, sub, mul (overflow-safe uint arithmetic)
