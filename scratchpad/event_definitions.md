# Event Definitions (grep fallback)

## GatewaySend.sol

### EddyCrossChainRevert(bytes32 externalId, address token, uint256 amount, address walletAddress)
Emitted in: onRevert()
Purpose: Signals that a cross-chain send was reverted and funds returned to original sender

### EddyCrossChainSend(bytes32 externalId, uint32 dstChainId, address fromToken, address toToken, uint256 amount, uint256 outputAmount, address walletAddress, bytes payload)
Emitted in: depositAndCall() [both overloads]
Purpose: Logs a cross-chain send initiation

### EddyCrossChainReceive(bytes32 externalId, address fromToken, address toToken, uint256 amount, uint256 outputAmount, address walletAddress, bytes payload)
Emitted in: onCall()
Purpose: Logs receipt of a cross-chain swap on EVM destination

### DODORouteProxyUpdated(address dodoRouteProxy)
Emitted in: setDODORouteProxy()

### GatewayUpdated(address gateway)
Emitted in: setGateway()

NOTE: setGasLimit() emits NO event — silent state change.

---

## GatewayCrossChain.sol

### EddyCrossChainRevert(bytes32 externalId, address token, uint256 amount, bytes walletAddress)
Emitted in: onRevert() [52-byte branch only]
Note: walletAddress is bytes (not address) — differs from GatewaySend version

### EddyCrossChainSwap(bytes32 externalId, uint32 srcChainId, uint32 dstChainId, address zrc20, address targetZRC20, uint256 amount, uint256 outputAmount, bytes sender, bytes receiver, uint256 fees)
Emitted in: onCall() [both BTC and EVM/Solana branches]

### EddyCrossChainRefund(bytes32 externalId, address indexed token, uint256 amount, bytes walletAddress)
Emitted in: onRevert() [non-52-byte branch], onAbort()

### EddyCrossChainRefundClaimed(bytes32 externalId, address indexed token, uint256 amount, bytes walletAddress)
Emitted in: claimRefund()
Note: walletAddress in this event is abi.encodePacked(msg.sender) — always 20 bytes of the caller, NOT the stored walletAddress

### GatewayUpdated(address), FeePercentUpdated(uint256), DODORouteProxyUpdated(address), DODOApproveUpdated(address), EddyTreasurySafeUpdated(address)
Emitted in: respective setters

NOTE: setBot() emits NO event — bot additions/removals are silent.
NOTE: setGasLimit() — NOT present in GatewayCrossChain (no gasLimit setter there in terms of events — wait, no setGasLimit in GatewayCrossChain).
NOTE: setSlippage() — NO setter exists for slippage in any contract. Slippage is set at initialize() only.

---

## GatewayTransferNative.sol

### EddyCrossChainRevert(bytes32 externalId, address token, uint256 amount, bytes walletAddress)
Emitted in: onRevert() [52-byte branch]

### EddyCrossChainSwap(bytes32 externalId, uint32 srcChainId, uint32 dstChainId, address zrc20, address targetZRC20, uint256 amount, uint256 outputAmount, bytes sender, bytes receiver, uint256 fees)
Emitted in: onCall() [both branches], withdrawToNativeChain() [both branches]

### EddyCrossChainRefund(bytes32 externalId, address indexed token, uint256 amount, bytes walletAddress)
Emitted in: onRevert() [non-52-byte branch], onAbort()

### EddyCrossChainRefundClaimed(bytes32 externalId, address indexed token, uint256 amount, bytes walletAddress)
Emitted in: claimRefund()
Note: Same issue as GatewayCrossChain — walletAddress = abi.encodePacked(msg.sender), not stored receiver

### GatewayUpdated(address), FeePercentUpdated(uint256), DODORouteProxyUpdated(address), DODOApproveUpdated(address), EddyTreasurySafeUpdated(address)
Emitted in: respective setters

NOTE: setBot() emits NO event.
NOTE: setGasLimit() emits NO event.

---

## Missing Events Summary (MISSING_EVENT flag)

| Contract | Function | Missing Event |
|----------|----------|--------------|
| GatewaySend | setGasLimit() | No event on gasLimit change |
| GatewayCrossChain | setBot() | No event on bot addition/removal |
| GatewayTransferNative | setBot() | No event on bot addition/removal |
| GatewayTransferNative | setGasLimit() | No event on gasLimit change |
| GatewayCrossChain | — | No setSlippage() function (value immutable after init) |
| GatewayTransferNative | — | No setSlippage() function (value immutable after init) |
