# External Interfaces

## ZetaChain Protocol Contracts

### GatewayEVM (node_modules/@zetachain/protocol-contracts/contracts/evm/GatewayEVM.sol)
Used by: GatewaySend
Methods called:
- depositAndCall{value}(address targetContract, bytes memory message, RevertOptions memory revertOptions) payable
- depositAndCall(address targetContract, uint256 amount, address asset, bytes memory message, RevertOptions memory revertOptions)

### GatewayZEVM (node_modules/@zetachain/protocol-contracts/contracts/zevm/GatewayZEVM.sol)
Used by: GatewayCrossChain, GatewayTransferNative
Methods called:
- withdraw(bytes memory receiver, uint256 amount, address zrc20, RevertOptions memory revertOptions)
- withdrawAndCall(bytes memory receiver, uint256 amount, address zrc20, bytes memory message, CallOptions memory callOptions, RevertOptions memory revertOptions)

### IGatewayZEVM (interfaces)
Structs used:
- RevertOptions { revertAddress, callOnRevert, abortAddress, revertMessage, onRevertGasLimit }
- CallOptions { isArbitraryCall, gasLimit }
- RevertContext { asset, amount, revertMessage }
- AbortContext { asset, amount, revertMessage }
- MessageContext { chainID, sender }

### IZRC20 (ZRC20 token interface)
Used by: GatewayCrossChain, GatewayTransferNative
Methods called:
- approve(address, uint256) → bool
- balanceOf(address) → uint256
- transfer(address, uint256) → bool
- transferFrom(address, address, uint256) → bool
- withdrawGasFee() → (address gasZRC20, uint256 gasFee)
- withdrawGasFeeWithGasLimit(uint256 gasLimit) → (address gasZRC20, uint256 gasFee)

### UniversalContract (interface)
Implemented by: GatewayCrossChain, GatewayTransferNative
Requires: onCall(MessageContext, address, uint256, bytes)

---

## DODO Protocol

### IDODORouteProxy (contracts/interfaces/IDODORouteProxy.sol)
Used by: GatewaySend, GatewayCrossChain, GatewayTransferNative
Methods called:
- mixSwap(address fromToken, address toToken, uint256 fromTokenAmount, uint256 expReturnAmount, uint256 minReturnAmount, address[] mixAdapters, address[] mixPairs, address[] assetTo, uint256 directions, bytes[] moreInfo, bytes feeData, uint256 deadline) payable returns (uint256)

Note: DODOApprove is a separate approval contract — tokens are approved to DODOApprove, NOT to DODORouteProxy directly.

---

## Uniswap V2

### IUniswapV2Router01 (node_modules/@uniswap/v2-periphery/contracts/interfaces/IUniswapV2Router01.sol)
Used by: GatewayCrossChain, GatewayTransferNative
Hardcoded address: 0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe (ZetaChain mainnet)
Methods called:
- swapTokensForExactTokens(uint amountOut, uint amountInMax, address[] path, address to, uint deadline) returns (uint[] amounts)

### IUniswapV2Factory (contracts/interfaces/IUniswapV2Factory.sol)
Not directly called — used via UniswapV2Library.pairFor() (CREATE2 address calculation, no on-chain call)

### IUniswapV2Pair
Used by UniswapV2Library.getReserves() via .getReserves() call on the computed pair address

---

## WETH/WZETA

### IWETH9 (contracts/interfaces/IWETH9.sol)
Used by: GatewayTransferNative only
Hardcoded address: 0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf (WZETA on ZetaChain)
Methods called:
- withdraw(uint256 wad) — converts WZETA → native ZETA (ERC20 burn + ETH transfer)

---

## OpenZeppelin Upgradeable Contracts

All three contracts inherit:
- Initializable — _disableInitializers() in constructor
- OwnableUpgradeable — ownership management
- UUPSUpgradeable — UUPS proxy upgrade pattern

---

## Immutability Risk

All hardcoded ZetaChain addresses (UniswapRouter, UniswapFactory, WZETA) cannot be updated without a contract upgrade. This is acceptable for ZetaChain-specific infrastructure that is unlikely to change, but introduces upgrade dependency if ZetaChain migrates these addresses.
