# Contract Inventory

## Protocol Overview
DODO Cross-Chain DEX (Eddy Finance) — A cross-chain swap protocol built on ZetaChain infrastructure. Users can swap tokens across EVM chains, Bitcoin, and Solana via ZetaChain's universal messaging. Uses DODO's routing infrastructure for on-chain swaps and Uniswap V2 for gas token conversions on ZetaChain.

## In-Scope Contracts

### Core Contracts

| # | Contract | File | Lines | Chain | Role | Dependencies |
|---|----------|------|-------|-------|------|-------------|
| 1 | GatewayCrossChain | contracts/GatewayCrossChain.sol | 435 | ZetaChain (ZEVM) | Receives cross-chain messages from external chains, swaps via DODO, and withdraws/sends tokens to destination chain. Handles reverts and refunds. | UniversalContract, OwnableUpgradeable, UUPSUpgradeable, GatewayZEVM, IZRC20, UniswapV2Library, TransferHelper, IDODORouteProxy, SwapDataHelperLib, AccountEncoder, BytesHelperLib |
| 2 | GatewaySend | contracts/GatewaySend.sol | 301 | EVM (source chain) | Entry point for users on EVM chains to initiate cross-chain swaps. Swaps input tokens via DODO, then deposits to ZetaChain gateway. Also receives destination chain callbacks. | OwnableUpgradeable, UUPSUpgradeable, GatewayEVM, IERC20, TransferHelper, IDODORouteProxy, SwapDataHelperLib |
| 3 | GatewayTransferNative | contracts/GatewayTransferNative.sol | 496 | ZetaChain (ZEVM) | Handles cross-chain transfers where destination is ZetaChain native, or user initiates from ZetaChain to external chains. Combined onCall + withdrawToNativeChain flows. | UniversalContract, OwnableUpgradeable, UUPSUpgradeable, GatewayZEVM, IZRC20, UniswapV2Library, TransferHelper, IDODORouteProxy, SwapDataHelperLib, AccountEncoder, BytesHelperLib, IWETH9 |

### Interfaces

| # | Interface | File | Lines | Role |
|---|-----------|------|-------|------|
| 4 | IDODORouteProxy | contracts/interfaces/IDODORouteProxy.sol | 3 | Interface for DODO's routing proxy (mixSwap function) |
| 5 | IUniswapV2Factory | contracts/interfaces/IUniswapV2Factory.sol | 4 | Uniswap V2 factory interface |
| 6 | IUniswapV2Router01 | contracts/interfaces/IUniswapV2Router01.sol | 3 | Uniswap V2 router interface |
| 7 | IWETH9 | contracts/interfaces/IWETH9.sol | 3 | WETH interface (used by GatewayTransferNative for WZETA) |

### Libraries

| # | Library | File | Lines | Role |
|---|---------|------|-------|------|
| 8 | SwapDataHelperLib | contracts/libraries/SwapDataHelperLib.sol | 225 | Message encoding/decoding for cross-chain messages; MixSwapParams decompression |
| 9 | AccountEncoder | contracts/libraries/AccountEncoder.sol | 35 | Encodes/decompresses Solana account data for cross-chain calls |
| 10 | BytesHelperLib | contracts/libraries/BytesHelperLib.sol | 25 | Byte manipulation utilities (bytesToAddress, bytesToUint32, etc.) |
| 11 | TransferHelper | contracts/libraries/TransferHelper.sol | 19 | Safe ERC20/ETH transfer helpers |
| 12 | UniswapV2Library | contracts/libraries/UniswapV2Library.sol | 71 | Uniswap V2 math and pair utilities |
| 13 | SafeMath | contracts/libraries/SafeMath.sol | 12 | Overflow-safe math (legacy) |

## Out-of-Scope Contracts

| # | Contract | File | Reason |
|---|----------|------|--------|
| 14 | DODORouteProxyMock | contracts/mocks/DODORouteProxyMock.sol | Mock |
| 15 | ERC20Mock | contracts/mocks/ERC20Mock.sol | Mock |
| 16 | GatewayEVMMock | contracts/mocks/GatewayEVMMock.sol | Mock |
| 17 | GatewayZEVMMock | contracts/mocks/GatewayZEVMMock.sol | Mock |
| 18 | ZRC20Mock | contracts/mocks/ZRC20Mock.sol | Mock |

## Inheritance Chains

### GatewayCrossChain
```
UniversalContract (external — ZetaChain)
  └── GatewayCrossChain
Initializable (external — OpenZeppelin)
  └── GatewayCrossChain
OwnableUpgradeable (external — OpenZeppelin)
  └── GatewayCrossChain
UUPSUpgradeable (external — OpenZeppelin)
  └── GatewayCrossChain
```
- No PARENT_CONDITIONAL_OVERRIDE — all parent contracts are external/standard

### GatewaySend
```
Initializable (external — OpenZeppelin)
  └── GatewaySend
OwnableUpgradeable (external — OpenZeppelin)
  └── GatewaySend
UUPSUpgradeable (external — OpenZeppelin)
  └── GatewaySend
```
- No PARENT_CONDITIONAL_OVERRIDE

### GatewayTransferNative
```
UniversalContract (external — ZetaChain)
  └── GatewayTransferNative
Initializable (external — OpenZeppelin)
  └── GatewayTransferNative
OwnableUpgradeable (external — OpenZeppelin)
  └── GatewayTransferNative
UUPSUpgradeable (external — OpenZeppelin)
  └── GatewayTransferNative
```
- No PARENT_CONDITIONAL_OVERRIDE

## Contract Relationships

```
EVM Source Chain:
  User → GatewaySend.depositAndCall() → GatewayEVM.depositAndCall() → [ZetaChain]

ZetaChain:
  [Inbound from EVM/BTC/SOL] → GatewayZEVM → GatewayCrossChain.onCall() → DODO swap → gateway.withdrawAndCall()/withdraw() → [Destination chain]
  [Inbound from EVM/BTC/SOL] → GatewayZEVM → GatewayTransferNative.onCall() → DODO swap → transfer to ZetaChain address OR withdraw to external chain
  User on ZetaChain → GatewayTransferNative.withdrawToNativeChain() → DODO swap → gateway.withdrawAndCall()/withdraw() → [Destination chain]

EVM Destination Chain:
  [Inbound from ZetaChain] → GatewayEVM → GatewaySend.onCall() → DODO swap → transfer to recipient
```

## Code Duplication Notes

GatewayCrossChain and GatewayTransferNative share significant code (~60% overlap):
- Identical: sortTokens, uniswapv2PairFor, _existsPairPool, getPathForTokens, withdrawAndCall, _handleFeeTransfer, _swapAndSendERC20Tokens, _handleBitcoinWithdraw, _handleEvmOrSolanaWithdraw, onRevert, onAbort, claimRefund, superWithdraw, all setter functions
- Different: GatewayTransferNative has withdrawToNativeChain() (user-facing), onCall handles ZetaChain-native transfers; GatewayTransferNative.withdraw() is PUBLIC while GatewayCrossChain.withdraw() is INTERNAL
- Different: GatewayTransferNative has IWETH9 support for WZETA unwrapping
