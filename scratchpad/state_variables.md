# State Variables (grep fallback — Slither MCP unavailable)

## GatewaySend.sol

| Variable | Type | Visibility | Mutability | Notes |
|----------|------|-----------|-----------|-------|
| _ETH_ADDRESS_ | address | private | constant | 0xEeee...eEEeE |
| globalNonce | uint256 | public | mutable | Increments per depositAndCall; used in externalId |
| gasLimit | uint256 | public | mutable | onRevert gas limit for ZetaChain gateway |
| DODORouteProxy | address | public | mutable | DODO swap router |
| DODOApprove | address | public | mutable | DODO approval contract |
| gateway | GatewayEVM | public | mutable | ZetaChain EVM gateway |

Inherited (OwnableUpgradeable):
- owner (via _owner storage slot)

Inherited (UUPSUpgradeable / Initializable):
- _initialized, _initializing

---

## GatewayCrossChain.sol

| Variable | Type | Visibility | Mutability | Notes |
|----------|------|-----------|-----------|-------|
| _ETH_ADDRESS_ | address | private | constant | 0xEeee...eEEeE |
| WZETA | address | public | constant | 0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf |
| UniswapRouter | address | public | constant | 0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe |
| UniswapFactory | address | public | constant | 0x9fd96203f7b22bCF72d9DCb40ff98302376cE09c |
| BITCOIN_EDDY | uint32 | — | constant | 8332 |
| SOLANA_EDDY | uint32 | — | constant | 1399811149 |
| ZETACHAIN | uint32 | — | constant | 7000 |
| MAX_DEADLINE | uint256 | — | constant | 200 (seconds added to block.timestamp) |
| EddyTreasurySafe | address | PRIVATE | mutable | Fee recipient — not publicly readable |
| DODORouteProxy | address | public | mutable | DODO swap router |
| DODOApprove | address | public | mutable | DODO approval contract |
| refundInfos | mapping(bytes32 => RefundInfo) | public | mutable | Pending refunds keyed by externalId |
| bots | mapping(address => bool) | public | mutable | Authorized bot addresses for claimRefund |
| feePercent | uint256 | public | mutable | Platform fee in basis points (/1000, e.g. 5 = 0.5%) |
| slippage | uint256 | public | mutable | Slippage tolerance for Uniswap swaps (/1000) |
| gasLimit | uint256 | public | mutable | Gas limit for ZetaChain gateway calls |
| gateway | GatewayZEVM | public | mutable | ZetaChain ZEVM gateway |

Struct RefundInfo:
- externalId: bytes32
- token: address
- amount: uint256
- walletAddress: bytes (variable length — can be 20 bytes EVM or longer for BTC/Solana)

---

## GatewayTransferNative.sol

| Variable | Type | Visibility | Mutability | Notes |
|----------|------|-----------|-----------|-------|
| _ETH_ADDRESS_ | address | private | constant | 0xEeee...eEEeE |
| WZETA | address | public | constant | 0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf |
| UniswapRouter | address | public | constant | 0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe |
| UniswapFactory | address | public | constant | 0x9fd96203f7b22bCF72d9DCb40ff98302376cE09c |
| BITCOIN_EDDY | uint32 | — | constant | 8332 |
| SOLANA_EDDY | uint32 | — | constant | 1399811149 |
| ZETACHAIN | uint32 | — | constant | 7000 |
| MAX_DEADLINE | uint256 | — | constant | 200 |
| EddyTreasurySafe | address | PRIVATE | mutable | Fee recipient — not publicly readable |
| DODORouteProxy | address | public | mutable | DODO swap router |
| DODOApprove | address | public | mutable | DODO approval contract |
| refundInfos | mapping(bytes32 => RefundInfo) | public | mutable | Pending refunds keyed by externalId |
| bots | mapping(address => bool) | public | mutable | Authorized bot addresses |
| globalNonce | uint256 | public | mutable | Used in _calcExternalId for withdrawToNativeChain |
| feePercent | uint256 | public | mutable | Platform fee (/1000) |
| slippage | uint256 | public | mutable | Slippage tolerance (/1000) |
| gasLimit | uint256 | public | mutable | Gateway gas limit |
| gateway | GatewayZEVM | public | mutable | ZetaChain ZEVM gateway |

Note: GatewayCrossChain does NOT have globalNonce (no _calcExternalId); externalId comes from message payload.

---

## Cross-Contract Observations

1. EddyTreasurySafe is PRIVATE in both GatewayCrossChain and GatewayTransferNative — no public getter
2. All three contracts have immutable hardcoded ZetaChain addresses (UniswapRouter, UniswapFactory, WZETA) — cannot be updated without upgrade
3. feePercent has NO upper bound check in setter — can be set to any value including values > 1000 (>100%)
4. gasLimit has NO upper/lower bound check in setter
5. slippage has NO upper bound check in setter
