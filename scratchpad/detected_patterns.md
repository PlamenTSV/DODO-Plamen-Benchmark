# Detected Patterns

## Pattern Detection Results

### TEMPORAL: DETECTED
- **Locations**:
  - GatewayCrossChain.sol:325 — `block.timestamp + MAX_DEADLINE` (Uniswap swap deadline)
  - GatewayTransferNative.sol:177 — `block.timestamp` in `_calcExternalId` (nonce generation)
  - GatewayTransferNative.sol:329 — `block.timestamp + MAX_DEADLINE` (Uniswap swap deadline)
  - GatewaySend.sol:161 — `block.timestamp` in `_calcExternalId` (nonce generation)
- **Analysis**: block.timestamp used in deadline calculations (MAX_DEADLINE=200 seconds) and external ID generation. On ZetaChain, block.timestamp behavior may differ from Ethereum mainnet. Deadline of 200 blocks/seconds may be too generous, allowing sandwich attacks.
- **Flag**: `TEMPORAL = true`

### ORACLE: NOT DETECTED
- No oracle integrations found.
- **Flag**: `ORACLE = false`

### FLASH_LOAN: NOT DETECTED
- No flash loan integration found in protocol code.
- **Flag**: `FLASH_LOAN = false`

### FLASH_LOAN_EXTERNAL: NOT DETECTED
- No external flash loan interactions. However, DODO route proxy and Uniswap V2 pools are used — balanceOf-based pair existence checks (`_existsPairPool`) are potentially manipulable via flash loans.
- **Flag**: `FLASH_LOAN_EXTERNAL = false` (borderline — elevate to depth analysis)

### ERC4626: NOT DETECTED
- No vault/share token patterns.
- **Flag**: `ERC4626 = false`

### BALANCE_DEPENDENT: DETECTED
- **Locations**:
  - GatewayCrossChain.sol:166 — `IZRC20(token).balanceOf(address(this))` in superWithdraw
  - GatewayCrossChain.sol:218-219 — `IZRC20(zrc20A).balanceOf(uniswapPool)` in _existsPairPool
  - GatewayCrossChain.sol:328 — `IZRC20(gasZRC20).balanceOf(address(this)) >= gasFee` post-swap check
  - GatewayTransferNative.sol:171 — `IZRC20(token).balanceOf(address(this))` in superWithdraw
  - GatewayTransferNative.sol:227-228 — `IZRC20(zrc20A).balanceOf(uniswapPool)` in _existsPairPool
  - GatewayTransferNative.sol:332 — `IZRC20(gasZRC20).balanceOf(address(this)) >= gasFee` post-swap check
- **Analysis**: `_existsPairPool` uses raw `balanceOf` to check if a pool has liquidity — manipulable by sending tokens directly to the pair address. This could force path routing through WZETA intermediate (3-hop path) instead of direct pair (2-hop), affecting swap amounts.
- **Flag**: `BALANCE_DEPENDENT = true`

### CROSS_CHAIN: DETECTED (STRONG)
- **Locations**: All three core contracts are cross-chain messaging contracts.
  - GatewayCrossChain: onCall, onRevert, onAbort, withdrawAndCall, withdraw
  - GatewaySend: depositAndCall (2 overloads), onCall, onRevert
  - GatewayTransferNative: onCall, onRevert, onAbort, withdrawAndCall, withdraw, withdrawToNativeChain
- **Analysis**: This IS a cross-chain protocol. ZetaChain acts as the hub. Messages flow EVM→ZetaChain→EVM/BTC/SOL. Message encoding/decoding is critical path.
- **Flag**: `CROSS_CHAIN = true`

### CROSS_CHAIN_MSG: DETECTED (STRONG)
- **Locations**:
  - GatewayCrossChain.sol: gateway.withdrawAndCall (L252), gateway.withdraw (L283), onCall (L442)
  - GatewaySend.sol: gateway.depositAndCall (L170, L186), onCall (L341)
  - GatewayTransferNative.sol: gateway.withdrawAndCall (L261), gateway.withdraw (L292), onCall (L357)
- **Analysis**: All cross-chain messages use ZetaChain's GatewayZEVM/GatewayEVM. Message integrity depends on correct encoding/decoding in SwapDataHelperLib. RevertOptions include revertMessage for refund routing.
- **Flag**: `CROSS_CHAIN_MSG = true`

### SEMI_TRUSTED_ROLE: DETECTED
- **Roles identified**:
  - **Owner** (onlyOwner): Can set DODORouteProxy, DODOApprove, gateway, feePercent, slippage, gasLimit, EddyTreasurySafe, bots. Can superWithdraw any token. Can upgrade (UUPS). Full trust required.
  - **Bots** (bots mapping): Can claim refunds on behalf of users. Semi-trusted — can call claimRefund for any externalId but tokens go to the stored walletAddress, not the bot.
  - **Gateway** (onlyGateway): ZetaChain infrastructure. Trusted to deliver correct cross-chain messages. Single point of trust.
- **Flag**: `SEMI_TRUSTED_ROLE = true`

### MIGRATION / UPGRADEABLE: DETECTED
- **Locations**: All three contracts use UUPS upgradeable pattern (UUPSUpgradeable + Initializable)
  - `_authorizeUpgrade(address newImplementation) internal override onlyOwner {}` — empty body, only onlyOwner check
  - `_disableInitializers()` in constructors (correct pattern)
- **Flag**: `MIGRATION = true` (upgradeability)

### STORAGE_LAYOUT: DETECTED
- All three contracts are UUPS upgradeable — storage layout safety is critical
- Assembly usage in libraries: SwapDataHelperLib, AccountEncoder, BytesHelperLib (read-only assembly, not storage-related)
- **Flag**: `STORAGE_LAYOUT = true`

### SHARE_ALLOCATION: NOT DETECTED
- No share/receipt token mechanisms.
- **Flag**: `SHARE_ALLOCATION = false`

### MONETARY_PARAMETER: DETECTED
- **Parameters**:
  - `feePercent` — platform fee percentage (basis: 1000, so 5 = 0.5%)
  - `slippage` — slippage tolerance for Uniswap gas swaps (basis: 1000)
  - `gasLimit` — gas limit for cross-chain operations
- **Flag**: `MONETARY_PARAMETER = true`

### HAS_SIGNATURES: NOT DETECTED
- No signature verification (ecrecover, ECDSA, permit, EIP-712)
- **Flag**: `HAS_SIGNATURES = false`

### OUTCOME_CALLBACK: NOT DETECTED
- **Flag**: `OUTCOME_CALLBACK = false`

### OUTCOME_CALLBACK_LOW_LEVEL: NOT DETECTED
- **Flag**: `OUTCOME_CALLBACK_LOW_LEVEL = false`

### RANDOMNESS: NOT DETECTED
- **Flag**: `RANDOMNESS = false`

### MISSING_EVENT: DETECTED
- Setters without events:
  - GatewayCrossChain.setBot (L157-159): no event
  - GatewayCrossChain.setOwner (L128-130): relies on OwnableUpgradeable event
  - GatewaySend.setGasLimit (L96-98): no event
  - GatewaySend.setOwner (L82-84): relies on OwnableUpgradeable event
  - GatewayTransferNative.setBot (L162-164): no event
  - GatewayTransferNative.setGasLimit (L148-150): no event
  - GatewayTransferNative.setOwner (L129-131): relies on OwnableUpgradeable event
- GatewaySend: missing DODOApproveUpdated event (no setDODOApprove function, but DODOApprove is set in initialize without event)
- **Flag**: `MISSING_EVENT = true`

### HAS_DOCS: NOT DETECTED
- No specification documents found in scope.
- **Flag**: `HAS_DOCS = false`

### HAS_MULTI_CONTRACT: DETECTED
- 3 in-scope contracts sharing parameters and formulas:
  - GatewayCrossChain and GatewayTransferNative share feePercent, slippage, gasLimit with identical formulas
  - GatewaySend shares gasLimit with similar usage
  - Fee formula: `(amount * feePercent) / 1000` — identical across GatewayCrossChain and GatewayTransferNative
  - Slippage formula: `(slippage * amountsQuote[0]) / 1000` — identical across both
- **Flag**: `HAS_MULTI_CONTRACT = true`

## Pattern Summary Table

| Pattern | Detected | Confidence | Impact |
|---------|----------|-----------|--------|
| TEMPORAL | Yes | HIGH | Deadline and nonce generation use block.timestamp |
| ORACLE | No | HIGH | No oracle dependencies |
| FLASH_LOAN | No | HIGH | No flash loan integration |
| FLASH_LOAN_EXTERNAL | No | MEDIUM | balanceOf-based pool check is borderline |
| ERC4626 | No | HIGH | No vault patterns |
| BALANCE_DEPENDENT | Yes | HIGH | Pool existence check uses raw balanceOf |
| CROSS_CHAIN | Yes | HIGH | Core protocol is cross-chain |
| CROSS_CHAIN_MSG | Yes | HIGH | ZetaChain gateway messaging |
| SEMI_TRUSTED_ROLE | Yes | HIGH | Owner, bots, gateway roles |
| MIGRATION | Yes | HIGH | UUPS upgradeable |
| STORAGE_LAYOUT | Yes | HIGH | UUPS requires storage layout safety |
| SHARE_ALLOCATION | No | HIGH | No share tokens |
| MONETARY_PARAMETER | Yes | HIGH | Fee, slippage, gasLimit |
| HAS_SIGNATURES | No | HIGH | No signature verification |
| MISSING_EVENT | Yes | HIGH | Several setters without events |
| HAS_MULTI_CONTRACT | Yes | HIGH | 3 contracts sharing formulas |
| HAS_DOCS | No | HIGH | No specification docs |
