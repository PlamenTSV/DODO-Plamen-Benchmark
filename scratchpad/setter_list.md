# Setter / Admin Functions

## GatewayCrossChain.sol

| Function | Line | Parameters | Access | Emits Event | Validation |
|----------|------|-----------|--------|-------------|------------|
| setOwner | 128 | address _owner | onlyOwner | OwnershipTransferred (via OZ) | OZ internal check |
| setDODORouteProxy | 132 | address _dodoRouteProxy | onlyOwner | DODORouteProxyUpdated | NONE — accepts address(0) |
| setDODOApprove | 137 | address _dodoApprove | onlyOwner | DODOApproveUpdated | NONE — accepts address(0) |
| setFeePercent | 142 | uint256 _feePercent | onlyOwner | FeePercentUpdated | NONE — accepts any uint256 |
| setGateway | 147 | address payable _gateway | onlyOwner | GatewayUpdated | NONE — accepts address(0) |
| setEddyTreasurySafe | 152 | address _EddyTreasurySafe | onlyOwner | EddyTreasurySafeUpdated | NONE — accepts address(0) |
| setBot | 157 | address bot, bool isAllowed | onlyOwner | **NO EVENT** | NONE |
| superWithdraw | 161 | address token, uint256 amount | onlyOwner | (no specific event) | Checks balance |
| _authorizeUpgrade | 99 | address newImplementation | onlyOwner | (UUPS internal) | NONE — no implementation validation |

## GatewaySend.sol

| Function | Line | Parameters | Access | Emits Event | Validation |
|----------|------|-----------|--------|-------------|------------|
| setOwner | 82 | address _owner | onlyOwner | OwnershipTransferred (via OZ) | OZ internal check |
| setDODORouteProxy | 86 | address _dodoRouteProxy | onlyOwner | DODORouteProxyUpdated | NONE — accepts address(0) |
| setGateway | 91 | address _gateway | onlyOwner | GatewayUpdated | NONE — accepts address(0) |
| setGasLimit | 96 | uint256 _gasLimit | onlyOwner | **NO EVENT** | NONE — accepts 0 |
| _authorizeUpgrade | 100 | address newImplementation | onlyOwner | (UUPS internal) | NONE — no implementation validation |

**NOTE**: GatewaySend has NO setDODOApprove function despite having DODOApprove state variable (set only in initialize). To change DODOApprove, an upgrade is required.

## GatewayTransferNative.sol

| Function | Line | Parameters | Access | Emits Event | Validation |
|----------|------|-----------|--------|-------------|------------|
| setOwner | 129 | address _owner | onlyOwner | OwnershipTransferred (via OZ) | OZ internal check |
| setDODORouteProxy | 133 | address _dodoRouteProxy | onlyOwner | DODORouteProxyUpdated | NONE — accepts address(0) |
| setDODOApprove | 138 | address _dodoApprove | onlyOwner | DODOApproveUpdated | NONE — accepts address(0) |
| setFeePercent | 143 | uint256 _feePercent | onlyOwner | FeePercentUpdated | NONE — accepts any uint256 |
| setGasLimit | 148 | uint256 _gasLimit | onlyOwner | **NO EVENT** | NONE — accepts 0 |
| setGateway | 152 | address payable _gateway | onlyOwner | GatewayUpdated | NONE — accepts address(0) |
| setEddyTreasurySafe | 157 | address _EddyTreasurySafe | onlyOwner | EddyTreasurySafeUpdated | NONE — accepts address(0) |
| setBot | 162 | address bot, bool isAllowed | onlyOwner | **NO EVENT** | NONE |
| superWithdraw | 166 | address token, uint256 amount | onlyOwner | (no specific event) | Checks balance |
| _authorizeUpgrade | 100 | address newImplementation | onlyOwner | (UUPS internal) | NONE — no implementation validation |

## Setter x Emit Cross-Reference

### Setters MISSING Events:
| Contract | Function | Line | Impact |
|----------|----------|------|--------|
| GatewayCrossChain | setBot | 157 | Cannot monitor bot additions/removals off-chain |
| GatewaySend | setGasLimit | 96 | Cannot monitor gas limit changes off-chain |
| GatewayTransferNative | setBot | 162 | Cannot monitor bot additions/removals off-chain |
| GatewayTransferNative | setGasLimit | 148 | Cannot monitor gas limit changes off-chain |

### Setters MISSING Input Validation:
| Contract | Function | Risk |
|----------|----------|------|
| ALL | setFeePercent | No maximum — can be set to 1000 (100%) or higher, taking all user funds |
| ALL | setGasLimit | No minimum/maximum — 0 could cause all cross-chain operations to fail |
| ALL | slippage (initialize only) | No maximum — can be set arbitrarily high, allowing sandwich attacks. No setter exists to change after init. |
| ALL | address setters | No zero-address check — DODORouteProxy, DODOApprove, gateway, EddyTreasurySafe can be set to address(0) |
| ALL | _authorizeUpgrade | Empty body — no implementation validation, no timelock |

### Initialize Parameters (set once, some without setter):
| Contract | Parameter | Has Setter? | Validation |
|----------|-----------|-------------|------------|
| GatewayCrossChain | slippage | NO | NONE in initialize |
| GatewaySend | DODOApprove | NO | NONE in initialize |
| GatewayTransferNative | slippage | NO | NONE in initialize |
