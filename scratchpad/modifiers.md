# Modifiers (grep fallback)

## GatewaySend.sol

### onlyGateway (L53-56)
```
modifier onlyGateway() {
    if (msg.sender != address(gateway)) revert Unauthorized();
    _;
}
```
Applied to: onCall(), onRevert()

### onlyOwner (inherited from OwnableUpgradeable)
Applied to: setOwner, setDODORouteProxy, setGateway, setGasLimit, _authorizeUpgrade

---

## GatewayCrossChain.sol

### onlyGateway (L89-92)
```
modifier onlyGateway() {
    if (msg.sender != address(gateway)) revert Unauthorized();
    _;
}
```
Applied to: onCall(), onRevert(), onAbort()

### onlyOwner (inherited from OwnableUpgradeable)
Applied to: setOwner, setDODORouteProxy, setDODOApprove, setFeePercent, setGateway, setEddyTreasurySafe, setBot, superWithdraw, _authorizeUpgrade

---

## GatewayTransferNative.sol

### onlyGateway (L90-93)
```
modifier onlyGateway() {
    if (msg.sender != address(gateway)) revert Unauthorized();
    _;
}
```
Applied to: onCall(), onRevert(), onAbort()

### onlyOwner (inherited from OwnableUpgradeable)
Applied to: setOwner, setDODORouteProxy, setDODOApprove, setFeePercent, setGasLimit, setGateway, setEddyTreasurySafe, setBot, superWithdraw, _authorizeUpgrade

---

## Access Control Summary

| Role | Capabilities |
|------|-------------|
| Owner | All setter functions, superWithdraw, upgrade authorization |
| Gateway | onCall, onRevert, onAbort |
| Bot | claimRefund on behalf of any address |
| User | depositAndCall (GatewaySend), withdrawToNativeChain (GatewayTransferNative), claimRefund (self only) |
| Anyone | withdraw() in GatewayTransferNative (public, NO access control) |

## Error Definitions
- Unauthorized() — caller is not gateway
- RouteProxyCallFailed() — defined but NOT used in any contract (dead error)
- NotEnoughToPayGasFee() — outputAmount <= gasFee
- IdenticalAddresses() — sortTokens with same address
- ZeroAddress() — sortTokens produces zero address token0
