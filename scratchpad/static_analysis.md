# Static Analysis Results

## Tool Status
- Slither MCP (mcp__slither-analyzer): FAILED — project load error
- Farofino Slither: TIMEOUT / exit-code-1 on all three contracts
- Aderyn: not attempted
- Fallback: manual grep-based analysis

---

## SLITHER-1: Reentrancy Risk — GatewaySend.onCall()

**Location**: GatewaySend.sol:358-386
**Pattern**: State read → external call → state modification absent (but token transfer before state)

In onCall(), the function:
1. Calls IERC20(fromToken).transferFrom(msg.sender, this, amount) [msg.sender = gateway, trusted]
2. Calls IDODORouteProxy.mixSwap (external, arbitrary contract)
3. Then calls payable(evmWalletAddress).transfer(outputAmount) [2300 gas limit — safe]
4. OR calls IERC20(toToken).transfer(evmWalletAddress, outputAmount)

The gateway is trusted (onlyGateway), so reentrancy from msg.sender is blocked. However, DODORouteProxy is an external call to an admin-controlled contract with no reentrancy guard.

**Severity flag**: INFORMATIONAL (gateway trust assumption blocks primary vector)

---

## SLITHER-2: Return Value Ignored — GatewaySend.onCall() L359

**Location**: GatewaySend.sol:359
```
IERC20(fromToken).transferFrom(msg.sender, address(this), amount);
```
Return value of transferFrom is NOT checked. (Line 239 and 317 in depositAndCall DO check return value.)

This is inconsistent — in depositAndCall the return is checked with require(), in onCall it is not.

**Severity flag**: MEDIUM — unchecked return from transferFrom in gateway callback

---

## SLITHER-3: Return Value Ignored — GatewaySend.onCall() L372

**Location**: GatewaySend.sol:372
```
IERC20(toToken).transfer(evmWalletAddress, outputAmount);
```
Return value of transfer not checked — uses raw ERC20 transfer, not TransferHelper.safeTransfer.

**Severity flag**: LOW

---

## SLITHER-4: Public Withdraw Function — GatewayTransferNative.withdraw()

**Location**: GatewayTransferNative.sol:291
```
function withdraw(bytes32 externalId, bytes memory sender, address outputToken, uint256 amount) public {
    gateway.withdraw(sender, amount, outputToken, RevertOptions(...));
}
```
This function is `public` with NO access control. Any caller can invoke it to trigger a gateway.withdraw() call.

The contract must hold a sufficient IZRC20 balance AND have approved the gateway, which is a precondition. However, the absence of access control on a withdrawal function that calls gateway.withdraw() is a significant design concern.

**Severity flag**: HIGH — no access control on withdraw() triggers gateway withdrawal

---

## SLITHER-5: Unchecked Arithmetic — _swapAndSendERC20Tokens() L329/333

**Location**: GatewayCrossChain.sol:329, GatewayTransferNative.sol:333
```
require(targetAmount - amountInMax > 0, "INSUFFICIENT_AMOUNT_FOR_WITHDRAW");
```
This subtraction is UNchecked (Solidity 0.8+, but this is NOT inside an unchecked block here). However, if amountInMax > targetAmount, the require would revert on underflow before the check evaluates to 0 — actually Solidity 0.8 would panic on underflow here. The check is redundant as a safety check but the overflow is caught by the compiler.

More importantly: the comparison `targetAmount - amountInMax > 0` is equivalent to `targetAmount > amountInMax`, but uses subtraction unnecessarily.

**Severity flag**: INFORMATIONAL

---

## SLITHER-6: Dangerous Use of transfer() with Fixed Gas — GatewaySend.onCall()

**Location**: GatewaySend.sol:370
```
payable(evmWalletAddress).transfer(outputAmount);
```
Uses `.transfer()` which forwards only 2300 gas. If `evmWalletAddress` is a contract that needs more gas in its receive(), this will revert. This should use `call{value: outputAmount}("")`.

**Severity flag**: MEDIUM

---

## SLITHER-7: Weak externalId Collision Resistance — _calcExternalId()

**Location**: GatewaySend.sol:160-162, GatewayTransferNative.sol:176-178
```
keccak256(abi.encodePacked(address(this), sender, globalNonce, block.timestamp))
```
Uses block.timestamp — predictable, but combined with nonce should be sufficient for collision resistance. However, if two transactions from the same sender land in the same block, nonce differs so no collision. If block.timestamp is manipulable by validators, collision risk is minimal due to nonce.

More important: GatewayCrossChain uses externalId from the MESSAGE (sent by GatewaySend), not computed locally. No collision risk there.

**Severity flag**: INFORMATIONAL

---

## SLITHER-8: Missing Zero-Address Validation in Setters

**Location**: Multiple setters across all contracts

Functions that accept address parameters without zero-address validation:
- GatewaySend: setGateway(), setDODORouteProxy() — no zero check
- GatewayCrossChain: setGateway(), setDODORouteProxy(), setDODOApprove(), setEddyTreasurySafe() — no zero check
- GatewayTransferNative: setGateway(), setDODORouteProxy(), setDODOApprove(), setEddyTreasurySafe() — no zero check
- All initialize() functions — no zero checks on parameters

Setting gateway to address(0) would break onlyGateway permanently (it would check msg.sender == address(0) which is always false).
Setting EddyTreasurySafe to address(0) would send fees to the burn address silently.

**Severity flag**: LOW (owner is trusted, but defense-in-depth violation)

---

## SLITHER-9: feePercent Has No Upper Bound

**Location**: GatewayCrossChain.sol:142, GatewayTransferNative.sol:143
```
function setFeePercent(uint256 _feePercent) external onlyOwner {
    feePercent = _feePercent;
}
```
Platform fee is applied as `amount * feePercent / 1000`. If feePercent is set to 1000 or higher, users receive 0 or the tx reverts. No cap enforced.

**Severity flag**: MEDIUM (semi-trusted owner can drain all user funds via fee manipulation)

---

## SLITHER-10: RouteProxyCallFailed Error Never Used

**Location**: GatewaySend.sol:51, GatewayCrossChain.sol:47, GatewayTransferNative.sol:50
```
error RouteProxyCallFailed();
```
Defined in all three contracts but never emitted/reverted with. Dead code.

**Severity flag**: INFORMATIONAL

---

## SLITHER-11: Approve Race Condition Pattern (ERC20 double-spend)

**Location**: Multiple — GatewaySend.sol:184, GatewayCrossChain.sol:316/331/332/346/370/389, GatewayTransferNative.sol:320/335/336/434/458/477

Many `approve()` calls set a new allowance without first resetting to 0. Some ERC20 tokens (non-standard) have approve() race condition protection that rejects non-zero approve() if current allowance is non-zero. However, since these approvals are to trusted contracts (DODOApprove, gateway) and are consumed atomically in the same transaction, the practical risk is low.

**Severity flag**: INFORMATIONAL

---

## SLITHER-12: Assembly Free Pointer Not Updated — AccountEncoder.decompressAccounts()

**Location**: AccountEncoder.sol:19-53
```
mstore(0x40, freePtr)
```
The free memory pointer IS updated at line 51 (`mstore(0x40, freePtr)`). However, the assembly block allocates memory for the accounts array and struct data without using mload(0x40) properly at allocation time — it calculates `arrData` and `freePtr` relative to `accounts` which was set to mload(0x40). If other memory allocations occur between setting accounts and using the array, there could be memory corruption.

Deeper concern: pointer to Account struct is stored as `mstore(add(arrData, mul(i, 32)), acc)` — this stores the ABSOLUTE memory address of the struct, not a relative offset. This is non-standard ABI layout and may not work correctly with Solidity's memory model if the array is passed between functions.

**Severity flag**: HIGH — custom assembly memory management may produce incorrect Account[] results

---

## Summary Table

| ID | Location | Type | Severity |
|----|----------|------|---------|
| SLITHER-1 | GatewaySend:onCall | Reentrancy (mitigated) | Info |
| SLITHER-2 | GatewaySend:onCall:L359 | Unchecked transferFrom return | Medium |
| SLITHER-3 | GatewaySend:onCall:L372 | Unchecked transfer return | Low |
| SLITHER-4 | GatewayTransferNative:withdraw() | No access control on public withdraw | High |
| SLITHER-5 | CrossChain+Native:_swapAndSend | Redundant subtraction check | Info |
| SLITHER-6 | GatewaySend:onCall:L370 | transfer() fixed gas limit | Medium |
| SLITHER-7 | GatewaySend+Native:_calcExternalId | Timestamp in hash | Info |
| SLITHER-8 | All setters | Missing zero-address validation | Low |
| SLITHER-9 | CrossChain+Native:setFeePercent | Unbounded fee percent | Medium |
| SLITHER-10 | All contracts | Dead error RouteProxyCallFailed | Info |
| SLITHER-11 | Multiple | Approve without reset | Info |
| SLITHER-12 | AccountEncoder:decompressAccounts | Assembly memory corruption risk | High |
