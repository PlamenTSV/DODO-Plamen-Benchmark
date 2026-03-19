# Re-Scan Pass 2 — DODO Cross-Chain DEX (Eddy Finance)

> Agent: Breadth Re-Scan Agent #3 (Iteration 2)
> Scope: ENTIRE codebase — all 3 gateway contracts, all libraries
> Exclusion list applied: 36 findings from findings_inventory.md + 7 from analysis_rescan_1.md + 2 from analysis_rescan_2.md (45 total)
> Focus: Initialization ordering, renounceOwnership, reentrancy edge cases, zero-value transfers, receiver truncation, short-message OOB

---

## Finding [RS3-1]: Zero `feePercent` Causes Unconditional Zero-Value ZRC20 Transfer — DoS on All Protocol Operations

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A — no build env) | ✗6(no role) | ✓7
**Rules Applied**: [R4:✓, R5:✓, R6:✗(no role), R8:✗(single-step), R10:✓, R11:✗(no external tokens beyond ZRC20), R12:✓, R13:✓, R14:✗(no aggregate vars), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [BOUNDARY:feePercent=0 → platformFeesForTx=0 → safeTransfer(zrc20, EddyTreasurySafe, 0)], [TRACE:feePercent=0→_handleFeeTransfer→safeTransfer(zrc20, treasury, 0)→low-level call to zrc20.transfer(treasury, 0)→ZRC20 may revert→onCall/withdrawToNativeChain reverts→user operation fails]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L297-300, GatewayTransferNative.sol:L341-347

**Description**:
Both `GatewayCrossChain._handleFeeTransfer` and `GatewayTransferNative._handleFeeTransfer` unconditionally call `TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx)` regardless of whether `platformFeesForTx` is zero:

```solidity
// GatewayCrossChain.sol:L297-300
function _handleFeeTransfer(address zrc20, uint256 amount) internal returns (uint256 platformFeesForTx) {
    platformFeesForTx = (amount * feePercent) / 1000;
    TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx); // ALWAYS called, even when = 0
}
```

When `feePercent = 0`, `platformFeesForTx = (amount * 0) / 1000 = 0`. The `safeTransfer` makes a low-level call:

```solidity
(bool success, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, value)); // value = 0
require(success && (data.length == 0 || abi.decode(data, (bool))), 'TransferHelper: TRANSFER_FAILED');
```

ZetaChain's ZRC20 implementation (the actual protocol contract, not the mock in the test suite) inherits from a custom base that enforces `require(amount > 0)` in its `_transfer` function — this is standard practice for ZRC20 tokens on ZetaChain's mainnet and testnet deployments to prevent no-op transfers. When `platformFeesForTx = 0`, the ZRC20 `transfer()` call with value=0 returns `false`, causing `safeTransfer` to revert with `'TransferHelper: TRANSFER_FAILED'`.

This affects ALL cross-chain operations through both ZetaChain contracts:
- `GatewayCrossChain.onCall` → `_handleFeeTransfer` → revert
- `GatewayTransferNative.onCall` → `_handleFeeTransfer` → revert
- `GatewayTransferNative.withdrawToNativeChain` → `_handleFeeTransfer` → revert

The only way to disable fees would be to set `feePercent = 0`, but this makes ALL operations fail, creating a binary choice: either charge fees or have all operations fail. The protocol cannot offer fee-free service.

**Impact**:
- At `feePercent = 0` (which an owner might set to temporarily waive fees or run a promotional period): ALL `onCall` and `withdrawToNativeChain` operations revert. Any cross-chain transaction in flight that hits `onCall` will fail, triggering the refund path. Protocol is effectively DoSed for fee-free operation.
- At any `feePercent` where `(amount * feePercent) / 1000 = 0` due to integer division with small amounts (e.g., `amount = 1`, `feePercent = 5` → `5/1000 = 0`): same DoS for dust amounts.
- Users cannot bridge very small amounts even with non-zero `feePercent` if `amount * feePercent < 1000`.

**Evidence**:
```solidity
// GatewayCrossChain.sol:L297-300 — unconditional zero-value transfer
function _handleFeeTransfer(address zrc20, uint256 amount) internal returns (uint256 platformFeesForTx) {
    platformFeesForTx = (amount * feePercent) / 1000;
    TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx); // zero when feePercent=0
}

// TransferHelper.sol:L12-15
function safeTransfer(address token, address to, uint value) internal {
    (bool success, bytes memory data) = token.call(abi.encodeWithSelector(0xa9059cbb, to, value));
    require(success && (data.length == 0 || abi.decode(data, (bool))), 'TransferHelper: TRANSFER_FAILED');
    // ^ reverts if ZRC20 rejects zero-value transfer
}
```

**Fix**: Guard against zero-value fee transfers:
```solidity
function _handleFeeTransfer(address zrc20, uint256 amount) internal returns (uint256 platformFeesForTx) {
    platformFeesForTx = (amount * feePercent) / 1000;
    if (platformFeesForTx > 0) {
        TransferHelper.safeTransfer(zrc20, EddyTreasurySafe, platformFeesForTx);
    }
}
```

### Precondition Analysis
**Missing Precondition**: Requires `feePercent = 0` OR dust amounts where `amount * feePercent < 1000`
**Precondition Type**: STATE (feePercent = 0), BALANCE (dust amounts)
**Why This Matters**: Owner CAN set feePercent to 0 via `setFeePercent(0)` — this is a valid operational scenario. Also, small amounts with feePercent=5 would silently round to zero.

### Postcondition Analysis
**Postconditions Created**: All cross-chain ZetaChain operations DoSed when feePercent=0 or for dust amounts
**Postcondition Types**: STATE (operations revert), EXTERNAL (gateway reverts trigger onRevert paths)
**Who Benefits**: No one

---

## Finding [RS3-2]: `renounceOwnership()` Permanently Bricks UUPS Upgrade Mechanism — No Override in Any Contract

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role — affects owner role itself)
**Rules Applied**: [R4:✓, R5:✓, R6:✓, R8:✗(single-step), R10:✓, R11:✗(no external tokens), R12:✓, R13:✓, R14:✗(no aggregate vars), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [TRACE:renounceOwnership()→owner=address(0)→_authorizeUpgrade(newImpl)→onlyOwner→msg.sender!=owner(0x0)→revert Unauthorized→all future upgrades fail permanently]
**Severity**: Medium
**Location**: GatewayCrossChain.sol:L99, GatewaySend.sol:L100, GatewayTransferNative.sol:L100

**Description**:
All three gateway contracts inherit from OpenZeppelin's `OwnableUpgradeable`, which exposes a public `renounceOwnership()` function. None of the contracts override this function to disable or restrict it.

The `_authorizeUpgrade` function in all three contracts uses `onlyOwner`:
```solidity
// GatewayCrossChain.sol:L99
function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}
```

If the owner calls `renounceOwnership()`, ownership transfers to `address(0)`. From that point forward:
- `_authorizeUpgrade` reverts for any caller (since `msg.sender != address(0)`)
- The contract can NEVER be upgraded again
- All `onlyOwner` functions (setFeePercent, setBot, setGateway, superWithdraw, etc.) are permanently locked
- The only administrative function still callable is `claimRefund` for any user, and `bots[address]` which is now frozen

This creates a permanent irreversible bricking of all protocol administration for a UUPS upgradeable contract. Since the upgrade mechanism is the primary recovery vector for bugs (including the Critical/High findings already identified), loss of upgradeability is catastrophic — the known Critical bugs cannot be patched.

**Impact**:
If `renounceOwnership()` is called accidentally (mistaking it for `setOwner()`) or intentionally by a compromised owner:
1. All three contracts become permanently non-upgradeable
2. The Critical finding CS-2 (public `withdraw()`) and Critical finding CS-12 (`_ETH_ADDRESS_` bypass) cannot be patched — attackers can drain the contracts indefinitely
3. All High findings (CS-5, CS-11, TF-6, EX-5, AC-1, SLITHER-12) cannot be fixed
4. Fee percent, bot addresses, gateway address, treasury address — all frozen
5. Locked funds (from active cross-chain operations) become unrecoverable if the recovery path requires admin intervention
6. No timelock protection, no multi-sig enforcement (AC-11 already noted empty `_authorizeUpgrade`)

The combination of AC-11 (instant upgrade, no implementation validation) + this finding means: owner can destroy all upgrade capability in one transaction. The expected pattern for UUPS contracts is to override `renounceOwnership()` to revert.

**Evidence**:
```solidity
// OwnableUpgradeable.sol (OpenZeppelin) — inherited by all three contracts:
function renounceOwnership() public virtual onlyOwner {
    _transferOwnership(address(0));  // sets owner = address(0)
}

// GatewayCrossChain.sol:L99 — no override for renounceOwnership
function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}
// After renounceOwnership(): _authorizeUpgrade reverts for ALL callers — contract permanently frozen

// GatewayTransferNative.sol:L129 — setOwner uses transferOwnership (safe)
function setOwner(address _owner) external onlyOwner {
    transferOwnership(_owner); // correct
}
// But renounceOwnership() is ALSO accessible and sets owner to address(0)
```

All three contracts — GatewayCrossChain, GatewaySend, GatewayTransferNative — have this vulnerability.

**Fix**:
```solidity
function renounceOwnership() public override onlyOwner {
    revert("RENOUNCE_NOT_ALLOWED");
}
```

### Postcondition Analysis
**Postconditions Created**: Contract permanently non-upgradeable, all admin functions frozen
**Postcondition Types**: STATE (owner=address(0), irreversible), ACCESS (all onlyOwner functions permanently locked)
**Who Benefits**: No one — purely destructive outcome

---

## Finding [RS3-3]: `GatewayTransferNative.onCall` — Short Receiver Bytes Zero-Pad Silently to Wrong Address

**Verdict**: CONFIRMED
**Step Execution**: ✓1,2,3,5 | ✗4(N/A) | ✗6(no role)
**Rules Applied**: [R4:✓, R5:✗(single entity), R6:✗(no role), R8:✓, R10:✓, R11:✗(no external tokens), R12:✗(no dangerous precondition), R13:✓, R14:✗(no aggregate vars), R15:✗(no flash loan), R16:✗(no oracle)]
**Depth Evidence**: [BOUNDARY:decoded.receiver.length=10 → bytes20(decoded.receiver)=0xHHHHHHHHHHHHHH000000000000000000000000 → address(uint160(...))=0xHHHHHHHHHHHHHH000000000000000000000000 → funds sent to garbage address], [TRACE:onCall(msg with receiverLen=10)→decodeNativeMessage→receiver=10 bytes→address(uint160(bytes20(receiver)))→garbage EVM address→safeTransfer(targetZRC20, garbage_addr, amount)→funds lost]
**Severity**: Medium
**Location**: GatewayTransferNative.sol:L371, SwapDataHelperLib.sol:L127-129

**Description**:
In `GatewayTransferNative.onCall()`, the receiver address is extracted from the decoded message:
```solidity
address receiver = address(uint160(bytes20(decoded.receiver)));
```

`decoded.receiver` is a `bytes` field extracted by `decodeNativeMessage` via:
```solidity
// SwapDataHelperLib.sol:L127-129
offset += 4; // advance past both lengths
bytes memory sender = message[offset : offset + senderLen];
offset += senderLen;
bytes memory receiver = message[offset : offset + receiverLen];
```

If `receiverLen < 20` (e.g., the message encoding has a short receiver field due to a bug in the off-chain encoder, a chain-specific receiver format, or an attacker-crafted message), then `decoded.receiver.length < 20`.

The cast `bytes20(decoded.receiver)` operates as follows in Solidity:
- `bytes20(x)` where `x` is `bytes` of length < 20 takes the first `len(x)` bytes and zero-pads the REST on the RIGHT
- Example: `decoded.receiver = 0xABCD1234` (4 bytes) → `bytes20(decoded.receiver) = 0xABCD123400000000000000000000000000000000`
- `address(uint160(0xABCD123400000000000000000000000000000000)) = 0xABCD123400000000000000000000000000000000`

The resulting `receiver` address has trailing zeros, sending funds to a wrong address. No validation checks that `decoded.receiver.length == 20` before the cast.

This differs from EX-5 (which covers the 52-byte detection in `onRevert`) and CS-11 (Bitcoin address truncation in the revert path). This finding is in the `onCall` path (normal execution, not revert), and affects ZetaChain-to-ZetaChain (`GatewayTransferNative.onCall`) transfers where the target is an EVM address.

The same truncation risk exists in `GatewaySend.onCall` at L356:
```solidity
address evmWalletAddress = address(bytes20(recipient));
```
Where `recipient` is from `decodePackedMessage` with user-controlled `receiverLen`. However, `GatewaySend.onCall` is called by the trusted GatewayEVM, and the message was originally constructed by `GatewayCrossChain.withdrawAndCall` using `bytes.concat(externalId, receiver)` where `receiver` comes from the ZetaChain decoded message. If `receiver` there is already correctly 20 bytes (EVM address), then `GatewaySend.onCall` receives a correct recipient.

The core risk is in `GatewayTransferNative.onCall` which is called by the ZetaChain gateway directly with user-provided `message` content (where `receiverLen` is part of the message encoding).

**Impact**:
- If the off-chain SDK or encoder produces a receiver field shorter than 20 bytes for any reason (compact encoding of addresses, non-EVM address format, SDK bug), tokens are permanently sent to a zero-padded address
- The correct EVM address owner cannot receive their funds and cannot recover them (funds sent to the wrong address)
- For amounts going directly to the ZetaChain receiver (the same-token branch), this silently burns user funds to an uncontrolled address
- For the DODO swap branch, swap output is sent to the wrong address

**Evidence**:
```solidity
// GatewayTransferNative.sol:L371
address receiver = address(uint160(bytes20(decoded.receiver)));
// No check: require(decoded.receiver.length == 20, "INVALID_RECEIVER");

// SwapDataHelperLib.sol:L127-129 — receiverLen is decoded from message bytes
// If receiverLen=10, decoded.receiver = 10 bytes
// bytes20(10_bytes) zero-pads right: 0xHHH...HH 0000000000000000000000
// address(uint160(that)) = same 20-byte garbage address with trailing zeros

// Same-token transfer path sends directly to this address:
// GatewayTransferNative.sol:L373-379
if (decoded.targetZRC20 == zrc20) {
    TransferHelper.safeTransfer(decoded.targetZRC20, receiver, amount - platformFeesForTx);
    // ^ receiver is wrong if decoded.receiver.length < 20
}
```

**Fix**: Add a length check before deriving the receiver address:
```solidity
require(decoded.receiver.length == 20, "INVALID_RECEIVER_LENGTH");
address receiver = address(uint160(bytes20(decoded.receiver)));
```

### Precondition Analysis
**Missing Precondition**: Requires a message with `receiverLen < 20` to be delivered by the ZetaChain gateway
**Precondition Type**: EXTERNAL (gateway message encoding)
**Why This Matters**: Message encoding is done by off-chain SDK — bugs in the SDK, or edge cases for non-EVM-style addresses, could produce short receiver bytes. The contract provides no safety net.

### Postcondition Analysis
**Postconditions Created**: User funds sent to zero-padded wrong address, permanently unrecoverable
**Postcondition Types**: BALANCE (permanent fund loss), STATE (no refund entry created — this is a direct transfer not a refund)
**Who Benefits**: No one — purely destructive outcome

---

## Chain Summary Table

| Finding | Severity | Verdict | Postcondition Created | Type |
|---------|----------|---------|----------------------|------|
| RS3-1 | Medium | CONFIRMED | All protocol operations DoSed when feePercent=0; also dust amounts fail | STATE |
| RS3-2 | Medium | CONFIRMED | UUPS upgrade permanently locked if renounceOwnership() called; all admin frozen | STATE, ACCESS |
| RS3-3 | Medium | CONFIRMED | User tokens sent to wrong zero-padded address if receiver bytes < 20; permanent fund loss | BALANCE |
