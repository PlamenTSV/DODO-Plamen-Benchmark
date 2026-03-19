# Attack Surface Discovery

## External Dependencies

### 1. ZetaChain GatewayZEVM (GatewayCrossChain, GatewayTransferNative)
- **Identity**: ZetaChain core protocol contract — mediates cross-chain messaging
- **Interaction Points**:
  - `gateway.withdrawAndCall(contractAddress, outputAmount, targetZRC20, message, callOptions, revertOptions)` — sends tokens + message to destination chain
  - `gateway.withdraw(sender, amount, outputToken, revertOptions)` — sends tokens (no message) to destination
  - Inbound: `onCall(context, zrc20, amount, message)` — called by gateway when cross-chain message arrives
  - Inbound: `onRevert(context)` — called by gateway when cross-chain operation reverts
  - Inbound: `onAbort(abortContext)` — called by gateway when cross-chain operation is aborted
- **Token Nature**: ZRC20 tokens (ZetaChain representations of cross-chain assets)
- **Return Values**: No meaningful return values for withdraw/withdrawAndCall; onCall receives tokens via parameters
- **Side Effects**: Approves gateway for ZRC20 spending; transfers tokens cross-chain
- **State Coupling**: `gasLimit` parameter affects gas fee calculations; gateway address is admin-configurable
- **[ELEVATE:CROSS_CHAIN]**: Gateway is the single trust anchor for all cross-chain operations. Compromised gateway = total fund loss.

### 2. ZetaChain GatewayEVM (GatewaySend)
- **Identity**: ZetaChain EVM-side gateway contract
- **Interaction Points**:
  - `gateway.depositAndCall{value: amount}(targetContract, message, revertOptions)` — deposits ETH + message for cross-chain
  - `gateway.depositAndCall(targetContract, amount, asset, message, revertOptions)` — deposits ERC20 + message for cross-chain
  - Inbound: `onCall(context, message)` — called by gateway when cross-chain message arrives on this EVM chain
  - Inbound: `onRevert(context)` — called by gateway on revert
- **Token Nature**: ERC20 tokens and native ETH
- **Return Values**: `onCall` returns `bytes4`
- **Side Effects**: Approves gateway for ERC20 spending
- **State Coupling**: `gasLimit` for revert options
- **[ELEVATE:CROSS_CHAIN]**: Same trust anchor concerns as GatewayZEVM

### 3. DODO Route Proxy (DODORouteProxy)
- **Identity**: DODO DEX aggregator — external swap routing
- **Interaction Points**:
  - `IDODORouteProxy(DODORouteProxy).mixSwap(fromToken, toToken, fromTokenAmount, expReturnAmount, minReturnAmount, mixAdapters, mixPairs, assetTo, directions, moreInfo, feeData, deadline)` — executes multi-hop swap
- **Token Nature**: Input/output tokens (ERC20 or ETH)
- **Return Values**: `uint256` — actual output amount received
- **Side Effects**: Token transfers from contract to router (via approve); output tokens sent to contract or `assetTo`
- **State Coupling**: `DODORouteProxy` and `DODOApprove` addresses are admin-configurable
- **[ELEVATE:EXTERNAL_SWAP]**: ALL swap parameters (adapters, pairs, assetTo, directions, moreInfo) come from decoded cross-chain message — user/attacker controlled. The contract trusts DODO to return correct amounts but provides user-controlled `minReturnAmount`.

### 4. DODO Approve Contract (DODOApprove)
- **Identity**: DODO's token approval proxy
- **Interaction Points**:
  - `IZRC20(token).approve(DODOApprove, amount)` — approves DODOApprove to pull tokens for swaps
- **Token Nature**: ZRC20/ERC20
- **Side Effects**: Sets unlimited approval per swap call (amount parameter = swap amount, but repeated approvals)
- **[ELEVATE:APPROVAL]**: Approval is set to exact amount per transaction but address is admin-configurable; malicious DODOApprove could drain approved tokens

### 5. Uniswap V2 Router (UniswapRouter — hardcoded 0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe)
- **Identity**: Uniswap V2 Router on ZetaChain — used for gas token swaps
- **Interaction Points**:
  - `IUniswapV2Router01(UniswapRouter).swapTokensForExactTokens(gasFee, amountInMax, path, address(this), deadline)` — swaps target token for gas token needed for cross-chain withdrawal
- **Token Nature**: ZRC20 tokens
- **Return Values**: `uint[] memory amounts` — actual swap amounts
- **Side Effects**: Approves UniswapRouter for token spending; swaps tokens via AMM
- **State Coupling**: `slippage` parameter (admin-configurable) affects `amountInMax` calculation
- **[ELEVATE:SLIPPAGE]**: Slippage tolerance is a global parameter, not per-transaction. Can be manipulated via sandwich attacks if set too high.

### 6. Uniswap V2 Factory (UniswapFactory — hardcoded 0x9fd96203f7b22bCF72d9DCb40ff98302376cE09c)
- **Identity**: Uniswap V2 Factory on ZetaChain — used for pair existence checks
- **Interaction Points**:
  - Read-only: `_existsPairPool()` checks pair balances; `UniswapV2Library.getAmountsIn()` reads reserves
- **Token Nature**: N/A (read-only)
- **Side Effects**: None
- **State Coupling**: Init code hash hardcoded (Uniswap V2 standard)

### 7. ZRC20 Token Contracts (IZRC20)
- **Identity**: ZetaChain's wrapped representations of cross-chain tokens
- **Interaction Points**:
  - `IZRC20(token).approve(spender, amount)` — standard approval
  - `IZRC20(token).balanceOf(address)` — balance queries
  - `IZRC20(token).transferFrom(sender, recipient, amount)` — pull transfers
  - `IZRC20(token).withdrawGasFee()` — returns (gasZRC20, gasFee) for cross-chain withdrawal
  - `IZRC20(token).withdrawGasFeeWithGasLimit(gasLimit)` — same but with custom gas limit
- **Token Nature**: ZRC20 (ZetaChain standard, not vanilla ERC20)
- **Return Values**: Gas fee queries return tuple of (address gasZRC20, uint256 gasFee)
- **[ELEVATE:GAS_FEE]**: Gas fees are dynamic and queried at execution time. Gas fee spikes between message arrival and execution could cause reverts or insufficient output.

### 8. WZETA (WETH9 on ZetaChain — hardcoded 0x5F0b1a82749cb4E2278EC87F8BF6B618dC71a8bf)
- **Identity**: Wrapped ZETA token (only in GatewayTransferNative)
- **Interaction Points**:
  - `IWETH9(WZETA).withdraw(outputAmount)` — unwraps WZETA to native ZETA
- **Token Nature**: WETH9 equivalent on ZetaChain
- **Side Effects**: Sends native ZETA to the contract (which then forwards to receiver)

## Token Flow Matrix

### Flow 1: EVM → ZetaChain → External (GatewaySend → GatewayCrossChain)
```
User ERC20/ETH
  → GatewaySend (receives input, swaps via DODO if needed)
  → GatewayEVM.depositAndCall (deposits to ZetaChain)
  → GatewayCrossChain.onCall (receives ZRC20 on ZetaChain)
  → Platform fee deducted (_handleFeeTransfer → EddyTreasurySafe)
  → DODO swap (if needed, via _doMixSwap)
  → Gas fee handling:
    - If targetZRC20 == gasZRC20: deduct gas from output
    - If targetZRC20 != gasZRC20: swap via Uniswap V2 for gas tokens
  → gateway.withdrawAndCall or gateway.withdraw (to destination)
  → Destination chain receives tokens
```

### Flow 2: External → ZetaChain → EVM (GatewayCrossChain → GatewaySend)
```
External chain deposit
  → ZetaChain Gateway → GatewayCrossChain.onCall
  → Fee + Swap + Gas handling (same as above)
  → gateway.withdrawAndCall → GatewaySend.onCall
  → DODO swap on destination EVM chain
  → Transfer to recipient
```

### Flow 3: External → ZetaChain native (GatewayTransferNative.onCall)
```
External chain deposit
  → ZetaChain Gateway → GatewayTransferNative.onCall
  → Fee deducted
  → If same token: direct transfer
  → If different: DODO swap
  → If WZETA target: unwrap to native ZETA
  → Transfer to recipient on ZetaChain
```

### Flow 4: ZetaChain → External (GatewayTransferNative.withdrawToNativeChain)
```
User on ZetaChain
  → GatewayTransferNative.withdrawToNativeChain (pulls ZRC20 or uses ETH)
  → Fee + Swap + Gas handling
  → gateway.withdrawAndCall or gateway.withdraw (to destination)
```

### Flow 5: Revert/Refund
```
Gateway detects revert
  → onRevert() called
  → If revertMessage is 52 bytes (externalId + EVM address): direct transfer back
  → If revertMessage is longer (non-EVM): store in refundInfos mapping
  → User/bot calls claimRefund(externalId) to retrieve stored refund
```

## Entry Points Summary (External Functions)

| Contract | Function | Access | User-Facing | Gateway-Called |
|----------|----------|--------|-------------|----------------|
| GatewayCrossChain | onCall | onlyGateway | No | Yes |
| GatewayCrossChain | onRevert | onlyGateway | No | Yes |
| GatewayCrossChain | onAbort | onlyGateway | No | Yes |
| GatewayCrossChain | claimRefund | Anyone | Yes | No |
| GatewayCrossChain | superWithdraw | onlyOwner | No | No |
| GatewayCrossChain | setters (7 functions) | onlyOwner | No | No |
| GatewaySend | depositAndCall (2 overloads) | Anyone (payable) | Yes | No |
| GatewaySend | onCall | onlyGateway | No | Yes |
| GatewaySend | onRevert | onlyGateway | No | Yes |
| GatewaySend | setters (4 functions) | onlyOwner | No | No |
| GatewayTransferNative | onCall | onlyGateway | No | Yes |
| GatewayTransferNative | onRevert | onlyGateway | No | Yes |
| GatewayTransferNative | onAbort | onlyGateway | No | Yes |
| GatewayTransferNative | claimRefund | Anyone | Yes | No |
| GatewayTransferNative | withdrawToNativeChain | Anyone (payable) | Yes | No |
| GatewayTransferNative | withdraw | Anyone (PUBLIC!) | Yes | No |
| GatewayTransferNative | superWithdraw | onlyOwner | No | No |
| GatewayTransferNative | setters (8 functions) | onlyOwner | No | No |

## Critical Attack Surface Signals

### [ELEVATE:ACCESS_CONTROL] GatewayTransferNative.withdraw() is PUBLIC
- `withdraw()` at line 291 in GatewayTransferNative.sol is declared `public` with NO access control
- In GatewayCrossChain.sol, the equivalent function is `internal` (line 277)
- This allows ANYONE to call `gateway.withdraw()` through this contract, potentially draining ZRC20 tokens held by the contract
- **CRITICAL**: This function calls `gateway.withdraw(sender, amount, outputToken, revertOptions)` where `sender` is a bytes parameter — an attacker could withdraw tokens from the contract to any address

### [ELEVATE:CROSS_CHAIN_MSG] All swap parameters from decoded cross-chain messages
- MixSwapParams (adapters, pairs, assetTo, directions, moreInfo) are all attacker-controlled via the cross-chain message
- The `assetTo` array in the DODO swap determines where intermediate/final tokens are sent
- If a malicious message is crafted, DODO could route tokens to an attacker-controlled address

### [ELEVATE:REFUND] claimRefund access control weakness
- claimRefund checks `bots[msg.sender] || msg.sender == receiver`
- For non-20-byte walletAddress (BTC/SOL addresses), `receiver = msg.sender` — anyone can claim as `msg.sender == receiver` is trivially true when receiver defaults to msg.sender
- The `walletAddress.length == 20` check determines whether to decode the EVM address or use msg.sender as receiver

### [ELEVATE:FEE_CALC] Fee calculation with no upper bound
- `feePercent` has no maximum — owner can set to 1000 (100%) or above, extracting all user funds
- Fee is `(amount * feePercent) / 1000` — division by 1000 (not basis points as documented)

### [ELEVATE:APPROVAL] Infinite approval risk via admin-configurable addresses
- DODORouteProxy and DODOApprove are admin-configurable with no validation
- If set to malicious addresses, approved tokens can be drained

### [ELEVATE:NONCE] externalId collision possibility
- `_calcExternalId` uses `keccak256(abi.encodePacked(address(this), sender, globalNonce, block.timestamp))`
- Same sender in same block with same nonce → same externalId (nonce increments per call, but block.timestamp same within block — however this is fine since globalNonce is different)
- Actually: globalNonce++ happens before _calcExternalId, so this should be unique. But in GatewayCrossChain, externalId comes from the cross-chain message itself — no uniqueness enforcement.

### [ELEVATE:REVERT_PARSING] Revert message parsing assumptions
- onRevert checks `context.revertMessage.length == 52` to distinguish EVM (20-byte address) from non-EVM (variable-length)
- If an attacker can cause a revert with exactly 52 bytes where the last 20 bytes are their address, they intercept the refund
- The externalId is in the first 32 bytes, the wallet address in the remaining bytes — the receiver in the revert is reconstructed from the stored revertMessage

### [ELEVATE:GAS_FEE_DYNAMIC] Dynamic gas fees can cause failures
- `withdrawGasFee()` and `withdrawGasFeeWithGasLimit()` return dynamic fees
- If gas fee increases between message submission and execution, the operation may revert or leave insufficient output
- `gasFee >= outputAmount` check reverts, but near-boundary cases give users near-zero output
