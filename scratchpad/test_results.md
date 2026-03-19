# Test Results

## Command
`forge test -vv` (run from project root, PATH includes ~/.foundry/bin)

## Summary
| Result | Count |
|--------|-------|
| PASSED | 9     |
| FAILED | 4     |
| SKIPPED| 0     |
| TOTAL  | 13    |

## Passing Tests

### DODORouteProxyMock (contracts/mocks/DODORouteProxyMock.sol)
- [PASS] `test()` (gas: 209)

### TransferHelper.t.sol:TransferHelperTest
- [PASS] `testSafeApprove()` (gas: 36470)
- [PASS] `testSafeTransfer()` (gas: 42709)
- [PASS] `testSafeTransferETH()` (gas: 40658)
- [PASS] `testSafeTransferFrom()` (gas: 52383)

### SafeMath.t.sol:SafeMathTest
- [PASS] `testAdd()` (gas: 3242)
- [PASS] `testMul()` (gas: 3374)
- [PASS] `testMulByZero()` (gas: 3330)
- [PASS] `testSub()` (gas: 3330)

## Failing Tests

### Root Cause
All 4 failing suites fail in `setUp()` with:
`call to non-contract address 0x2ca7d64A7EFE2D62A725E2B35Cf7230D6677FfEe`

This is the hardcoded `UniswapRouter` constant (ZetaChain mainnet Uniswap V2 Router address). Tests attempt to call `addLiquidity()` on this address in the local Forge environment where no fork is active. The tests are designed for a ZetaChain fork environment.

### Failing Suites
| Suite | Error |
|-------|-------|
| test/BaseTest.t.sol:BaseTest | setUp() reverts — `call to non-contract 0x2ca7...` |
| test/GatewayCrossChain.t.sol:GatewayCrossChainTest | setUp() reverts |
| test/GatewaySend.t.sol:GatewaySendTest | setUp() reverts |
| test/GatewayTransferNative.t.sol:GatewayTransferNativeTest | setUp() reverts |

### Fix Requirement
Tests require `forge test --fork-url <ZETACHAIN_RPC_URL>` to run against ZetaChain mainnet state where UniswapRouter is deployed. No fork URL configured in foundry.toml.

## Interpretation
- Core library unit tests (SafeMath, TransferHelper) all pass — library code is functional.
- Contract integration tests cannot be verified without a ZetaChain fork.
- The setUp() failure is an infrastructure issue, NOT a bug in the contracts.
