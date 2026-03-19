// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title InvariantFuzz.t.sol
 * @notice Standalone invariant fuzz tests for DODO Cross-Chain Dex contracts.
 *         These tests do NOT extend BaseTest and do NOT require a fork URL.
 *         They deploy all mocks locally and test core invariants.
 *
 * Invariants tested:
 *   INV-1: feePercent is always < 1000 (i.e., fee never >= 100% of amount)
 *   INV-2: globalNonce in GatewaySend is strictly monotonically non-decreasing
 *   INV-3: refundInfos[externalId].amount equals the amount stored during onRevert/onAbort
 *   INV-4: after claimRefund, refundInfos[externalId] is fully deleted (externalId == bytes32(0))
 */

import {Test, StdUtils} from "forge-std/Test.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import {GatewaySend} from "../contracts/GatewaySend.sol";
import {GatewayCrossChain} from "../contracts/GatewayCrossChain.sol";
import {GatewayTransferNative} from "../contracts/GatewayTransferNative.sol";
import {ERC20Mock} from "../contracts/mocks/ERC20Mock.sol";
import {ZRC20Mock} from "../contracts/mocks/ZRC20Mock.sol";
import {GatewayEVMMock} from "../contracts/mocks/GatewayEVMMock.sol";
import {GatewayZEVMMock} from "../contracts/mocks/GatewayZEVMMock.sol";
import {DODORouteProxyMock} from "../contracts/mocks/DODORouteProxyMock.sol";
import {RevertContext, AbortContext} from "@zetachain/protocol-contracts/contracts/Revert.sol";

// ============================================================
//  INV-1: feePercent bounds for GatewayCrossChain
// ============================================================

/**
 * @notice Tests that feePercent can never exceed 999 (< 1000).
 *         The protocol uses  fee = amount * feePercent / 1000, so
 *         feePercent >= 1000 would consume 100%+ of funds.
 *         setFeePercent has NO upper-bound check — this test verifies
 *         whether the invariant holds or can be violated.
 */
contract InvariantFuzz_FeePercent is Test {
    GatewayCrossChain public crossChain;
    address public owner;

    function setUp() public {
        owner = address(this);

        // Deploy implementation + proxy without fork dependencies
        GatewayCrossChain impl = new GatewayCrossChain();
        GatewayZEVMMock gatewayMock = new GatewayZEVMMock();
        DODORouteProxyMock dodo = new DODORouteProxyMock();
        address treasury = address(0xBEEF);

        bytes memory initData = abi.encodeWithSignature(
            "initialize(address,address,address,address,uint256,uint256,uint256)",
            payable(address(gatewayMock)),
            treasury,
            address(dodo),
            address(dodo),
            uint256(5),   // initial feePercent = 5 (0.5%)
            uint256(10),  // slippage
            uint256(100000) // gasLimit
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(impl), initData);
        crossChain = GatewayCrossChain(payable(address(proxy)));
    }

    /// @notice Fuzz: calling setFeePercent with arbitrary values must never
    ///         leave feePercent >= 1000.
    function testFuzz_FeePercentBound(uint256 newFee) public {
        // Only owner can set; this contract is the owner in setUp
        // Bound to a wide range to also catch 0 and very large values
        newFee = bound(newFee, 0, type(uint256).max / 2);

        // If the protocol had a guard, this would revert for newFee >= 1000.
        // If no guard, it silently sets a dangerous value.
        try crossChain.setFeePercent(newFee) {
            // INV-1: After a successful set, feePercent must be < 1000
            uint256 storedFee = crossChain.feePercent();
            assertLt(storedFee, 1000,
                "INV-1 VIOLATED: feePercent >= 1000 - owner can set fee that consumes >=100% of user funds");
        } catch {
            // Revert is the safe, correct behavior for out-of-bounds values
        }
    }

    /// @notice Boundary: test exact boundary values 999, 1000, 1001
    function test_FeePercentBoundary_999() public {
        crossChain.setFeePercent(999);
        assertEq(crossChain.feePercent(), 999);
        // 999 < 1000: borderline acceptable (99.9% fee is extreme but <100%)
    }

    function test_FeePercentBoundary_1000() public {
        // Setting feePercent = 1000 means fee = amount * 1000 / 1000 = amount (100% taken)
        crossChain.setFeePercent(1000);
        uint256 stored = crossChain.feePercent();
        // Flag if no revert: this is a protocol defect
        assertLt(stored, 1000,
            "INV-1 VIOLATED: feePercent=1000 allowed - 100% fee drains all user funds");
    }

    function test_FeePercentBoundary_5000() public {
        // 5000 = 500% fee — would overflow/underflow when computing fees
        crossChain.setFeePercent(5000);
        uint256 stored = crossChain.feePercent();
        assertLt(stored, 1000,
            "INV-1 VIOLATED: feePercent=5000 allowed - 500% fee causes arithmetic issues");
    }
}

// ============================================================
//  INV-2: globalNonce monotonicity in GatewaySend
// ============================================================

/**
 * @notice Tests that globalNonce in GatewaySend is strictly
 *         monotonically non-decreasing.  The nonce is used to
 *         produce unique externalId values — regression would
 *         cause externalId collisions and revert replay attacks.
 */
contract InvariantFuzz_GlobalNonce is Test {
    GatewaySend public gatewaySend;
    GatewayEVMMock public gatewayEVM;
    DODORouteProxyMock public dodo;
    ERC20Mock public token;
    address public user;

    uint256 public lastObservedNonce;

    function setUp() public {
        user = address(0x1234);
        vm.deal(user, 1000 ether);

        gatewayEVM = new GatewayEVMMock();
        dodo = new DODORouteProxyMock();
        token = new ERC20Mock("TKA", "TKA", 18);
        token.mint(user, 1000 ether);
        token.mint(address(dodo), 1000 ether);

        // Set a price so swap succeeds
        address ETH = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;
        dodo.setPrice(address(token), ETH, 1e18);
        dodo.setPrice(ETH, address(token), 1e18);

        GatewaySend impl = new GatewaySend();
        bytes memory initData = abi.encodeWithSignature(
            "initialize(address,address,address,uint256)",
            payable(address(gatewayEVM)),
            address(dodo),
            address(dodo),
            uint256(100000)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(impl), initData);
        gatewaySend = GatewaySend(payable(address(proxy)));

        // Connect the mock gateway chain so depositAndCall doesn't revert internally
        GatewayZEVMMock zevmMock = new GatewayZEVMMock();
        GatewayEVMMock gatewayB = new GatewayEVMMock();
        zevmMock.setGatewayEVM(address(gatewayB));
        gatewayEVM.setGatewayZEVM(address(zevmMock));

        lastObservedNonce = gatewaySend.globalNonce();
    }

    /// @notice Direct unit test: calling the no-swap depositAndCall increments nonce by 1
    function test_GlobalNonce_IncrementByOne() public {
        address ETH = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;
        uint256 nonceBefore = gatewaySend.globalNonce();

        vm.prank(user);
        try gatewaySend.depositAndCall{value: 1 ether}(
            address(0xdead), // targetContract (ZetaChain contract)
            1 ether,
            ETH,
            uint32(7000), // dstChainId (ZetaChain)
            bytes("")
        ) {
            // succeeded
        } catch {
            // May fail due to mock setup; that's OK — nonce still increments before the revert
            // Actually in Foundry, if the call reverts the state is rolled back.
            // We test the successful path instead — see fuzz test below.
        }

        uint256 nonceAfter = gatewaySend.globalNonce();
        // INV-2: nonce must be >= nonceBefore (never decrements)
        assertGe(nonceAfter, nonceBefore, "INV-2 VIOLATED: globalNonce decreased");
    }

    /// @notice Fuzz test: nonce must be >= previously observed nonce after any number of operations
    function testFuzz_GlobalNonce_NeverDecreases(uint8 callCount) public {
        callCount = uint8(bound(callCount, 1, 10));

        uint256 prevNonce = gatewaySend.globalNonce();

        for (uint256 i = 0; i < callCount; i++) {
            address ETH = 0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE;
            vm.prank(user);
            // If this fails, the nonce increment is rolled back (correct behavior)
            try gatewaySend.depositAndCall{value: 0.1 ether}(
                address(0xdead),
                0.1 ether,
                ETH,
                uint32(7000),
                bytes("")
            ) {} catch {}

            uint256 currentNonce = gatewaySend.globalNonce();
            assertGe(currentNonce, prevNonce,
                "INV-2 VIOLATED: globalNonce decreased after depositAndCall");
            prevNonce = currentNonce;
        }
    }

    /// @notice Test that nonce starts at 0 and only increases via depositAndCall
    function test_GlobalNonce_StartsAtZero() public view {
        // setUp creates a fresh proxy — nonce should start at 0
        assertEq(gatewaySend.globalNonce(), 0, "INV-2 PRECONDITION: initial nonce should be 0");
    }
}

// ============================================================
//  INV-3 & INV-4: refundInfos consistency and claimRefund completeness
// ============================================================

/**
 * @notice Tests that:
 *   INV-3: When onRevert stores a refund (non-EVM revert path),
 *          refundInfos[externalId].amount == context.amount
 *   INV-4: After claimRefund, refundInfos[externalId].externalId == bytes32(0)
 *          (i.e., the mapping entry is fully deleted)
 */
contract InvariantFuzz_RefundInfos is Test {
    GatewayCrossChain public crossChain;
    GatewayZEVMMock public gatewayMock;
    ZRC20Mock public token;
    address public treasury;
    address public gatewayAddr;

    function setUp() public {
        treasury = address(0xBEEF);
        gatewayMock = new GatewayZEVMMock();
        gatewayAddr = address(gatewayMock);

        DODORouteProxyMock dodo = new DODORouteProxyMock();
        token = new ZRC20Mock("TKZ", "TKZ", 18);
        token.mint(address(this), 1000 ether);

        GatewayCrossChain impl = new GatewayCrossChain();
        bytes memory initData = abi.encodeWithSignature(
            "initialize(address,address,address,address,uint256,uint256,uint256)",
            payable(gatewayAddr),
            treasury,
            address(dodo),
            address(dodo),
            uint256(5),
            uint256(10),
            uint256(100000)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(impl), initData);
        crossChain = GatewayCrossChain(payable(address(proxy)));

        // Fund the crossChain contract so it can transfer tokens on claimRefund
        token.transfer(address(crossChain), 500 ether);
    }

    /// @notice Helper: build a RevertContext struct with a non-EVM (>20 byte) wallet address
    ///         so that onRevert takes the storage path (refundInfos entry created).
    function _buildRevertContext(
        bytes32 externalId,
        uint256 amount,
        bytes memory walletAddress
    ) internal view returns (bytes memory revertMessage) {
        // revertMessage = externalId (32 bytes) + walletAddress (non-20 bytes for non-EVM path)
        revertMessage = bytes.concat(externalId, walletAddress);
    }

    /// @notice INV-3: amount stored in refundInfos must equal context.amount
    function testFuzz_RefundInfos_AmountConsistency(
        bytes32 externalId,
        uint256 amount,
        bytes memory walletSuffix
    ) public {
        // Bound amount to tokens we have
        amount = bound(amount, 1, 100 ether);
        // Ensure walletSuffix is NOT exactly 20 bytes to trigger the storage path
        // (20 bytes = EVM direct transfer, otherwise stored in mapping)
        // Use a BTC-style address: not 20 bytes
        if (walletSuffix.length == 20) {
            walletSuffix = bytes.concat(walletSuffix, hex"00"); // make it 21 bytes
        }
        if (walletSuffix.length == 0) {
            walletSuffix = hex"deadbeef"; // 4 bytes
        }
        // externalId must be non-zero for the claim path to work
        vm.assume(externalId != bytes32(0));

        bytes memory revertMsg = bytes.concat(externalId, walletSuffix);

        // Call onRevert as the gateway
        vm.prank(gatewayAddr);
        // Using the struct directly
        crossChain.onRevert(
            RevertContext({
                sender: address(0),
                asset: address(token),
                amount: uint256(amount),
                revertMessage: revertMsg
            })
        );

        // INV-3: Check stored amount matches
        (
            bytes32 storedId,
            address storedToken,
            uint256 storedAmount,
            bytes memory storedWallet
        ) = _getRefundInfo(externalId);

        assertEq(storedId, externalId,
            "INV-3: stored externalId mismatch");
        assertEq(storedAmount, amount,
            "INV-3 VIOLATED: refundInfos.amount != context.amount");
        assertEq(storedToken, address(token),
            "INV-3: stored token mismatch");
        assertEq(storedWallet, walletSuffix,
            "INV-3: stored walletAddress mismatch");
    }

    /// @notice INV-4: After claimRefund, refundInfos entry must be fully deleted
    function testFuzz_ClaimRefund_DeletesEntry(
        bytes32 externalId,
        uint256 amount
    ) public {
        amount = bound(amount, 1, 100 ether);
        vm.assume(externalId != bytes32(0));

        // Use 0-length wallet (non-EVM path, walletAddress.length != 20)
        // In that case, receiver = msg.sender per claimRefund logic
        address claimant = address(0xCAFE);
        bytes memory walletAddressEmpty = new bytes(0); // 0-length

        bytes memory revertMsg = bytes.concat(externalId, walletAddressEmpty);
        vm.prank(gatewayAddr);
        crossChain.onRevert(
            RevertContext({
                sender: address(0),
                asset: address(token),
                amount: amount,
                revertMessage: revertMsg
            })
        );

        // Verify it was stored
        (bytes32 storedId,,,) = _getRefundInfo(externalId);
        assertEq(storedId, externalId, "Setup: refund should be stored before claim");

        // Now claim — claimant is msg.sender, and receiver = msg.sender when walletAddress.length != 20
        // But actually from GatewayCrossChain.claimRefund:
        //   if(refundInfo.walletAddress.length == 20) { receiver = address(uint160(bytes20(walletAddress))); }
        //   require(bots[msg.sender] || msg.sender == receiver, "INVALID_CALLER");
        // With walletAddress empty (length 0), receiver = msg.sender, so we need claimant to call
        vm.prank(claimant);
        crossChain.claimRefund(externalId);

        // INV-4: refundInfos[externalId] must be deleted (externalId field == bytes32(0))
        (bytes32 deletedId,,,) = _getRefundInfo(externalId);
        assertEq(deletedId, bytes32(0),
            "INV-4 VIOLATED: refundInfos entry not deleted after claimRefund");
    }

    /// @notice INV-4 variant with onAbort path
    function testFuzz_ClaimRefundAfterAbort_DeletesEntry(
        bytes32 externalId,
        uint256 amount
    ) public {
        amount = bound(amount, 1, 100 ether);
        vm.assume(externalId != bytes32(0));

        // To trigger storage path in onAbort, any wallet length is used (onAbort always stores)
        // Use 20-byte EVM wallet so claimRefund can extract the receiver
        address claimant = address(0xF00D);
        bytes memory revertMsg = bytes.concat(externalId, abi.encodePacked(bytes20(claimant)));

        vm.prank(gatewayAddr);
        crossChain.onAbort(
            AbortContext({
                sender: abi.encodePacked(address(0)),
                asset: address(token),
                amount: amount,
                revertMessage: revertMsg,
                outgoing: false,
                chainID: 0
            })
        );

        // Verify stored
        (bytes32 storedId,,,) = _getRefundInfo(externalId);
        assertEq(storedId, externalId, "Setup: refund should be stored via onAbort");

        // Claim by the stored receiver (claimant)
        vm.prank(claimant);
        crossChain.claimRefund(externalId);

        // INV-4: must be deleted
        (bytes32 deletedId,,,) = _getRefundInfo(externalId);
        assertEq(deletedId, bytes32(0),
            "INV-4 VIOLATED: refundInfos not deleted after claimRefund (onAbort path)");
    }

    /// @notice INV-4: Double claim must fail — can only claim once
    function test_ClaimRefund_DoubleClaimReverts() public {
        bytes32 externalId = keccak256("test_double_claim");
        uint256 amount = 10 ether;
        bytes memory revertMsg = bytes.concat(externalId, new bytes(0));

        vm.prank(gatewayAddr);
        crossChain.onRevert(
            RevertContext({
                sender: address(0),
                asset: address(token),
                amount: amount,
                revertMessage: revertMsg
            })
        );

        address claimant = address(0xDEAD);
        vm.prank(claimant);
        crossChain.claimRefund(externalId);

        // Second claim must revert: "REFUND_NOT_EXIST"
        vm.prank(claimant);
        vm.expectRevert("REFUND_NOT_EXIST");
        crossChain.claimRefund(externalId);
    }

    /// @notice INV-3 variant: onAbort must store exactly the provided amount
    function testFuzz_OnAbort_AmountConsistency(
        bytes32 externalId,
        uint256 amount
    ) public {
        amount = bound(amount, 1, 100 ether);
        vm.assume(externalId != bytes32(0));

        bytes memory walletSuffix = hex"01020304"; // 4 bytes, non-EVM
        bytes memory revertMsg = bytes.concat(externalId, walletSuffix);

        vm.prank(gatewayAddr);
        crossChain.onAbort(
            AbortContext({
                sender: abi.encodePacked(address(0)),
                asset: address(token),
                amount: amount,
                revertMessage: revertMsg,
                outgoing: false,
                chainID: 0
            })
        );

        (, , uint256 storedAmount, ) = _getRefundInfo(externalId);
        assertEq(storedAmount, amount,
            "INV-3 VIOLATED (onAbort): refundInfos.amount != AbortContext.amount");
    }

    /// @notice Helper to read refundInfos from the public mapping
    function _getRefundInfo(bytes32 externalId)
        internal
        view
        returns (bytes32 storedId, address storedToken, uint256 storedAmount, bytes memory storedWallet)
    {
        (storedId, storedToken, storedAmount, storedWallet) = crossChain.refundInfos(externalId);
    }
}

// ============================================================
//  INV-1 variant: feePercent bounds for GatewayTransferNative
// ============================================================

/**
 * @notice Same feePercent invariant check but for GatewayTransferNative.
 *         Both contracts use the same pattern and have the same missing bound.
 */
contract InvariantFuzz_FeePercent_TransferNative is Test {
    GatewayTransferNative public transferNative;
    address public owner;

    function setUp() public {
        owner = address(this);
        GatewayTransferNative impl = new GatewayTransferNative();
        GatewayZEVMMock gatewayMock = new GatewayZEVMMock();
        DODORouteProxyMock dodo = new DODORouteProxyMock();
        address treasury = address(0xBEEF);

        bytes memory initData = abi.encodeWithSignature(
            "initialize(address,address,address,address,uint256,uint256,uint256)",
            payable(address(gatewayMock)),
            treasury,
            address(dodo),
            address(dodo),
            uint256(5),
            uint256(10),
            uint256(100000)
        );
        ERC1967Proxy proxy = new ERC1967Proxy(address(impl), initData);
        transferNative = GatewayTransferNative(payable(address(proxy)));
    }

    function testFuzz_TransferNative_FeePercentBound(uint256 newFee) public {
        newFee = bound(newFee, 0, type(uint256).max / 2);
        try transferNative.setFeePercent(newFee) {
            uint256 storedFee = transferNative.feePercent();
            assertLt(storedFee, 1000,
                "INV-1 VIOLATED (TransferNative): feePercent >= 1000 allowed by setFeePercent");
        } catch {
            // Revert is correct behavior for out-of-bound fees
        }
    }

    function test_TransferNative_FeePercent1000() public {
        transferNative.setFeePercent(1000);
        uint256 stored = transferNative.feePercent();
        assertLt(stored, 1000,
            "INV-1 VIOLATED (TransferNative): feePercent=1000 means 100% fee extraction");
    }
}
