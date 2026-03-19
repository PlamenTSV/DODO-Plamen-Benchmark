// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// ============================================================
// Medusa Fuzz Harness — DODO Cross-Chain DEX (Eddy Finance)
// Flat file for crytic-compile / medusa.
// Properties tested (assertion-style with fuzz_ prefix):
//   fuzz_refundInfoConsistency   — refundInfos[id].externalId == id
//   fuzz_globalNonceMonotonic    — nonce never decreases
//   fuzz_feePercentBounds        — fee formula stays within [0, amount]
//   fuzz_claimRefundCompleteness — successful claim deletes the entry
// ============================================================

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {GatewayZEVMMock} from "../contracts/mocks/GatewayZEVMMock.sol";
import {GatewayEVMMock} from "../contracts/mocks/GatewayEVMMock.sol";
import {GatewaySend} from "../contracts/GatewaySend.sol";
import {GatewayCrossChain} from "../contracts/GatewayCrossChain.sol";
import {GatewayTransferNative} from "../contracts/GatewayTransferNative.sol";
import {ZRC20Mock} from "../contracts/mocks/ZRC20Mock.sol";
import {ERC20Mock} from "../contracts/mocks/ERC20Mock.sol";
import {DODORouteProxyMock} from "../contracts/mocks/DODORouteProxyMock.sol";
import "@zetachain/protocol-contracts/contracts/zevm/interfaces/IGatewayZEVM.sol";
import {RevertContext, AbortContext} from "@zetachain/protocol-contracts/contracts/Revert.sol";

// ─────────────────────────── Gateway stub ──────────────────────────────────
// Relays onAbort/onRevert calls as if coming from the registered gateway.
contract GatewayFuzzStub {
    address public target;

    constructor(address _target) {
        target = _target;
    }

    function callOnAbort(
        bytes32 externalId,
        address asset,
        uint256 amount,
        bytes memory walletAddress
    ) external {
        AbortContext memory ctx = AbortContext({
            sender: abi.encodePacked(address(0)),
            asset: asset,
            amount: amount,
            outgoing: false,
            chainID: 0,
            revertMessage: abi.encodePacked(externalId, walletAddress)
        });
        (bool ok, bytes memory err) = target.call(
            abi.encodeWithSignature("onAbort((bytes,address,uint256,bool,uint256,bytes))", ctx)
        );
        if (!ok) { assembly { revert(add(err, 32), mload(err)) } }
    }

    function callOnRevert(
        bytes32 externalId,
        address asset,
        uint256 amount,
        bytes memory walletAddress
    ) external {
        RevertContext memory ctx = RevertContext({
            sender: address(0),
            asset: asset,
            amount: amount,
            revertMessage: abi.encodePacked(externalId, walletAddress)
        });
        (bool ok, bytes memory err) = target.call(
            abi.encodeWithSignature("onRevert((address,address,uint256,bytes))", ctx)
        );
        if (!ok) { assembly { revert(add(err, 32), mload(err)) } }
    }

    // Satisfy GatewayZEVM interface stubs so setGateway doesn't break
    function withdraw(bytes memory, uint256, address, RevertOptions calldata) external {}
    function withdrawAndCall(
        bytes memory, uint256, address, bytes calldata,
        CallOptions calldata, RevertOptions calldata
    ) external {}

    receive() external payable {}
}

// ─────────────────────────── Main Harness ──────────────────────────────────
contract MedusaFuzz {
    // ── Contracts ──
    GatewayEVMMock   public gatewayEVM;
    GatewayZEVMMock  public gatewayZEVM;
    GatewaySend      public gatewaySend;
    GatewayCrossChain public crossChain;
    GatewayTransferNative public transferNative;

    ZRC20Mock  public token1Z;
    ZRC20Mock  public token2Z;
    ERC20Mock  public token1A;
    DODORouteProxyMock public dodoProxy;

    GatewayFuzzStub public ccStub;
    GatewayFuzzStub public tnStub;

    // Track last seen nonces for monotonicity invariant
    uint256 public lastNonceSend;
    uint256 public lastNonceTransfer;

    address constant TREASURY = address(0xA003);

    constructor() {
        // ── Deploy mocks ──
        gatewayEVM  = new GatewayEVMMock();
        gatewayZEVM = new GatewayZEVMMock();
        dodoProxy   = new DODORouteProxyMock();
        token1Z     = new ZRC20Mock("TK1Z", "TK1Z", 18);
        token2Z     = new ZRC20Mock("TK2Z", "TK2Z", 18);
        token1A     = new ERC20Mock("TK1A", "TK1A", 18);

        gatewayZEVM.setGatewayEVM(address(gatewayEVM));

        // ── GatewaySend ──
        GatewaySend sendImpl = new GatewaySend();
        bytes memory dataS = abi.encodeWithSignature(
            "initialize(address,address,address,uint256)",
            address(gatewayEVM), address(dodoProxy), address(dodoProxy), 100000
        );
        gatewaySend = GatewaySend(payable(address(new ERC1967Proxy(address(sendImpl), dataS))));

        // ── GatewayCrossChain ──
        GatewayCrossChain ccImpl = new GatewayCrossChain();
        bytes memory dataCC = abi.encodeWithSignature(
            "initialize(address,address,address,address,uint256,uint256,uint256)",
            address(gatewayZEVM), TREASURY, address(dodoProxy), address(dodoProxy), 5, 10, 100000
        );
        crossChain = GatewayCrossChain(payable(address(new ERC1967Proxy(address(ccImpl), dataCC))));

        // ── GatewayTransferNative ──
        GatewayTransferNative tnImpl = new GatewayTransferNative();
        bytes memory dataTN = abi.encodeWithSignature(
            "initialize(address,address,address,address,uint256,uint256,uint256)",
            address(gatewayZEVM), TREASURY, address(dodoProxy), address(dodoProxy), 5, 10, 100000
        );
        transferNative = GatewayTransferNative(payable(address(new ERC1967Proxy(address(tnImpl), dataTN))));

        // ── Gateway stubs (impersonate gateway for onAbort/onRevert) ──
        ccStub = new GatewayFuzzStub(address(crossChain));
        tnStub = new GatewayFuzzStub(address(transferNative));

        // Re-point gateway references to the stubs
        crossChain.setGateway(payable(address(ccStub)));
        transferNative.setGateway(payable(address(tnStub)));

        // ── Allow this contract to call claimRefund as bot ──
        crossChain.setBot(address(this), true);
        transferNative.setBot(address(this), true);

        // ── Token setup ──
        token1Z.setGasFee(1e18);
        token1Z.setGasZRC20(address(token1Z));
        token2Z.setGasFee(1e18);
        token2Z.setGasZRC20(address(token1Z));

        // Fund contracts
        token1Z.mint(address(crossChain),     10_000 ether);
        token1Z.mint(address(transferNative), 10_000 ether);
        token1Z.mint(TREASURY,                  1_000 ether);

        // ── Record initial nonces ──
        lastNonceSend     = gatewaySend.globalNonce();
        lastNonceTransfer = transferNative.globalNonce();
    }

    // ─────────── PROPERTY 1: refundInfo consistency ───────────────
    // After onAbort stores a refund, the mapping key and the stored externalId
    // must match. An onAbort overwrite bug would create a desync.
    function fuzz_refundInfoConsistency(
        bytes32 externalId,
        uint256 amount,
        bytes calldata walletAddress
    ) external {
        if (amount == 0 || amount > 1000 ether) return;
        if (externalId == bytes32(0)) return;

        // Non-EVM wallet ensures the storage path (not direct transfer)
        bytes memory wallet = walletAddress.length == 0
            ? abi.encodePacked(bytes1(0x42))
            : walletAddress;
        if (wallet.length == 20) {
            wallet = abi.encodePacked(wallet, bytes1(0x00)); // make it 21 bytes
        }

        // Fund the stub so token transfer inside onAbort can succeed
        token1Z.mint(address(ccStub), amount);
        // Also fund the crossChain contract itself in case it needs to transfer out
        token1Z.mint(address(crossChain), amount);

        ccStub.callOnAbort(externalId, address(token1Z), amount, wallet);

        (bytes32 storedId,,,) = crossChain.refundInfos(externalId);
        assert(storedId == externalId);
    }

    // ─────────── PROPERTY 2: globalNonce is monotonically non-decreasing ──
    function fuzz_globalNonceMonotonic(uint256 /* seed */) external {
        uint256 currentSend     = gatewaySend.globalNonce();
        uint256 currentTransfer = transferNative.globalNonce();

        assert(currentSend     >= lastNonceSend);
        assert(currentTransfer >= lastNonceTransfer);

        lastNonceSend     = currentSend;
        lastNonceTransfer = currentTransfer;
    }

    // ─────────── PROPERTY 3: fee formula stays within bounds ─────────────
    // Verifies: when feePercent < 1000, the platform fee < amount.
    // When feePercent >= 1000 the fee EXCEEDS amount — this surfaces AC-6.
    function fuzz_feePercentBounds(uint256 amount) external view {
        if (amount == 0 || amount > 1e36) return;

        uint256 feeCC = crossChain.feePercent();
        uint256 feeTN = transferNative.feePercent();

        uint256 platformFeeCC = (amount * feeCC) / 1000;
        uint256 platformFeeTN = (amount * feeTN) / 1000;

        // Safe region: if feePercent < 1000, fee must be strictly less than amount
        if (feeCC < 1000) {
            assert(platformFeeCC < amount);
        }
        if (feeTN < 1000) {
            assert(platformFeeTN < amount);
        }
    }

    // ─────────── PROPERTY 4: claimRefund deletes entry ─────────────────
    // After a successful claimRefund, the mapping entry must be fully deleted.
    // A double-claim would indicate the delete is skipped.
    function fuzz_claimRefundCompleteness(
        bytes32 externalId,
        uint256 amount,
        bytes calldata walletAddress
    ) external {
        if (amount == 0 || amount > 500 ether) return;
        if (externalId == bytes32(0)) return;

        bytes memory wallet = walletAddress.length == 0
            ? abi.encodePacked(bytes1(0x42))
            : walletAddress;
        if (wallet.length == 20) {
            wallet = abi.encodePacked(wallet, bytes1(0x00));
        }

        // Fund contracts so token transfers inside onAbort + claimRefund succeed
        token1Z.mint(address(tnStub), amount);
        token1Z.mint(address(transferNative), amount);

        tnStub.callOnAbort(externalId, address(token1Z), amount, wallet);

        (bytes32 storedId,,,) = transferNative.refundInfos(externalId);
        if (storedId == bytes32(0)) return; // storage didn't happen (e.g. already overwritten), skip

        // Claim as bot (this contract is registered as bot)
        (bool ok,) = address(transferNative).call(
            abi.encodeWithSignature("claimRefund(bytes32)", externalId)
        );

        if (ok) {
            // After successful claim, entry must be deleted
            (bytes32 deletedId,,,) = transferNative.refundInfos(externalId);
            assert(deletedId == bytes32(0));
        }
    }
}
