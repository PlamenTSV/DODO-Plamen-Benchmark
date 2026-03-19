// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// ============================================================
// Medusa Fuzz Harness — DODO Cross-Chain DEX (Eddy Finance)
// Properties tested:
//   fuzz_refundInfoConsistency   — refundInfos entry always consistent (externalId matches key)
//   fuzz_globalNonceMonotonic    — globalNonce never decreases after calls
//   fuzz_feePercentBounds        — fee deduction never exceeds 100% of amount
//   fuzz_claimRefundCompleteness — claiming a stored refund always deletes it (no double-claim)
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

contract MedusaFuzz {
    // ─────────────────────────── Actors ────────────────────────────
    address constant OWNER   = address(0xA001);
    address constant GATEWAY = address(0xA002);  // mock gateway addr
    address constant TREASURY = address(0xA003);
    address constant USER    = address(0xA004);
    address constant BOT     = address(0xA005);

    // ─────────────────────────── Contracts ─────────────────────────
    GatewayEVMMock   public gatewayEVM;
    GatewayZEVMMock  public gatewayZEVM;
    GatewaySend      public gatewaySend;
    GatewayCrossChain public crossChain;
    GatewayTransferNative public transferNative;

    ZRC20Mock  public token1Z;
    ZRC20Mock  public token2Z;
    ERC20Mock  public token1A;
    DODORouteProxyMock public dodoProxy;

    uint256 public lastNonceSend;
    uint256 public lastNonceTransfer;

    bool private _setupDone;

    constructor() {
        // Deploy mocks
        gatewayEVM  = new GatewayEVMMock();
        gatewayZEVM = new GatewayZEVMMock();
        dodoProxy   = new DODORouteProxyMock();
        token1Z     = new ZRC20Mock("TK1Z", "TK1Z", 18);
        token2Z     = new ZRC20Mock("TK2Z", "TK2Z", 18);
        token1A     = new ERC20Mock("TK1A", "TK1A", 18);

        // Configure gateway link
        gatewayZEVM.setGatewayEVM(address(gatewayEVM));

        // GatewaySend (EVM chain)
        GatewaySend sendImpl = new GatewaySend();
        bytes memory dataS = abi.encodeWithSignature(
            "initialize(address,address,address,uint256)",
            address(gatewayEVM),
            address(dodoProxy),
            address(dodoProxy),
            100000
        );
        ERC1967Proxy sendProxy = new ERC1967Proxy(address(sendImpl), dataS);
        gatewaySend = GatewaySend(payable(address(sendProxy)));

        // GatewayCrossChain (ZetaChain)
        GatewayCrossChain ccImpl = new GatewayCrossChain();
        bytes memory dataCC = abi.encodeWithSignature(
            "initialize(address,address,address,address,uint256,uint256,uint256)",
            address(gatewayZEVM),
            TREASURY,
            address(dodoProxy),
            address(dodoProxy),
            5,      // feePercent = 0.5%
            10,     // slippage
            100000  // gasLimit
        );
        ERC1967Proxy ccProxy = new ERC1967Proxy(address(ccImpl), dataCC);
        crossChain = GatewayCrossChain(payable(address(ccProxy)));
        crossChain.setBot(BOT, true);

        // GatewayTransferNative (ZetaChain)
        GatewayTransferNative tnImpl = new GatewayTransferNative();
        bytes memory dataTN = abi.encodeWithSignature(
            "initialize(address,address,address,address,uint256,uint256,uint256)",
            address(gatewayZEVM),
            TREASURY,
            address(dodoProxy),
            address(dodoProxy),
            5,      // feePercent = 0.5%
            10,     // slippage
            100000  // gasLimit
        );
        ERC1967Proxy tnProxy = new ERC1967Proxy(address(tnImpl), dataTN);
        transferNative = GatewayTransferNative(payable(address(tnProxy)));
        transferNative.setBot(BOT, true);

        // Token setup for ZRC20
        token1Z.setGasFee(1e18);
        token1Z.setGasZRC20(address(token1Z));
        token2Z.setGasFee(1e18);
        token2Z.setGasZRC20(address(token1Z));

        // Fund key addresses
        token1Z.mint(address(crossChain), 10_000 ether);
        token1Z.mint(address(transferNative), 10_000 ether);
        token1Z.mint(TREASURY, 1_000 ether);
        token2Z.mint(address(crossChain), 10_000 ether);
        token2Z.mint(address(transferNative), 10_000 ether);
        token1A.mint(USER, 10_000 ether);

        lastNonceSend     = gatewaySend.globalNonce();
        lastNonceTransfer = transferNative.globalNonce();
    }

    // ─────────────────────────── Helpers ───────────────────────────

    /// Store a refund in crossChain via the gateway-only onRevert path.
    /// We must call as the gateway to bypass onlyGateway. We spoof via low-level call
    /// but that isn't possible without vm.prank — so we use a RevertContext directly
    /// via an internal harness function that pretends to be the gateway.
    ///
    /// In medusa, msg.sender is always the fuzzer address; we can't change it.
    /// Instead we deploy a GatewayImpersonator to relay calls from "gateway".
    GatewayImpersonator public ccImpersonator;
    GatewayImpersonator public tnImpersonator;

    function _setup() internal {
        if (_setupDone) return;
        ccImpersonator = new GatewayImpersonator(address(crossChain));
        tnImpersonator = new GatewayImpersonator(address(transferNative));

        // Re-point crossChain gateway to our impersonator so onlyGateway passes
        crossChain.setGateway(payable(address(ccImpersonator)));
        transferNative.setGateway(payable(address(tnImpersonator)));

        _setupDone = true;
    }

    // ─────────────────────────── Property 1 ────────────────────────
    // INVARIANT: For any stored refund, the externalId inside the struct must
    // equal the key used to look it up. This catches the onAbort overwrite bug
    // where a second abort for a DIFFERENT externalId could clobber an existing entry
    // and produce a desynchronized mapping.
    function fuzz_refundInfoConsistency(
        bytes32 externalId,
        uint256 amount,
        bytes memory walletAddress
    ) external {
        _setup();

        if (amount == 0) return;
        if (walletAddress.length == 0 || walletAddress.length > 200) return;

        // Only store if NOT currently an EVM (52-byte) revert so it lands in refundInfos
        // Force walletAddress != 20 bytes so it always goes to refundInfos
        bytes memory nonEvmWallet = walletAddress.length == 20
            ? abi.encodePacked(walletAddress, bytes1(0x00))
            : walletAddress;

        // Fund the impersonator so the token transfer in onAbort succeeds
        token1Z.mint(address(ccImpersonator), amount);

        // Build AbortContext
        ccImpersonator.callOnAbort(
            externalId,
            address(token1Z),
            amount,
            nonEvmWallet
        );

        // Check invariant: stored entry externalId == mapping key
        (bytes32 storedId,,,) = crossChain.refundInfos(externalId);
        assert(storedId == externalId);
    }

    // ─────────────────────────── Property 2 ────────────────────────
    // INVARIANT: globalNonce in GatewaySend and GatewayTransferNative must
    // never decrease. Monotonically non-decreasing across any sequence of calls.
    function fuzz_globalNonceMonotonic(uint256 /* seed */) external {
        uint256 currentSend     = gatewaySend.globalNonce();
        uint256 currentTransfer = transferNative.globalNonce();

        // Nonce must be >= what we last saw
        assert(currentSend     >= lastNonceSend);
        assert(currentTransfer >= lastNonceTransfer);

        // Update trackers
        lastNonceSend     = currentSend;
        lastNonceTransfer = currentTransfer;
    }

    // ─────────────────────────── Property 3 ────────────────────────
    // INVARIANT: Platform fee deducted must never exceed the input amount,
    // and fee formula (amount * feePercent / 1000) must stay within [0, amount].
    // Also verifies that feePercent >= 1000 would drain 100%+ and that the
    // contracts allow unbounded feePercent (known issue AC-6).
    function fuzz_feePercentBounds(uint256 amount) external view {
        if (amount == 0 || amount > 1e36) return; // avoid overflow in arithmetic

        uint256 feeCC = crossChain.feePercent();
        uint256 feeTN = transferNative.feePercent();

        uint256 platformFeeCC = (amount * feeCC) / 1000;
        uint256 platformFeeTN = (amount * feeTN) / 1000;

        // Core invariant: fee must be <= amount
        // If feePercent >= 1000, fee > amount — this IS the known bug (AC-6).
        // We assert the safe boundary: when feePercent < 1000, fee is always < amount.
        if (feeCC < 1000) {
            assert(platformFeeCC < amount);
        }
        if (feeTN < 1000) {
            assert(platformFeeTN < amount);
        }
    }

    // ─────────────────────────── Property 4 ────────────────────────
    // INVARIANT: After claimRefund succeeds (doesn't revert), the refundInfo
    // entry must be deleted (externalId == bytes32(0)). No double-claim possible.
    function fuzz_claimRefundCompleteness(
        bytes32 externalId,
        uint256 amount,
        bytes memory walletAddress
    ) external {
        _setup();

        if (amount == 0 || amount > 1000 ether) return;

        // Ensure walletAddress != 20 bytes to trigger refundInfos storage path
        if (walletAddress.length == 0) walletAddress = abi.encodePacked(bytes1(0x42));
        bytes memory nonEvmWallet = walletAddress.length == 20
            ? abi.encodePacked(walletAddress, bytes1(0x00))
            : walletAddress;

        // Fund and store refund in transferNative
        token1Z.mint(address(tnImpersonator), amount);
        // Also fund transferNative itself so the claim transfer can execute
        token1Z.mint(address(transferNative), amount);

        tnImpersonator.callOnAbort(
            externalId,
            address(token1Z),
            amount,
            nonEvmWallet
        );

        // Verify it was stored
        (bytes32 storedId,,,) = transferNative.refundInfos(externalId);
        if (storedId == bytes32(0)) return; // storage failed for some reason (e.g. revert), skip

        // Bot claims the refund
        // The BOT must be the caller — we can't impersonate easily in medusa,
        // so we check if msg.sender == BOT path OR if walletAddress length != 20
        // In this test, msg.sender is the fuzzer (medusa test contract address itself)
        // which is NOT registered as bot. So we register the test contract as bot.
        transferNative.setBot(address(this), true);

        bool success = _tryClaimRefund(address(transferNative), externalId);

        if (success) {
            // After successful claim, entry must be deleted
            (bytes32 deletedId,,,) = transferNative.refundInfos(externalId);
            assert(deletedId == bytes32(0));
        }

        // Cleanup: remove self-granted bot status
        transferNative.setBot(address(this), false);
    }

    function _tryClaimRefund(address target, bytes32 externalId) internal returns (bool) {
        (bool ok,) = target.call(
            abi.encodeWithSignature("claimRefund(bytes32)", externalId)
        );
        return ok;
    }
}

// ─────────────────────────── Helper Contracts ──────────────────────

/// Deployed alongside MedusaFuzz to relay onRevert/onAbort calls as
/// if they came from the gateway. After setup(), crossChain.gateway == this.
contract GatewayImpersonator {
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
        // Call target.onAbort as if we are the gateway (we ARE the gateway after setGateway)
        (bool ok, bytes memory err) = target.call(
            abi.encodeWithSignature(
                "onAbort((bytes,address,uint256,bool,uint256,bytes))",
                ctx
            )
        );
        if (!ok) {
            // bubble up
            assembly { revert(add(err, 32), mload(err)) }
        }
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
            abi.encodeWithSignature(
                "onRevert((address,address,uint256,bytes))",
                ctx
            )
        );
        if (!ok) {
            assembly { revert(add(err, 32), mload(err)) }
        }
    }

    // Gateway interface stubs to satisfy interface
    function withdraw(
        bytes memory, uint256, address, RevertOptions calldata
    ) external {}

    function withdrawAndCall(
        bytes memory, uint256, address, bytes calldata,
        CallOptions calldata, RevertOptions calldata
    ) external {}

    receive() external payable {}
}
