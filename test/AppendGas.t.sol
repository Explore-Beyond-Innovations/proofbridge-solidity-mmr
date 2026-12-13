// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";
import {MMRPoseidon2} from "../src/MMRPoseidon2.sol";
import {Poseidon2Yul_BLS12_381 as Poseidon2Yul} from "../src/Poseidon2YulBls12381.sol";

contract TreeHarness {
    using MMRPoseidon2 for MMRPoseidon2.Tree;
    MMRPoseidon2.Tree internal t; // slot 0: root 0, size 1, width 2, hasher 3, hashes 4, folds 5

    constructor(address hasher) {
        t.setHasher(hasher);
    }

    function append(bytes32 d) external {
        t.append(d);
    }
}

/// Append gas at seeded tree sizes. Run with `MMR_GAS=1 forge test --match-contract AppendGas --isolate -vv` so cold storage
/// is priced as on a real chain. The seed writes only what an append reads: width, size, the peaks and their folds.
contract AppendGas is Test {
    TreeHarness h;
    address hasher;

    function setUp() public {
        vm.skip(!vm.envOr("MMR_GAS", false), "gas benchmark; set MMR_GAS=1");
        hasher = address(new Poseidon2Yul());
    }

    function _seed(uint256 w) internal {
        vm.store(address(h), bytes32(uint256(2)), bytes32(w));
        vm.store(address(h), bytes32(uint256(1)), bytes32(MMRPoseidon2._calcSize(w)));
        uint256[] memory peaks = MMRPoseidon2._getPeakIndexes(w);
        for (uint256 i = 0; i < peaks.length; i++) {
            bytes32 v = bytes32(uint256(keccak256(abi.encode(peaks[i]))) % MMRPoseidon2.PRIME);
            vm.store(address(h), keccak256(abi.encode(peaks[i], uint256(4))), v);
        }
        // every fold position up to the top bit: a live tree has written each of them on some earlier append
        for (uint256 b = 0; b < 256; b++) {
            if (w >> b == 0) break;
            vm.store(address(h), keccak256(abi.encode(b, uint256(5))), bytes32(uint256(b + 1)));
        }
    }

    // a fresh tree each time, so no slot is left written by an earlier measurement
    function _measure(string memory label, uint256 n, uint256 w0) internal {
        h = new TreeHarness(hasher);
        _seed(w0);
        h.append(keccak256(abi.encode(label, n)));
        console.log(label, n, vm.lastCallGas().gasTotalUsed);
    }

    function _row(uint256 n) internal {
        _measure("cheapest", n, n);
        _measure("most-peaks", n, n - 2);
        _measure("power-of-two", n, n - 1);
    }

    function test_gas_4() public {
        _row(4);
    }

    function test_gas_1024() public {
        _row(1024);
    }

    function test_gas_32768() public {
        _row(32768);
    }

    function test_gas_1048576() public {
        _row(1048576);
    }
}
