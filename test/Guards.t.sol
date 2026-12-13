// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MMRPoseidon2} from "../src/MMRPoseidon2.sol";
import {Poseidon2Yul_BLS12_381} from "../src/Poseidon2YulBls12381.sol";
import {Poseidon2Yul_BN254} from "@poseidon2/src/bn254/yul/Poseidon2Yul.sol";

contract GuardHarness {
    using MMRPoseidon2 for MMRPoseidon2.Tree;
    MMRPoseidon2.Tree internal t; // slot 0: root 0, size 1, width 2, hasher 3, hashes 4, folds 5

    function setHasher(address hasher) external {
        t.setHasher(hasher);
    }

    function append(bytes32 d) external {
        t.append(d);
    }
}

contract Guards is Test {
    GuardHarness h;

    function setUp() public {
        h = new GuardHarness();
    }

    function testSetHasherAcceptsTheBls12381Hasher() public {
        h.setHasher(address(new Poseidon2Yul_BLS12_381()));
        h.append(keccak256("leaf"));
    }

    function testSetHasherRefusesTheBn254Hasher() public {
        address bn254 = address(new Poseidon2Yul_BN254());
        vm.expectRevert(bytes("MMR:WrongHasher"));
        h.setHasher(bn254);
    }

    function testSetHasherRefusesZero() public {
        vm.expectRevert(bytes("MMR:ZeroHasher"));
        h.setHasher(address(0));
    }

    function testAppendRefusesAMissingFold() public {
        h.setHasher(address(new Poseidon2Yul_BLS12_381()));
        vm.store(address(h), bytes32(uint256(2)), bytes32(uint256(2)));
        vm.store(address(h), bytes32(uint256(1)), bytes32(MMRPoseidon2._calcSize(2)));
        vm.expectRevert(bytes("MMR:MissingFold"));
        h.append(keccak256("leaf"));
    }
}
