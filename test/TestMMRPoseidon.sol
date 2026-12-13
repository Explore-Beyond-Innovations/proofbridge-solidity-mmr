// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console} from "forge-std/Test.sol";

import {MMRPoseidon2} from "../src/MMRPoseidon2.sol";
import {IPoseidon2} from "@poseidon2/src/IPoseidon2.sol";
import {Poseidon2Yul_BLS12_381 as Poseidon2Yul} from "../src/Poseidon2YulBls12381.sol";

/**
 * I wrote this solidity test file just to show how to use this library
 * More detail test cases are written in javascript. Please see TestMMR.js
 */
contract TestMMRPoseidon is Test {
    using MMRPoseidon2 for MMRPoseidon2.Tree;
    MMRPoseidon2.Tree mmr;

    /**
     * Helper function to hash data using Poseidon2
     */
    function hashData(bytes memory _data) internal pure returns (bytes32) {
        bytes32 data = keccak256(_data);
        return data;
    }

    /**
     * Appending 10 items will construct a Merkle Mountain Range like below
     *              15
     *       7             14
     *    3      6     10       13       18
     *  1  2   4  5   8  9    11  12   16  17
     */
    // Pin the deployed hasher to reference vectors from gnark's and arkworks' Poseidon2 (BLS12-381, CAP-75
    // constants), which Soroban's Poseidon2 host function also returns.
    function testHasherMatchesReferenceVectors() public {
        IPoseidon2 yul = IPoseidon2(address(new Poseidon2Yul()));
        uint256 r = MMRPoseidon2.PRIME;

        assertEq(yul.hash_1(1), 0x58bf39f97f7aa85e1c843bfb9fd74a94352d19380215048ab3887dd9c5256e5f, "hash_1(1)");
        assertEq(yul.hash_2(1, 2), 0x36f15456730b29e21716878440f9c9abaacd6e52930aac437d214b060b3956aa, "hash_2(1,2)");
        assertEq(yul.hash_2(0, 0), 0x4ebd99daf983da9319d3a815267a39332081cf9ebe8577b038dade86f2839ebb, "hash_2(0,0)");
        assertEq(
            yul.hash_3(1, 2, 3), 0x2d7646f06bef55390756551de81098ad1871b4a3362bc898c1e82bf3d3d7dbef, "hash_3(1,2,3)"
        );
        assertEq(
            yul.hash_3(r - 1, r - 2, r - 3),
            0x2579ce06dd489313006675463df47bb9e5cea988a453d85f336209cec9075287,
            "hash_3 stress"
        );
        // An input of r or more acts as its value mod r.
        assertEq(yul.hash_2(1 + r, 2 + r), yul.hash_2(1, 2), "hash_2 reduces its inputs");
    }

    // Malformed calldata (not one to three whole words) reverts.
    function testHasherRefusesPartialWords() public {
        address yul = address(new Poseidon2Yul());
        (bool ok,) = yul.staticcall(abi.encodePacked(bytes4(0), uint256(1), uint8(1)));
        assertFalse(ok, "a trailing byte must revert");
        (ok,) = yul.staticcall(abi.encodePacked(bytes4(0)));
        assertFalse(ok, "no argument must revert");
        (ok,) = yul.staticcall(abi.encodePacked(bytes4(0), uint256(1), uint256(2), uint256(3), uint256(4)));
        assertFalse(ok, "four arguments must revert");
    }

    // Roots after N appends of H(keccak256("order-k") mod r, k % 6) equal the gnark native MMR's.
    function testRootsMatchGnarkMmr() public {
        IPoseidon2 yul = IPoseidon2(address(new Poseidon2Yul()));
        mmr.setHasher(address(yul));
        bytes32[8] memory want = [
            bytes32(0x2ee677293db6acec75af0d0f0f90c80647c4835a1c398f09bdf70cfbfc01bcfb),
            0x4f91f3bc99f8fa3cfb2d23d5ec0492e73dfa3df79bb4757cf51cbd66176c3cde,
            0x11e5737d08fb1dd147cc1c6ba80c0fd7041a90c77cd1475b9f83c41dc7451469,
            0x224cf1b211fad8b4d1b40454876f1b3b2e834080cc1b9c410d8e4b9c0bf69425,
            0x566dc406acc757e51817341199b02fd1819bb92cc73cf63a68e50235b9b11489,
            0x63b8f8ad356429b0e26b0a327303e471b30ed69238d82867cbb73de0ca48b4c6,
            0x70b015446bdef2b1b0fbb0d5e302bb6079904dfef4ae957ec4bbe1acc4484267,
            0x150b3c27cffbf9fe07e72f202d55aa3aba72bd3440e45b3a4297a578a0ddc4a9
        ];
        for (uint256 k = 0; k < 8; k++) {
            uint256 oh = uint256(keccak256(bytes(string.concat("order-", vm.toString(k))))) % MMRPoseidon2.PRIME;
            uint256 g = gasleft();
            mmr.append(bytes32(yul.hash_2(oh, k % 6)));
            console.log("append gas, width", k + 1, g - gasleft());
            assertEq(mmr.getRoot(), want[k], string.concat("root at width ", vm.toString(k + 1)));
        }
    }

    // With the remembered peak fold, every root of a 1,100-leaf run equals the fold over every peak, and the gnark
    // native MMR's roots at the 2^k - 1 / 2^k / 2^k + 1 boundaries.
    function testFoldedRootEqualsUnfoldedEveryWidth() public {
        IPoseidon2 yul = IPoseidon2(address(new Poseidon2Yul()));
        mmr.setHasher(address(yul));
        uint256[13] memory at = [uint256(127), 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 1100];
        bytes32[13] memory want = [
            bytes32(0x1af4b37f9812952dea0f27ba0c4a3b72c701f5a68066fc60a4075db0f5d7c92e),
            0x2df502b96d94765fd52a62d0a5585f6ba60d3a33c6478777ebafc6655b46b020,
            0x3aed89e16a95d9eb515779200095868f6fb72b9c83d41df5db034b71839b8219,
            0x38f674fd826e432cfacd28e6b465a1f02760b62598a6f01fb9b75894db553928,
            0x53325cef97bc70c4e059a3fe5aefc4cf8aa12fb6e675e9ccc4798725c8929ce1,
            0x200488ddf7667396da0732011374fb12538cdeec63626a911b9377794918d0c3,
            0x38f8c677c92cd70984bb8403334ac4c3c808f19493b95865ec2a492c65db0bc2,
            0x138528b2147c49a9a57c932aadfb7228ce595074a1451b8efbc6d038555eca9a,
            0x0fafac8b5b0eaeb6a5a2eb1260acf31c91508ab2a88ff630f783d28c7f3047b7,
            0x273c3c6865dc3476ddfa53e4234fe015b2851a5d2d119301bb6512e3c28df0a8,
            0x03fd5e804c2f992374034b586dcbef1fcb9f12f4b75926837955612f5df0453b,
            0x689f034d9b5cba3aa5e51ffd833c2ba3ead1a30893659b04c6ebe0166ae0ffac,
            0x0e4b29f615eb1ac0f0206766e095c5261dbbf556bb42bb480eec355a23bcdd73
        ];
        uint256 j;
        for (uint256 k = 0; k < 1100; k++) {
            uint256 oh = uint256(keccak256(bytes(string.concat("order-", vm.toString(k))))) % MMRPoseidon2.PRIME;
            mmr.append(bytes32(yul.hash_2(oh, k % 6)));
            uint256 w = k + 1;
            bytes32 unfolded = MMRPoseidon2._peakBagging(address(yul), w, mmr.getPeaks());
            assertEq(mmr.getRoot(), unfolded, string.concat("folded != unfolded at width ", vm.toString(w)));
            if (j < 13 && w == at[j]) {
                assertEq(mmr.getRoot(), want[j], string.concat("gnark root at width ", vm.toString(w)));
                j++;
            }
        }
        assertEq(j, 13, "every checkpoint seen");
    }

    function testPoseidonMountainRange() public {
        // wire the Poseidon2 hasher (staticcall target) before any append
        Poseidon2Yul yul = new Poseidon2Yul();
        mmr.setHasher(address(yul));

        // Hash data before appending (MMR expects pre-hashed values)
        mmr.append(hashData("0x0001")); // stored at index 1
        mmr.append(hashData("0x0002")); // stored at index 2
        mmr.append(hashData("0x0003")); // stored at index 4
        mmr.append(hashData("0x0004")); // stored at index 5
        mmr.append(hashData("0x0005")); // stored at index 8
        mmr.append(hashData("0x0006")); // stored at index 9
        mmr.append(hashData("0x0007")); // stored at index 11
        mmr.append(hashData("0x0008")); // stored at index 12
        mmr.append(hashData("0x0009")); // stored at index 16
        mmr.append(hashData("0x000a")); // stored at index 17

        uint256 index = 17;

        // Get a merkle proof for index 17
        (bytes32 root, uint256 width, bytes32[] memory peaks, bytes32[] memory siblings) = mmr.getMerkleProof(index);

        console.log("\n=== Proof ===");
        console.logBytes32(root);

        console.log(width);

        console.log("Peaks:");
        for (uint256 i = 0; i < peaks.length; i++) {
            console.logBytes32(peaks[i]);
        }

        console.log("Siblings:");
        for (uint256 i = 0; i < siblings.length; i++) {
            console.logBytes32(siblings[i]);
        }

        // Hash the value that was originally appended
        bytes32 valueHash = hashData("0x000a");

        // using MMR library verify the root includes the leaf
        assertTrue(
            MMRPoseidon2.verifyInclusion(address(yul), root, width, index, valueHash, peaks, siblings),
            "should return true or reverted"
        );
    }
}
