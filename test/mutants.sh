#!/usr/bin/env bash
# Mutates the BLS12-381 field modulus, the domain tag, the hasher, the peak fold and the two guards one at a time; a survivor means no test covers it.
set -uo pipefail
cd "$(dirname "$0")/.."
scratch="$(mktemp -d)"
files=(src/MMRPoseidon2.sol src/Poseidon2YulBls12381.sol)
for f in "${files[@]}"; do cp "$f" "$scratch/$(basename "$f").orig"; done
restore() { local x; for x in "${files[@]}"; do cp "$scratch/$(basename "$x").orig" "$x"; done; }
trap 'restore; rm -rf "$scratch"' EXIT
export FOUNDRY_OUT="$scratch/out" FOUNDRY_CACHE_PATH="$scratch/cache"

mutants=(
  "field modulus = BN254's|src/MMRPoseidon2.sol|PRIME = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001|PRIME = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001"
  "domain tag off by one|src/MMRPoseidon2.sol|0x1007fd40caf0e39d3ffbecd91e2d9469b3f2294a6794c372eb5406a496b6e4ec|0x1007fd40caf0e39d3ffbecd91e2d9469b3f2294a6794c372eb5406a496b6e4ed"
  "hasher internal-matrix diagonal changed|src/Poseidon2YulBls12381.sol|o0 := addmod(mulmod(a, 0x|o0 := addmod(mulmod(addmod(a, 1, p), 0x"
  "fold: stale entry reused after a merge|src/MMRPoseidon2.sol|bytes32 fold = tree.folds[k + 1 + _lowestBit(above)];|bytes32 fold = tree.folds[k];"
  "fold: wrong order|src/MMRPoseidon2.sol|hash_2(tree.hasher, uint256(fold), uint256(newPeak))|hash_2(tree.hasher, uint256(newPeak), uint256(fold))"
  "fold: not stored|src/MMRPoseidon2.sol|        tree.folds[k] = acc;|"
  "fold: next taller peak off by one|src/MMRPoseidon2.sol|tree.folds[k + 1 + _lowestBit(above)]|tree.folds[k + _lowestBit(above)]"
  "hasher sponge IV dropped|src/Poseidon2YulBls12381.sol|s3 := shl(64, shr(5, sub(calldatasize(), 4)))|s3 := 0"
  "guard: any hasher accepted|src/MMRPoseidon2.sol|require(hash_2(hasher_, 1, 2) == HASHER_CHECK, \"MMR:WrongHasher\");|"
  "guard: missing fold read as zero|src/MMRPoseidon2.sol|require(fold != bytes32(0), \"MMR:MissingFold\");|"
)
killed=0; survived=0
for m in "${mutants[@]}"; do
  IFS='|' read -r name f from to <<<"$m"
  restore
  if python3 - "$f" "$from" "$to" <<'PY'
import sys
p, a, b = sys.argv[1:4]
s = open(p).read()
assert s.count(a) == 1, f"anchor not found once: {a}"
open(p, "w").write(s.replace(a, b))
PY
  then :; else echo "ANCHOR NOT FOUND: $name"; exit 1; fi
  if forge test --no-match-contract AppendGas >"$scratch/log" 2>&1; then
    echo "SURVIVED: $name"; survived=$((survived + 1))
  else
    echo "killed:   $name ($(grep -m1 -E '^\[FAIL' "$scratch/log" | cut -c1-90))"; killed=$((killed + 1))
  fi
done
echo "killed=$killed survived=$survived"
