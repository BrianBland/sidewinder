"""Oracle and constant generator for crates/kzg (EIP-4844 point evaluation precompile, 0x0a).

Run: python3 -I crates/kzg/vectors/gen.py [--check-rpc URL ...]
Writes src/constants.rs ([tau]G2 in Montgomery form, the return value), src/ceremony.rs (the 4096
Lagrange G1 points of the same file, compressed, in the order of a blob's elements), src/cells_setup.rs
(scalar field constants, [tau^64]G2 and the first 64 monomial G1 points) and src/vectors.rs.
It loads the pure-Python BLS12-381 of crates/bls12_381/vectors/gen.py by path.
With --check-rpc each precompile vector is sent as eth_call to 0x0a on the endpoint and the
node answer must equal the expected one. Recorded run 2026-12-18: all vectors matched
a Base mainnet node and an Ethereum mainnet node.

Rules (revm-precompile-43.0.3/src/kzg_point_evaluation.rs and kzg_point_evaluation/blst.rs,
EIP-4844):
  Input is exactly 192 bytes: versioned_hash(32) z(32) y(32) commitment(48) proof(48). Gas 50000.
  versioned_hash must equal 0x01 || sha256(commitment)[1..].
  commitment and proof are compressed G1 points (ZCash format: bit 7 of byte 0 set, bit 6
  infinity, bit 5 the larger y), on the curve and in the subgroup. z and y are big endian and < r.
  Accept iff e(commitment - [y]G1, -G2) * e(proof, [tau]G2 - [z]G2) == 1.
  Output: uint256(4096) || uint256(r), 64 bytes. Any failure consumes all gas, returns nothing.

Trusted setup: [tau]G2 is the second G2 point of the official Ethereum KZG ceremony output,
read from c-kzg's trusted_setup.txt (TRUSTED_SETUP_PATHS, sha256 pinned). Checked here:
the first G2 point is the G2 generator, the first monomial G1 point is the G1 generator and
e([tau]G1, G2) == e(G1, [tau]G2). If no copy is on disk the script downloads
https://raw.githubusercontent.com/ethereum/c-kzg-4844/main/src/trusted_setup.txt and requires
the same hash.

Official vectors: OFFICIAL is a machine transcribed subset of the consensus-spec
verify_kzg_proof cases, from ~/.cargo/registry/src/*/kzg-rs-0.2.9/tests/verify_kzg_proof
(a copy of c-kzg-4844 tests/verify_kzg_proof/kzg-mainnet): every case with well sized fields
outside the two big groups, and the first ten of correct_proof and incorrect_proof. Each
expected output is also recomputed by the Python pairing here.
"""

import glob
import hashlib
import importlib.util
import json
import os
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("bls_oracle", os.path.join(HERE, "..", "..", "bls12_381", "vectors", "gen.py"))
bls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bls)

P, R, F1, F2 = bls.P, bls.R, bls.F1, bls.F2

TRUSTED_SETUP_PATHS = [
    "~/.cargo/registry/src/*/c-kzg-2.1.8/src/trusted_setup.txt",
    "~/.cargo/registry/src/*/c-kzg-*/src/trusted_setup.txt",
]
TRUSTED_SETUP_URL = "https://raw.githubusercontent.com/ethereum/c-kzg-4844/main/src/trusted_setup.txt"
TRUSTED_SETUP_SHA256 = "d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7"
FIELD_ELEMENTS_PER_BLOB = 4096
GAS = 50000

OFFICIAL = [
    ("correct_proof_02e696ada7d4631d", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_05c1f3685f3393f0", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_08f9e2f1cb3d39db", "b7f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_0cf79b17cb5f4ea2", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "5eb7004fe57383e6c88b99d839937fddf3f99279353aaf8d5c9a75f91ce33c62", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_177b58dc7a46b08f", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "5eb7004fe57383e6c88b99d839937fddf3f99279353aaf8d5c9a75f91ce33c62", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_1ce8e4f69d5df899", "93efc82d2017e9c57834a1246463e64774e56183bb247c8fc9dd98c56817e878d97b05f5c8d900acf1fbbbca6f146556", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "0000000000000000000000000000000000000000000000000000000000000000", "92c51ff81dd71dab71cefecd79e8274b4b7ba36a0f40e2dc086bc4061c7f63249877db23297212991fd63e07b7ebc348", True),
    ("correct_proof_26b753dec0560daa", "93efc82d2017e9c57834a1246463e64774e56183bb247c8fc9dd98c56817e878d97b05f5c8d900acf1fbbbca6f146556", "0000000000000000000000000000000000000000000000000000000000000000", "73e66878b46ae3705eb6a46a89213de7d3686828bfce5c19400fffff00100001", "b82ded761997f2c6f1bb3db1e1dada2ef06d936551667c82f659b75f99d2da2068b81340823ee4e829a93c9fbed7810d", True),
    ("correct_proof_2b76dc9e3abf42f3", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_31ebd010e6098750", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "1522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9", "a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c", True),
    ("correct_proof_3208425794224c3f", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_twos_poly_05c1f3685f3393f0", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_twos_poly_177b58dc7a46b08f", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "5eb7004fe57383e6c88b99d839937fddf3f99279353aaf8d5c9a75f91ce33c62", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_twos_poly_2b76dc9e3abf42f3", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_twos_poly_395cf6d697d1a743", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_twos_poly_585454b31673dd62", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_twos_poly_a0be66af9a97ea52", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000002", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_zero_poly_02e696ada7d4631d", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_zero_poly_0cf79b17cb5f4ea2", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "5eb7004fe57383e6c88b99d839937fddf3f99279353aaf8d5c9a75f91ce33c62", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_zero_poly_3208425794224c3f", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_zero_poly_3ac8dc31e9aa6a70", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_zero_poly_c3d4322ec17fe7cd", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("correct_proof_point_at_infinity_for_zero_poly_ffa6e97b97146517", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", True),
    ("incorrect_proof_02e696ada7d4631d", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000002", "0000000000000000000000000000000000000000000000000000000000000000", "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", False),
    ("incorrect_proof_05c1f3685f3393f0", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306", "0000000000000000000000000000000000000000000000000000000000000002", "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", False),
    ("incorrect_proof_08f9e2f1cb3d39db", "b7f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", False),
    ("incorrect_proof_0cf79b17cb5f4ea2", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "5eb7004fe57383e6c88b99d839937fddf3f99279353aaf8d5c9a75f91ce33c62", "0000000000000000000000000000000000000000000000000000000000000000", "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", False),
    ("incorrect_proof_177b58dc7a46b08f", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "5eb7004fe57383e6c88b99d839937fddf3f99279353aaf8d5c9a75f91ce33c62", "0000000000000000000000000000000000000000000000000000000000000002", "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", False),
    ("incorrect_proof_1ce8e4f69d5df899", "93efc82d2017e9c57834a1246463e64774e56183bb247c8fc9dd98c56817e878d97b05f5c8d900acf1fbbbca6f146556", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "0000000000000000000000000000000000000000000000000000000000000000", "9779b8337f00de6aeac881256198bd2db2fe95bc3127ad9e6440d9e4d1e785b455f55fcfe80a3434dc40f8e6df85be88", False),
    ("incorrect_proof_26b753dec0560daa", "93efc82d2017e9c57834a1246463e64774e56183bb247c8fc9dd98c56817e878d97b05f5c8d900acf1fbbbca6f146556", "0000000000000000000000000000000000000000000000000000000000000000", "73e66878b46ae3705eb6a46a89213de7d3686828bfce5c19400fffff00100001", "90f53a4837bbde6ab0838fef0c0be5339ab03a78342c221cf6b2d6e465d01a3d47585a808c9d8d25dee885007deeb107", False),
    ("incorrect_proof_2b76dc9e3abf42f3", "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e", "0000000000000000000000000000000000000000000000000000000000000001", "0000000000000000000000000000000000000000000000000000000000000002", "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", False),
    ("incorrect_proof_31ebd010e6098750", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "1522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9", "b9b65c2ebc89e669cf19e82fb178f0d1e9c958edbebe9ead62e97e95e2dcdc4972729fb9661f0cae3532b71b2664a8c1", False),
    ("incorrect_proof_3208425794224c3f", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306", "0000000000000000000000000000000000000000000000000000000000000000", "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb", False),
    ("incorrect_proof_point_at_infinity_392169c16a2e5ef6", "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000", "304962b3598a0adf33189fdfd9789feab1096ff40006900400000003fffffffc", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    ("incorrect_proof_point_at_infinity_3c1e8b38219e3e12", "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06", "0000000000000000000000000000000000000000000000000000000000000000", "50625ad853cc21ba40594f79591e5d35c445ecf9453014da6524c0cf6367c359", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    ("incorrect_proof_point_at_infinity_3c87ec986c2656c2", "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06", "564c0a11a0f704f4fc3e8acfe0f8245f0ad1347b378fbf96e206da11a5d36306", "6d928e13fe443e957d82e3e71d48cb65d51028eb4483e719bf8efcdf12f7c321", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    ("incorrect_proof_point_at_infinity_420f2a187ce77035", "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06", "0000000000000000000000000000000000000000000000000000000000000002", "2bf4e1f980eb94661a21affc4d7e6e56f214fe3e7dc4d20b98c66ffd43cabeb0", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    ("incorrect_proof_point_at_infinity_83e53423a2dd93fe", "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06", "0000000000000000000000000000000000000000000000000000000000000001", "1824b159acc5056f998c4fefecbc4ff55884b7fa0003480200000001fffffffe", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    ("incorrect_proof_point_at_infinity_ed6b180ec759bcf6", "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06", "5eb7004fe57383e6c88b99d839937fddf3f99279353aaf8d5c9a75f91ce33c62", "5ee1e9a4a06a02ca6ea14b0ca73415a8ba0fba888f18dde56df499b480d4b9e0", "c00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    ("invalid_commitment_32afa9561a4b3b91", "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "0000000000000000000000000000000000000000000000000000000000000001", "1824b159acc5056f998c4fefecbc4ff55884b7fa0003480200000001fffffffe", "b0c829a8d2d3405304fecbea193e6c67f7c3912a6adc7c3737ad3f8a3b750425c1531a7426f03033a3994bc82a10609f", None),
    ("invalid_commitment_e9d3e9ec16fbc15f", "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde0", "0000000000000000000000000000000000000000000000000000000000000001", "1824b159acc5056f998c4fefecbc4ff55884b7fa0003480200000001fffffffe", "b0c829a8d2d3405304fecbea193e6c67f7c3912a6adc7c3737ad3f8a3b750425c1531a7426f03033a3994bc82a10609f", None),
    ("invalid_proof_32afa9561a4b3b91", "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06", "0000000000000000000000000000000000000000000000000000000000000001", "1824b159acc5056f998c4fefecbc4ff55884b7fa0003480200000001fffffffe", "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", None),
    ("invalid_proof_e9d3e9ec16fbc15f", "a421e229565952cfff4ef3517100a97da1d4fe57956fa50a442f92af03b1bf37adacc8ad4ed209b31287ea5bb94d9d06", "0000000000000000000000000000000000000000000000000000000000000001", "1824b159acc5056f998c4fefecbc4ff55884b7fa0003480200000001fffffffe", "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde0", None),
    ("invalid_y_35d08d612aad2197", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "0000000000000000000000000000000000000000000000000000000000000001", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43", None),
    ("invalid_y_4aa6def8c35c9097", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "0000000000000000000000000000000000000000000000000000000000000001", "ffffffffffffffffffffffffffffffff00000000000000000000000000000000", "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43", None),
    ("invalid_y_64b9ff2b8f7dddee", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "0000000000000000000000000000000000000000000000000000000000000001", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002", "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43", None),
    ("invalid_y_eb0601fec84cc5e9", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "0000000000000000000000000000000000000000000000000000000000000001", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43", None),
    ("invalid_z_35d08d612aad2197", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "60f840641ec0d0c0d2b77b2d5a393b329442721fad05ab78c7b98f2aa3c20ec9", "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43", None),
    ("invalid_z_4aa6def8c35c9097", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "ffffffffffffffffffffffffffffffff00000000000000000000000000000000", "60f840641ec0d0c0d2b77b2d5a393b329442721fad05ab78c7b98f2aa3c20ec9", "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43", None),
    ("invalid_z_64b9ff2b8f7dddee", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002", "60f840641ec0d0c0d2b77b2d5a393b329442721fad05ab78c7b98f2aa3c20ec9", "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43", None),
    ("invalid_z_eb0601fec84cc5e9", "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7", "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001", "60f840641ec0d0c0d2b77b2d5a393b329442721fad05ab78c7b98f2aa3c20ec9", "b30b3d1e4faccc380557792c9a0374d58fa286f5f75fea48870585393f890909cd3c53cfe4897e799fb211b4be531e43", None),
]


def read_trusted_setup():
    for pattern in TRUSTED_SETUP_PATHS:
        for path in sorted(glob.glob(os.path.expanduser(pattern))):
            data = open(path, "rb").read()
            if hashlib.sha256(data).hexdigest() == TRUSTED_SETUP_SHA256:
                return data.decode()
    data = urllib.request.urlopen(TRUSTED_SETUP_URL, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != TRUSTED_SETUP_SHA256:
        raise SystemExit("trusted setup hash mismatch")
    return data.decode()


def larger(y_top, y_low):
    half = (P - 1) // 2
    return y_top > half or (y_top == 0 and y_low > half)


def g1_decompress(data):
    assert len(data) == 48
    flags = data[0]
    if not flags & 0x80:
        return "bad"
    if flags & 0x40:
        return None if data == b"\xc0" + bytes(47) else "bad"
    x = int.from_bytes(bytes([flags & 0x1F]) + data[1:], "big")
    if x >= P:
        return "bad"
    y = F1.sqrt((x * x * x + bls.B1) % P)
    if y is None:
        return "bad"
    if (y > (P - 1) // 2) != bool(flags & 0x20):
        y = P - y
    return (x, y)


def g2_decompress(data):
    assert len(data) == 96
    flags = data[0]
    assert flags & 0x80 and not flags & 0x40
    x1 = int.from_bytes(bytes([flags & 0x1F]) + data[1:48], "big")
    x0 = int.from_bytes(data[48:], "big")
    assert x0 < P and x1 < P
    x = (x0, x1)
    y = F2.sqrt(F2.add(F2.mul(F2.mul(x, x), x), bls.B2))
    assert y is not None
    if larger(y[1], y[0]) != bool(flags & 0x20):
        y = F2.neg(y)
    return (x, y)


def load_tau_g2():
    lines = read_trusted_setup().split()
    g1_count, g2_count = int(lines[0]), int(lines[1])
    assert (g1_count, g2_count) == (FIELD_ELEMENTS_PER_BLOB, 65)
    body = lines[2:]
    assert len(body) == 2 * g1_count + g2_count
    g2_lines = body[g1_count : g1_count + g2_count]
    g1_monomial = body[g1_count + g2_count :]
    assert all(len(line) == 192 for line in g2_lines) and all(len(line) == 96 for line in g1_monomial)
    assert g2_decompress(bytes.fromhex(g2_lines[0])) == bls.G2_GENERATOR
    assert g1_decompress(bytes.fromhex(g1_monomial[0])) == bls.G1_GENERATOR
    tau_g2 = g2_decompress(bytes.fromhex(g2_lines[1]))
    tau_g1 = g1_decompress(bytes.fromhex(g1_monomial[1]))
    assert bls.g2_on_curve(tau_g2) and bls.g2_in_subgroup(tau_g2)
    assert bls.pairing_product_is_one([(tau_g1, bls.G2_GENERATOR), (bls.ec_neg(F1, bls.G1_GENERATOR), tau_g2)])
    return tau_g2, g2_lines[1]


TAU_G2, TAU_G2_COMPRESSED = load_tau_g2()
RETURN_VALUE = FIELD_ELEMENTS_PER_BLOB.to_bytes(32, "big") + R.to_bytes(32, "big")


def verify(commitment, z, y, proof):
    c = g1_decompress(commitment)
    pi = g1_decompress(proof)
    if c == "bad" or pi == "bad":
        return None
    if not bls.g1_in_subgroup(c) or not bls.g1_in_subgroup(pi):
        return None
    z_int, y_int = int.from_bytes(z, "big"), int.from_bytes(y, "big")
    if z_int >= R or y_int >= R:
        return None
    p_minus_y = bls.ec_add(F1, c, bls.ec_neg(F1, bls.ec_mul(F1, y_int, bls.G1_GENERATOR)))
    x_minus_z = bls.ec_add(F2, TAU_G2, bls.ec_neg(F2, bls.ec_mul(F2, z_int, bls.G2_GENERATOR)))
    return bls.pairing_product_is_one([(p_minus_y, bls.ec_neg(F2, bls.G2_GENERATOR)), (pi, x_minus_z)])


def versioned_hash(commitment):
    return b"\x01" + hashlib.sha256(commitment).digest()[1:]


def precompile(data):
    if len(data) != 192:
        return None
    if versioned_hash(data[96:144]) != data[:32]:
        return None
    if verify(data[96:144], data[32:64], data[64:96], data[144:192]) is True:
        return RETURN_VALUE
    return None


def g1_compress(point):
    if point is None:
        return b"\xc0" + bytes(47)
    out = bytearray(point[0].to_bytes(48, "big"))
    out[0] |= 0x80
    if point[1] > (P - 1) // 2:
        out[0] |= 0x20
    return bytes(out)


def off_subgroup_commitment():
    point = bls.find_g1_curve_point(b"kzg off subgroup")
    assert not bls.g1_in_subgroup(point)
    return g1_compress(point)


def precompile_cases():
    cases = []
    for name, commitment, z, y, proof, _ in OFFICIAL:
        c, zb, yb, pb = (bytes.fromhex(v) for v in (commitment, z, y, proof))
        cases.append(versioned_hash(c) + zb + yb + c + pb)
    good = next(data for data in cases if precompile(data) is not None and data[96] != 0xC0)
    flip = lambda data, index, value: data[:index] + bytes([value]) + data[index + 1 :]
    cases.append(flip(good, 0, 0x00))
    cases.append(flip(good, 0, 0x02))
    cases.append(flip(good, 0, hashlib.sha256(good[96:144]).digest()[0]))
    cases.append(flip(good, 31, good[31] ^ 1))
    cases.append(flip(good, 63, good[63] ^ 1))
    cases.append(flip(good, 95, good[95] ^ 1))
    cases.append(good[:191])
    cases.append(good + b"\x00")
    cases.append(b"")
    cases.append(good[:144])
    z, y, c, pi = good[32:64], good[64:96], good[96:144], good[144:192]
    with_commitment = lambda value: versioned_hash(value) + z + y + value + pi
    cases.append(with_commitment(flip(c, 0, c[0] & 0x7F)))
    cases.append(with_commitment(flip(c, 0, c[0] ^ 0x20)))
    cases.append(with_commitment(flip(c, 0, c[0] | 0x40)))
    cases.append(with_commitment(off_subgroup_commitment()))
    cases.append(with_commitment(b"\x9f" + b"\xff" * 47))
    cases.append(with_commitment(b"\xc0" + bytes(46) + b"\x01"))
    cases.append(with_commitment(b"\xe0" + bytes(47)))
    cases.append(versioned_hash(c) + z + y + c + flip(pi, 0, pi[0] ^ 0x20))
    cases.append(versioned_hash(c) + z + y + c + off_subgroup_commitment())
    cases.append(versioned_hash(c) + R.to_bytes(32, "big") + y + c + pi)
    cases.append(versioned_hash(c) + z + R.to_bytes(32, "big") + c + pi)
    cases.append(versioned_hash(c) + (R - 1).to_bytes(32, "big") + y + c + pi)
    for index in range(3):
        secret_free_y = bls.rand_int(b"kzg y %d" % index, R)
        z_value = bls.rand_int(b"kzg z %d" % index, R)
        constant_commitment = g1_compress(bls.ec_mul(F1, secret_free_y, bls.G1_GENERATOR))
        infinity = b"\xc0" + bytes(47)
        cases.append(versioned_hash(constant_commitment) + z_value.to_bytes(32, "big") + secret_free_y.to_bytes(32, "big") + constant_commitment + infinity)
        cases.append(versioned_hash(constant_commitment) + z_value.to_bytes(32, "big") + ((secret_free_y + 1) % R).to_bytes(32, "big") + constant_commitment + infinity)
    return cases


def rs_bytes(data):
    return "&[" + ", ".join("0x%02x" % b for b in data) + "]"


def rs_array(data):
    return "[" + ", ".join("0x%02x" % b for b in data) + "]"


def fixed_lines(q):
    point = q
    for bit in bin(-bls.X)[3:]:
        for doubling in range(1, -int(bit), -1):
            x, y = point
            if doubling:
                slope = F2.mul(F2.mul(F2.small(3), F2.mul(x, x)), F2.inv(F2.add(y, y)))
                point = bls.ec_double(F2, point)
            else:
                slope = F2.mul(F2.sub(q[1], y), F2.inv(F2.sub(q[0], x)))
                point = bls.ec_add(F2, point, q)
            yield F2.sub(F2.mul(slope, x), y), F2.neg(slope)
    assert point == bls.ec_mul(F2, -bls.X, q)


def emit_lines():
    points = [bls.ec_neg(F2, bls.G2_GENERATOR), TAU_G2]
    pairs = list(zip(*(fixed_lines(q) for q in points), strict=True))
    assert len(pairs) == 68
    out = ["use bls12_381::fp::Fp;", "use bls12_381::fp2::Fp2;", "",
           "pub static LINES: [[[Fp2; 2]; 2]; 68] = ["]
    for pair in pairs:
        out.append("    [")
        for intercept, slope in pair:
            out.append("        [%s, %s]," % (bls.rs_fp2(intercept), bls.rs_fp2(slope)))
        out.append("    ],")
    return "\n".join(out + ["];", ""])


def emit_constants():
    out = [
        "use bls12_381::fp::Fp;",
        "use bls12_381::fp2::Fp2;",
        "use bls12_381::g2::G2Affine;",
        "",
        "pub const POINT_EVALUATION_GAS: u64 = %d;" % GAS,
        "pub const POINT_EVALUATION_INPUT_BYTES: usize = 192;",
        "pub const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;",
        "pub const POINT_EVALUATION_RETURN: [u8; 64] = %s;" % rs_array(RETURN_VALUE),
        "pub const TRUSTED_SETUP_TAU_G2: G2Affine = G2Affine {",
        "    x: %s," % bls.rs_fp2(TAU_G2[0]),
        "    y: %s," % bls.rs_fp2(TAU_G2[1]),
        "    infinity: false,",
        "};",
    ]
    return "\n".join(out) + "\n"


def emit_vectors(cases):
    out = ["pub const VERIFY_CASES: &[([u8; 48], [u8; 32], [u8; 32], [u8; 48], bool)] = &["]
    for name, commitment, z, y, proof, expected in OFFICIAL:
        c, zb, yb, pb = (bytes.fromhex(v) for v in (commitment, z, y, proof))
        mine = verify(c, zb, yb, pb)
        if mine != expected:
            raise SystemExit("python disagrees with official vector " + name)
        out.append("    (%s, %s, %s, %s, %s)," % (rs_array(c), rs_array(zb), rs_array(yb), rs_array(pb), "true" if expected else "false"))
    out.append("];")
    out.append("pub const PRECOMPILE_CASES: &[(&[u8], bool)] = &[")
    for data in cases:
        out.append("    (%s, %s)," % (rs_bytes(data), "true" if precompile(data) is not None else "false"))
    out.append("];")
    out.append("pub const TAU_G2_COMPRESSED: [u8; 96] = %s;" % rs_array(bytes.fromhex(TAU_G2_COMPRESSED)))
    return "\n".join(out) + "\n"


def blob_order(index):
    return int(format(index, "012b")[::-1], 2)


def emit_ceremony():
    lines = read_trusted_setup().split()[2:]
    points = [lines[blob_order(index)] for index in range(FIELD_ELEMENTS_PER_BLOB)]
    total = None
    for text in points:
        total = bls.ec_add(F1, total, g1_decompress(bytes.fromhex(text)))
    assert total == bls.G1_GENERATOR
    out = []
    for part in range(4):
        out.append("pub static POINTS_%d: [[u64; 6]; 1024] = [" % part)
        for text in points[part * 1024 : part * 1024 + 1024]:
            out.append("    [%s]," % ", ".join("0x" + text[at : at + 16] for at in range(0, 96, 16)))
        out.append("];")
    return "\n".join(out) + "\n"


def emit_polynomial():
    monomials = read_trusted_setup().split()[2 + FIELD_ELEMENTS_PER_BLOB + 65 :]
    coefficients = [int.from_bytes(hashlib.sha512(b"kzg blob %d" % index).digest(), "big") % R for index in range(8)]
    commitment = None
    for coefficient, text in zip(coefficients, monomials):
        commitment = bls.ec_add(F1, commitment, bls.ec_mul(F1, coefficient, g1_decompress(bytes.fromhex(text))))
    root = pow(7, (R - 1) // FIELD_ELEMENTS_PER_BLOB, R)
    out = ["pub const POLYNOMIAL: [[u8; 32]; 8] = ["]
    out += ["    %s," % rs_array(coefficient.to_bytes(32, "big")) for coefficient in coefficients]
    out.append("];")
    out.append("pub const POLYNOMIAL_COMMITMENT: [u8; 48] = %s;" % rs_array(g1_compress(commitment)))
    out.append("pub const ROOT_OF_UNITY: [u8; 32] = %s;" % rs_array(root.to_bytes(32, "big")))
    return "\n".join(out) + "\n"


def limbs(value):
    return "[" + ", ".join("0x%016x" % (value >> 64 * at & 2**64 - 1) for at in range(4)) + "]"


def emit_cells_setup():
    words = read_trusted_setup().split()[2 + FIELD_ELEMENTS_PER_BLOB:]
    root = pow(7, (R - 1) // (2 * FIELD_ELEMENTS_PER_BLOB), R)
    assert pow(root, FIELD_ELEMENTS_PER_BLOB, R) == R - 1
    out = ["pub const MODULUS: [u64; 4] = %s;" % limbs(R),
           "pub const MODULUS_INVERSE: u64 = 0x%016x;" % (-pow(R, -1, 2**64) % 2**64),
           "pub const ONE: [u64; 4] = %s;" % limbs(2**256 % R),
           "pub const R_SQUARED: [u64; 4] = %s;" % limbs(2**512 % R),
           "pub const GENERATOR: [u64; 4] = %s;" % limbs(7 * 2**256 % R),
           "pub const ROOT: [u64; 4] = %s;" % limbs(root * 2**256 % R),
           "pub const TAU_64: [u8; 96] = %s;" % rs_array(bytes.fromhex(words[64])),
           "pub static MONOMIALS: [[u8; 48]; 64] = ["]
    out += ["    %s," % rs_array(bytes.fromhex(text)) for text in words[65:129]]
    return "\n".join(out + ["];", ""])


def emit_cells():
    monomials = [g1_decompress(bytes.fromhex(text)) for text in read_trusted_setup().split()[2 + FIELD_ELEMENTS_PER_BLOB + 65:][:136]]
    root = pow(7, (R - 1) // (2 * FIELD_ELEMENTS_PER_BLOB), R)
    out = ["pub const CELL_POLYNOMIALS: [[[u8; 32]; 3]; 2] = ["]
    polynomials = []
    for blob in range(2):
        terms = {at: int.from_bytes(hashlib.sha512(b"kzg cell %d %d" % (blob, at)).digest(), "big") % R for at in (0, 65, 130)}
        polynomials.append(terms)
        out.append("    [%s]," % ", ".join(rs_array(value.to_bytes(32, "big")) for value in terms.values()))
    out += ["];", "pub const CELL_COMMITMENTS: [[u8; 48]; 2] = ["]
    for terms in polynomials:
        total = None
        for at, value in terms.items():
            total = bls.ec_add(F1, total, bls.ec_mul(F1, value, monomials[at]))
        out.append("    %s," % rs_array(g1_compress(total)))
    out += ["];", "pub const CELL_PROOFS: [(usize, [[u8; 48]; 2]); 3] = ["]
    for column in (0, 5, 127):
        shift = pow(root, int(format(column, "07b")[::-1], 2) * 64, R)
        proofs = []
        for terms in polynomials:
            rest, total = dict(terms), None
            for at in (130, 65):
                value = rest.pop(at)
                while at >= 64:
                    total = bls.ec_add(F1, total, bls.ec_mul(F1, value, monomials[at - 64]))
                    at -= 64
                    value = value * shift % R
            proofs.append(rs_array(g1_compress(total)))
        out.append("    (%d, [%s])," % (column, ", ".join(proofs)))
    out += ["];", "pub const BLOB_PROOFS: [[u8; 48]; 2] = ["]
    small = pow(7, (R - 1) // FIELD_ELEMENTS_PER_BLOB, R)
    for terms in polynomials:
        total = None
        for at, value in terms.items():
            total = bls.ec_add(F1, total, bls.ec_mul(F1, value, monomials[at]))
        blob = b"".join((sum(value * pow(small, blob_order(index) * at, R) for at, value in terms.items()) % R).to_bytes(32, "big") for index in range(FIELD_ELEMENTS_PER_BLOB))
        z = int.from_bytes(hashlib.sha256(b"FSBLOBVERIFY_V1_" + FIELD_ELEMENTS_PER_BLOB.to_bytes(16, "big") + blob + g1_compress(total)).digest(), "big") % R
        quotient, carry = None, 0
        for at in range(130, 0, -1):
            carry = (carry * z + terms.get(at, 0)) % R
            quotient = bls.ec_add(F1, quotient, bls.ec_mul(F1, carry, monomials[at - 1]))
        out.append("    %s," % rs_array(g1_compress(quotient)))
    return "\n".join(out + ["];", ""])


def check_rpc(url, cases):
    for index, data in enumerate(cases):
        if bls.rpc_call(url, 0x0A, data) != precompile(data):
            raise SystemExit("mismatch against %s at case %d" % (url, index))
    print("rpc check ok: %d cases against %s" % (len(cases), url))


def main():
    cases = precompile_cases()
    with open(os.path.join(HERE, "..", "src", "lines.rs"), "w") as f:
        f.write(emit_lines())
    with open(os.path.join(HERE, "..", "src", "constants.rs"), "w") as f:
        f.write(emit_constants())
    with open(os.path.join(HERE, "..", "src", "vectors.rs"), "w") as f:
        f.write(emit_vectors(cases) + emit_polynomial() + emit_cells())
    with open(os.path.join(HERE, "..", "src", "ceremony.rs"), "w") as f:
        f.write(emit_ceremony())
    with open(os.path.join(HERE, "..", "src", "cells_setup.rs"), "w") as f:
        f.write(emit_cells_setup())
    arguments = sys.argv[1:]
    while arguments:
        if arguments[0] == "--check-rpc":
            check_rpc(arguments[1], cases)
            arguments = arguments[2:]
        else:
            raise SystemExit("unknown argument " + arguments[0])


if __name__ == "__main__":
    main()
