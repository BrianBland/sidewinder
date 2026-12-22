"""Oracle and constant generator for crates/bls12_381 (EIP-2537 precompiles).

Run: python3 -I crates/bls12_381/vectors/gen.py [--check-rpc URL ...]
Writes src/constants.rs (field, curve, isogeny, gas constants in Montgomery form)
and src/vectors.rs (test vectors, cfg(test) through the mod declaration).
With --check-rpc every precompile vector is also sent as eth_call to the given
JSON-RPC endpoints (read only) and the node answer must equal the pure-Python
answer. Recorded run 2026-12-18: all vectors matched http://localhost:18545
(Base mainnet, base/base 0558628) and http://localhost:8545 (Ethereum L1).

Sources read for the rules (all on disk):
  revm-precompile-43.0.3/src/bls12_381_const.rs      gas numbers, discount tables, lengths
  revm-precompile-43.0.3/src/bls12_381_utils.rs      msm_required_gas
  revm-precompile-43.0.3/src/bls12_381/*.rs          per precompile flow, blst backend
  ~/eth/base/base/crates/common/precompiles/src/bls12_381.rs, provider.rs   Base caps
  ark-bls12-381-0.6.0/src/curves/{g1,g2,g1_swu_iso,g2_swu_iso}.rs   generators, RFC 9380 isogeny
      coefficients (machine transcribed below, checked here: the isogenies map the
      SWU curves onto E and E', and the RFC 9380 NU vectors below reproduce)
  blst hash_to_curve vectors BLS12381G{1,2}_XMD_SHA-256_SSWU_NU_.json (RFC 9380 appendix J.9.2, J.10.2),
      found at <guillotine checkout>/lib/voltaire/lib/c-kzg-4844/blst/bindings/vectors/hash_to_curve

Rules (Prague = Osaka for these precompiles; Base enables them at Isthmus):
  Addresses 0x0b G1ADD, 0x0c G1MSM, 0x0d G2ADD, 0x0e G2MSM, 0x0f PAIRING_CHECK,
  0x10 MAP_FP_TO_G1, 0x11 MAP_FP2_TO_G2.
  Fp element: 64 bytes big endian, top 16 bytes zero, value < p. Fp2: c0 then c1.
  G1 point: x, y (128 bytes). G2 point: x.c0, x.c1, y.c0, y.c1 (256 bytes).
  Infinity is all zeros. Any other point has to be on the curve.
  G1ADD: input exactly 256 bytes, gas 375, no subgroup check. Output 128 bytes.
  G2ADD: input exactly 512 bytes, gas 600, no subgroup check. Output 256 bytes.
  G1MSM: input k*160 bytes, k >= 1 (point, 32 byte big endian scalar, any 256 bit value).
      gas = k * 12000 * discount_g1[min(k, 128) - 1] // 1000. Every point is subgroup
      checked, also one with a zero scalar.
  G2MSM: input k*288 bytes, k >= 1. gas = k * 22500 * discount_g2[min(k, 128) - 1] // 1000.
  PAIRING_CHECK: input k*384 bytes, k >= 1 (G1 point, G2 point). gas = 32600*k + 37700.
      Every point is subgroup checked, also when its partner is infinity. Output 32 bytes,
      last byte 1 if the product of pairings is one, else 0. Pairs with an infinity are skipped.
  MAP_FP_TO_G1: input 64 bytes, gas 5500. MAP_FP2_TO_G2: input 128 bytes, gas 23800.
      RFC 9380 map_to_curve (simplified SWU, 11-isogeny or 3-isogeny) then clear_cofactor.
      No hashing.
  Any failure consumes all gas and returns nothing.
  Base input caps (input.len() > cap fails), base/base crates/common/precompiles/src/bls12_381.rs:
      Isthmus: G1MSM 513760, G2MSM 488448, PAIRING 235008.
      Jovian and later (Azul, ...): G1MSM 288960, G2MSM 278784, PAIRING 156672.
"""

import hashlib
import json
import os
import sys
import urllib.request
from math import gcd

HERE = os.path.dirname(os.path.abspath(__file__))

X = -0xD201000000010000
R = X**4 - X**2 + 1
P = (X - 1) ** 2 * R // 3 + X
assert (X - 1) ** 2 * R % 3 == 0
RFC_FIELD_P = 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
assert P == RFC_FIELD_P
assert P % 4 == 3
H1 = (X - 1) ** 2 // 3
assert P + 1 - (X + 1) == H1 * R

G1_ADD_GAS = 375
G2_ADD_GAS = 600
G1_MSM_BASE_GAS = 12000
G2_MSM_BASE_GAS = 22500
MSM_MULTIPLIER = 1000
PAIRING_PER_PAIR_GAS = 32600
PAIRING_BASE_GAS = 37700
MAP_FP_TO_G1_GAS = 5500
MAP_FP2_TO_G2_GAS = 23800
ISTHMUS_CAPS = (513760, 488448, 235008)
JOVIAN_CAPS = (288960, 278784, 156672)

DISCOUNT_G1 = [
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665,
    661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615,
    613, 611, 609, 608, 606, 604, 603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585,
    584, 582, 581, 580, 579, 577, 576, 575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563,
    562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545,
    544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531, 530, 529,
    528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
]
DISCOUNT_G2 = [
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717, 711, 704,
    699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646, 643, 640, 637, 634, 632,
    629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607, 606, 604, 602, 600, 598, 597, 595, 593,
    592, 590, 589, 587, 586, 584, 583, 582, 580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568,
    567, 566, 565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549,
    548, 547, 546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535, 534,
    533, 532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524,
]
assert len(DISCOUNT_G1) == 128 and len(DISCOUNT_G2) == 128

G1_GENERATOR = (
    3685416753713387016781088315183077757961620795782546409894578378688607592378376318836054947676345821548104185464507,
    1339506544944476473020471379941921221584933875938349620426543736416511423956333506472724655353366534992391756441569,
)
G2_GENERATOR = (
    (
        352701069587466618187139116011060144890029952792775240219908644239793785735715026873347600343865175952761926303160,
        3059144344244213709971259814753781636986470325476647558659373206291635324768958432433509563104347017837885763365758,
    ),
    (
        1985150602287291935568054521177171638300868978215655730859378665066344726373823718423869104263333984641494340347905,
        927553665492332455747201965776037880757740193453592970025027978793976877002675564980949289727957565575433344219582,
    ),
)

ISO_G1_X_MAP_NUMERATOR = [
    0x11a05f2b1e833340b809101dd99815856b303e88a2d7005ff2627b56cdb4e2c85610c2d5f2e62d6eaeac1662734649b7,
    0x17294ed3e943ab2f0588bab22147a81c7c17e75b2f6a8417f565e33c70d1e86b4838f2a6f318c356e834eef1b3cb83bb,
    0xd54005db97678ec1d1048c5d10a9a1bce032473295983e56878e501ec68e25c958c3e3d2a09729fe0179f9dac9edcb0,
    0x1778e7166fcc6db74e0609d307e55412d7f5e4656a8dbf25f1b33289f1b330835336e25ce3107193c5b388641d9b6861,
    0xe99726a3199f4436642b4b3e4118e5499db995a1257fb3f086eeb65982fac18985a286f301e77c451154ce9ac8895d9,
    0x1630c3250d7313ff01d1201bf7a74ab5db3cb17dd952799b9ed3ab9097e68f90a0870d2dcae73d19cd13c1c66f652983,
    0xd6ed6553fe44d296a3726c38ae652bfb11586264f0f8ce19008e218f9c86b2a8da25128c1052ecaddd7f225a139ed84,
    0x17b81e7701abdbe2e8743884d1117e53356de5ab275b4db1a682c62ef0f2753339b7c8f8c8f475af9ccb5618e3f0c88e,
    0x80d3cf1f9a78fc47b90b33563be990dc43b756ce79f5574a2c596c928c5d1de4fa295f296b74e956d71986a8497e317,
    0x169b1f8e1bcfa7c42e0c37515d138f22dd2ecb803a0c5c99676314baf4bb1b7fa3190b2edc0327797f241067be390c9e,
    0x10321da079ce07e272d8ec09d2565b0dfa7dccdde6787f96d50af36003b14866f69b771f8c285decca67df3f1605fb7b,
    0x6e08c248e260e70bd1e962381edee3d31d79d7e22c837bc23c0bf1bc24c6b68c24b1b80b64d391fa9c8ba2e8ba2d229,
]
ISO_G1_X_MAP_DENOMINATOR = [
    0x8ca8d548cff19ae18b2e62f4bd3fa6f01d5ef4ba35b48ba9c9588617fc8ac62b558d681be343df8993cf9fa40d21b1c,
    0x12561a5deb559c4348b4711298e536367041e8ca0cf0800c0126c2588c48bf5713daa8846cb026e9e5c8276ec82b3bff,
    0xb2962fe57a3225e8137e629bff2991f6f89416f5a718cd1fca64e00b11aceacd6a3d0967c94fedcfcc239ba5cb83e19,
    0x3425581a58ae2fec83aafef7c40eb545b08243f16b1655154cca8abc28d6fd04976d5243eecf5c4130de8938dc62cd8,
    0x13a8e162022914a80a6f1d5f43e7a07dffdfc759a12062bb8d6b44e833b306da9bd29ba81f35781d539d395b3532a21e,
    0xe7355f8e4e667b955390f7f0506c6e9395735e9ce9cad4d0a43bcef24b8982f7400d24bc4228f11c02df9a29f6304a5,
    0x772caacf16936190f3e0c63e0596721570f5799af53a1894e2e073062aede9cea73b3538f0de06cec2574496ee84a3a,
    0x14a7ac2a9d64a8b230b3f5b074cf01996e7f63c21bca68a81996e1cdf9822c580fa5b9489d11e2d311f7d99bbdcc5a5e,
    0xa10ecf6ada54f825e920b3dafc7a3cce07f8d1d7161366b74100da67f39883503826692abba43704776ec3a79a1d641,
    0x95fc13ab9e92ad4476d6e3eb3a56680f682b4ee96f7d03776df533978f31c1593174e4b4b7865002d6384d168ecdd0a,
    0x1,
]
ISO_G1_Y_MAP_NUMERATOR = [
    0x90d97c81ba24ee0259d1f094980dcfa11ad138e48a869522b52af6c956543d3cd0c7aee9b3ba3c2be9845719707bb33,
    0x134996a104ee5811d51036d776fb46831223e96c254f383d0f906343eb67ad34d6c56711962fa8bfe097e75a2e41c696,
    0xcc786baa966e66f4a384c86a3b49942552e2d658a31ce2c344be4b91400da7d26d521628b00523b8dfe240c72de1f6,
    0x1f86376e8981c217898751ad8746757d42aa7b90eeb791c09e4a3ec03251cf9de405aba9ec61deca6355c77b0e5f4cb,
    0x8cc03fdefe0ff135caf4fe2a21529c4195536fbe3ce50b879833fd221351adc2ee7f8dc099040a841b6daecf2e8fedb,
    0x16603fca40634b6a2211e11db8f0a6a074a7d0d4afadb7bd76505c3d3ad5544e203f6326c95a807299b23ab13633a5f0,
    0x4ab0b9bcfac1bbcb2c977d027796b3ce75bb8ca2be184cb5231413c4d634f3747a87ac2460f415ec961f8855fe9d6f2,
    0x987c8d5333ab86fde9926bd2ca6c674170a05bfe3bdd81ffd038da6c26c842642f64550fedfe935a15e4ca31870fb29,
    0x9fc4018bd96684be88c9e221e4da1bb8f3abd16679dc26c1e8b6e6a1f20cabe69d65201c78607a360370e577bdba587,
    0xe1bba7a1186bdb5223abde7ada14a23c42a0ca7915af6fe06985e7ed1e4d43b9b3f7055dd4eba6f2bafaaebca731c30,
    0x19713e47937cd1be0dfd0b8f1d43fb93cd2fcbcb6caf493fd1183e416389e61031bf3a5cce3fbafce813711ad011c132,
    0x18b46a908f36f6deb918c143fed2edcc523559b8aaf0c2462e6bfe7f911f643249d9cdf41b44d606ce07c8a4d0074d8e,
    0xb182cac101b9399d155096004f53f447aa7b12a3426b08ec02710e807b4633f06c851c1919211f20d4c04f00b971ef8,
    0x245a394ad1eca9b72fc00ae7be315dc757b3b080d4c158013e6632d3c40659cc6cf90ad1c232a6442d9d3f5db980133,
    0x5c129645e44cf1102a159f748c4a3fc5e673d81d7e86568d9ab0f5d396a7ce46ba1049b6579afb7866b1e715475224b,
    0x15e6be4e990f03ce4ea50b3b42df2eb5cb181d8f84965a3957add4fa95af01b2b665027efec01c7704b456be69c8b604,
]
ISO_G1_Y_MAP_DENOMINATOR = [
    0x16112c4c3a9c98b252181140fad0eae9601a6de578980be6eec3232b5be72e7a07f3688ef60c206d01479253b03663c1,
    0x1962d75c2381201e1a0cbd6c43c348b885c84ff731c4d59ca4a10356f453e01f78a4260763529e3532f6102c2e49a03d,
    0x58df3306640da276faaae7d6e8eb15778c4855551ae7f310c35a5dd279cd2eca6757cd636f96f891e2538b53dbf67f2,
    0x16b7d288798e5395f20d23bf89edb4d1d115c5dbddbcd30e123da489e726af41727364f2c28297ada8d26d98445f5416,
    0xbe0e079545f43e4b00cc912f8228ddcc6d19c9f0f69bbb0542eda0fc9dec916a20b15dc0fd2ededda39142311a5001d,
    0x8d9e5297186db2d9fb266eaac783182b70152c65550d881c5ecd87b6f0f5a6449f38db9dfa9cce202c6477faaf9b7ac,
    0x166007c08a99db2fc3ba8734ace9824b5eecfdfa8d0cf8ef5dd365bc400a0051d5fa9c01a58b1fb93d1a1399126a775c,
    0x16a3ef08be3ea7ea03bcddfabba6ff6ee5a4375efa1f4fd7feb34fd206357132b920f5b00801dee460ee415a15812ed9,
    0x1866c8ed336c61231a1be54fd1d74cc4f9fb0ce4c6af5920abc5750c4bf39b4852cfe2f7bb9248836b233d9d55535d4a,
    0x167a55cda70a6e1cea820597d94a84903216f763e13d87bb5308592e7ea7d4fbc7385ea3d529b35e346ef48bb8913f55,
    0x4d2f259eea405bd48f010a01ad2911d9c6dd039bb61a6290e591b36e636a5c871a5c29f4f83060400f8b49cba8f6aa8,
    0xaccbb67481d033ff5852c1e48c50c477f94ff8aefce42d28c0f9a88cea7913516f968986f7ebbea9684b529e2561092,
    0xad6b9514c767fe3c3613144b45f1496543346d98adf02267d5ceef9a00d9b8693000763e3b90ac11e99b138573345cc,
    0x2660400eb2e4f3b628bdd0d53cd76f2bf565b94e72927c1cb748df27942480e420517bd8714cc80d1fadc1326ed06f7,
    0xe0fa1d816ddc03e6b24255e0d7819c171c40f65e273b853324efcd6356caa205ca2f570f13497804415473a1d634b8f,
    0x1,
]
ISO_G1_A = 0x144698a3b8e9433d693a02c96d4982b0ea985383ee66a8d8e8981aefd881ac98936f8da0e0f97f5cf428082d584c1d
ISO_G1_B = 0x12e2908d11688030018b12e8753eee3b2016c1f0f24f4070a0b9c14fcef35ef55a23215a316ceaa5d1cc48e98e172be0
ISO_G2_X_MAP_NUMERATOR = [
    (0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97d6, 0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97d6),
    (0x0, 0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71a),
    (0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71e, 0x8ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaa9354ffffffffe38d),
    (0x171d6541fa38ccfaed6dea691f5fb614cb14b4e7f4e810aa22d6108f142b85757098e38d0f671c7188e2aaaaaaaa5ed1, 0x0),
]
ISO_G2_X_MAP_DENOMINATOR = [
    (0x0, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa63),
    (0xc, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa9f),
    (0x1, 0x0),
]
ISO_G2_Y_MAP_NUMERATOR = [
    (0x1530477c7ab4113b59a4c18b076d11930f7da5d4a07f649bf54439d87d27e500fc8c25ebf8c92f6812cfc71c71c6d706, 0x1530477c7ab4113b59a4c18b076d11930f7da5d4a07f649bf54439d87d27e500fc8c25ebf8c92f6812cfc71c71c6d706),
    (0x0, 0x5c759507e8e333ebb5b7a9a47d7ed8532c52d39fd3a042a88b58423c50ae15d5c2638e343d9c71c6238aaaaaaaa97be),
    (0x11560bf17baa99bc32126fced787c88f984f87adf7ae0c7f9a208c6b4f20a4181472aaa9cb8d555526a9ffffffffc71c, 0x8ab05f8bdd54cde190937e76bc3e447cc27c3d6fbd7063fcd104635a790520c0a395554e5c6aaaa9354ffffffffe38f),
    (0x124c9ad43b6cf79bfbf7043de3811ad0761b0f37a1e26286b0e977c69aa274524e79097a56dc4bd9e1b371c71c718b10, 0x0),
]
ISO_G2_Y_MAP_DENOMINATOR = [
    (0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa8fb, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa8fb),
    (0x0, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffa9d3),
    (0x12, 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaa99),
    (0x1, 0x0),
]


class F1:
    zero = 0
    one = 1

    @staticmethod
    def add(a, b):
        return (a + b) % P

    @staticmethod
    def sub(a, b):
        return (a - b) % P

    @staticmethod
    def mul(a, b):
        return a * b % P

    @staticmethod
    def neg(a):
        return -a % P

    @staticmethod
    def inv(a):
        return pow(a, -1, P)

    @staticmethod
    def small(n):
        return n % P

    @staticmethod
    def is_square(a):
        return a == 0 or pow(a, (P - 1) // 2, P) == 1

    @staticmethod
    def sqrt(a):
        root = pow(a, (P + 1) // 4, P)
        return root if root * root % P == a else None

    @staticmethod
    def sgn0(a):
        return a & 1


class F2:
    zero = (0, 0)
    one = (1, 0)

    @staticmethod
    def add(a, b):
        return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)

    @staticmethod
    def sub(a, b):
        return ((a[0] - b[0]) % P, (a[1] - b[1]) % P)

    @staticmethod
    def mul(a, b):
        return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)

    @staticmethod
    def neg(a):
        return (-a[0] % P, -a[1] % P)

    @staticmethod
    def inv(a):
        norm_inverse = pow(a[0] * a[0] + a[1] * a[1], -1, P)
        return (a[0] * norm_inverse % P, -a[1] * norm_inverse % P)

    @staticmethod
    def small(n):
        return (n % P, 0)

    @staticmethod
    def is_square(a):
        return F1.is_square((a[0] * a[0] + a[1] * a[1]) % P)

    @staticmethod
    def sqrt(a):
        if a[1] == 0:
            root = F1.sqrt(a[0])
            if root is not None:
                return (root, 0)
            return (0, F1.sqrt(-a[0] % P))
        norm_root = F1.sqrt((a[0] * a[0] + a[1] * a[1]) % P)
        if norm_root is None:
            return None
        half = pow(2, -1, P)
        delta = (a[0] + norm_root) * half % P
        real = F1.sqrt(delta)
        if real is None:
            real = F1.sqrt((a[0] - norm_root) * half % P)
        imaginary = a[1] * pow(2 * real, -1, P) % P
        root = (real, imaginary)
        assert F2.mul(root, root) == a
        return root

    @staticmethod
    def sgn0(a):
        return (a[0] & 1) | ((1 if a[0] == 0 else 0) & (a[1] & 1))


def fpow(F, a, e):
    result = F.one
    for bit in bin(e)[2:]:
        result = F.mul(result, result)
        if bit == "1":
            result = F.mul(result, a)
    return result


XI = (1, 1)
B1 = 4
B2 = F2.mul(F2.small(4), XI)


def poly_trim(a):
    a = list(a)
    while a and a[-1] == 0:
        a.pop()
    return a


def poly_divmod(a, b):
    a = poly_trim(a)
    quotient = [0] * max(len(a) - len(b) + 1, 1)
    lead_inverse = pow(b[-1], -1, P)
    while len(a) >= len(b):
        shift = len(a) - len(b)
        factor = a[-1] * lead_inverse % P
        quotient[shift] = factor
        for i, coefficient in enumerate(b):
            a[shift + i] = (a[shift + i] - factor * coefficient) % P
        a = poly_trim(a)
    return poly_trim(quotient), a


def poly_mul(a, b):
    if not a or not b:
        return []
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] += x * y
    return poly_trim([c % P for c in out])


def poly_sub(a, b):
    n = max(len(a), len(b))
    a = list(a) + [0] * (n - len(a))
    b = list(b) + [0] * (n - len(b))
    return poly_trim([(x - y) % P for x, y in zip(a, b)])


F12_MODULUS = [2, 0, 0, 0, 0, 0, P - 2, 0, 0, 0, 0, 0, 1]


class F12:
    zero = (0,) * 12
    one = (1,) + (0,) * 11

    @staticmethod
    def add(a, b):
        return tuple((x + y) % P for x, y in zip(a, b))

    @staticmethod
    def sub(a, b):
        return tuple((x - y) % P for x, y in zip(a, b))

    @staticmethod
    def neg(a):
        return tuple(-x % P for x in a)

    @staticmethod
    def mul(a, b):
        wide = [0] * 23
        for i in range(12):
            x = a[i]
            if x:
                for j in range(12):
                    wide[i + j] += x * b[j]
        for i in range(22, 11, -1):
            top = wide[i]
            wide[i - 6] += 2 * top
            wide[i - 12] -= 2 * top
        return tuple(c % P for c in wide[:12])

    @staticmethod
    def inv(a):
        r0, r1 = list(F12_MODULUS), poly_trim(a)
        t0, t1 = [], [1]
        while len(r1) > 1:
            quotient, remainder = poly_divmod(r0, r1)
            r0, r1 = r1, remainder
            t0, t1 = t1, poly_sub(t0, poly_mul(quotient, t1))
        assert len(r1) == 1
        scale = pow(r1[0], -1, P)
        out = [c * scale % P for c in t1]
        return tuple(out + [0] * (12 - len(out)))

    @staticmethod
    def small(n):
        return (n % P,) + (0,) * 11

    @staticmethod
    def from_fp2(a):
        return ((a[0] - a[1]) % P, 0, 0, 0, 0, 0, a[1], 0, 0, 0, 0, 0)


def ec_double(F, point):
    if point is None:
        return None
    x, y = point
    if y == F.zero:
        return None
    slope = F.mul(F.mul(F.small(3), F.mul(x, x)), F.inv(F.add(y, y)))
    x3 = F.sub(F.mul(slope, slope), F.add(x, x))
    return (x3, F.sub(F.mul(slope, F.sub(x, x3)), y))


def ec_add(F, a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0]:
        if a[1] == b[1]:
            return ec_double(F, a)
        return None
    slope = F.mul(F.sub(b[1], a[1]), F.inv(F.sub(b[0], a[0])))
    x3 = F.sub(F.sub(F.mul(slope, slope), a[0]), b[0])
    return (x3, F.sub(F.mul(slope, F.sub(a[0], x3)), a[1]))


def ec_neg(F, a):
    return None if a is None else (a[0], F.neg(a[1]))


def ec_mul(F, k, point):
    if k < 0:
        return ec_mul(F, -k, ec_neg(F, point))
    result = None
    for bit in bin(k)[2:]:
        result = ec_double(F, result)
        if bit == "1":
            result = ec_add(F, result, point)
    return result


def on_curve(F, b, point):
    if point is None:
        return True
    x, y = point
    return F.mul(y, y) == F.add(F.mul(F.mul(x, x), x), b)


def g1_on_curve(point):
    return on_curve(F1, B1, point)


def g2_on_curve(point):
    return on_curve(F2, B2, point)


def g1_in_subgroup(point):
    return ec_mul(F1, R, point) is None


def g2_in_subgroup(point):
    return ec_mul(F2, R, point) is None


assert g1_on_curve(G1_GENERATOR) and g1_in_subgroup(G1_GENERATOR)
assert g2_on_curve(G2_GENERATOR) and g2_in_subgroup(G2_GENERATOR)


def twist_order():
    trace = X + 1
    trace2 = trace * trace - 2 * P
    f_squared = (4 * P * P - trace2 * trace2) // 3
    f = int_sqrt(f_squared)
    assert f * f == f_squared
    probe = find_g2_curve_point(b"order probe")
    found = []
    for sign_t in (1, -1):
        for sign_f in (1, -1):
            for numerator in (sign_t * trace2 + sign_f * 3 * f, 2 * sign_t * trace2):
                if numerator % 2 == 0:
                    n = P * P + 1 - numerator // 2
                    if n % R == 0 and ec_mul(F2, n, probe) is None and n not in found:
                        found.append(n)
    assert len(found) == 1
    return found[0]


def int_sqrt(n):
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y


def stream(tag, count):
    out = b""
    counter = 0
    while len(out) < count:
        out += hashlib.sha256(tag + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:count]


def rand_int(tag, bound):
    return int.from_bytes(stream(tag, 64), "big") % bound


def find_g1_curve_point(tag):
    x = rand_int(tag, P)
    while True:
        y = F1.sqrt((x * x * x + B1) % P)
        if y is not None:
            return (x, y)
        x = (x + 1) % P


def find_g2_curve_point(tag):
    x = (rand_int(tag + b"0", P), rand_int(tag + b"1", P))
    while True:
        rhs = F2.add(F2.mul(F2.mul(x, x), x), B2)
        if F2.is_square(rhs):
            return (x, F2.sqrt(rhs))
        x = ((x[0] + 1) % P, x[1])


TWIST_ORDER = twist_order()
H2 = TWIST_ORDER // R
assert H2 * 9 == X**8 - 4 * X**7 + 5 * X**6 - 4 * X**4 + 6 * X**3 - 4 * X**2 - 4 * X + 13
H_EFF_G1 = 1 - X
H_EFF_G2 = H2 * (3 * X * X - 3)
assert H_EFF_G1 == 0xD201000000010001


assert gcd(H1, R) == 1 and gcd(H2, R) == 1
assert gcd(H1, H2) == 1
assert P - X == H1 * R

BETA_CANDIDATES = [b for b in (fpow(F1, 2, (P - 1) // 3), fpow(F1, fpow(F1, 2, (P - 1) // 3), 2)) if b != 1]
assert len(BETA_CANDIDATES) == 2


def pick_beta():
    target = ec_mul(F1, -X * X, G1_GENERATOR)
    chosen = [b for b in BETA_CANDIDATES if (b * G1_GENERATOR[0] % P, G1_GENERATOR[1]) == target]
    assert len(chosen) == 1
    return chosen[0]


BETA = pick_beta()
assert (-X * X) ** 2 + (-X * X) + 1 == R

PSI_X = F2.inv(fpow(F2, XI, (P - 1) // 3))
PSI_Y = F2.inv(fpow(F2, XI, (P - 1) // 2))


def conj(a):
    return (a[0], -a[1] % P)


def psi(point):
    if point is None:
        return None
    return (F2.mul(conj(point[0]), PSI_X), F2.mul(conj(point[1]), PSI_Y))


assert psi(G2_GENERATOR) == ec_mul(F2, X, G2_GENERATOR)
assert g2_on_curve(psi(find_g2_curve_point(b"psi probe")))


def g1_fast_subgroup(point):
    if point is None:
        return True
    return (BETA * point[0] % P, point[1]) == ec_mul(F1, -X * X, point)


def g2_fast_subgroup(point):
    return psi(point) == ec_mul(F2, X, point)


def clear_cofactor_g2_fast(point):
    t1 = ec_mul(F2, X, point)
    t2 = psi(point)
    t3 = psi(psi(ec_double(F2, point)))
    t3 = ec_add(F2, t3, ec_neg(F2, t2))
    t2 = ec_add(F2, t1, t2)
    t2 = ec_mul(F2, X, t2)
    t3 = ec_add(F2, t3, t2)
    t3 = ec_add(F2, t3, ec_neg(F2, t1))
    return ec_add(F2, t3, ec_neg(F2, point))


def poly_eval(F, coefficients, x):
    result = F.zero
    for coefficient in reversed(coefficients):
        result = F.add(F.mul(result, x), coefficient)
    return result


def sswu(F, a, b, z, u):
    u2 = F.mul(u, u)
    zu2 = F.mul(z, u2)
    tv1 = F.add(F.mul(zu2, zu2), zu2)
    if tv1 == F.zero:
        x1 = F.mul(b, F.inv(F.mul(z, a)))
    else:
        x1 = F.mul(F.mul(F.neg(b), F.inv(a)), F.add(F.one, F.inv(tv1)))
    gx1 = F.add(F.add(F.mul(F.mul(x1, x1), x1), F.mul(a, x1)), b)
    x2 = F.mul(zu2, x1)
    gx2 = F.add(F.add(F.mul(F.mul(x2, x2), x2), F.mul(a, x2)), b)
    if F.is_square(gx1):
        x, y = x1, F.sqrt(gx1)
    else:
        x, y = x2, F.sqrt(gx2)
    assert y is not None
    if F.sgn0(u) != F.sgn0(y):
        y = F.neg(y)
    return (x, y)


SSWU_Z1 = 11
SSWU_Z2 = F2.neg((2, 1))
ISO_G2_A = (0, 240)
ISO_G2_B = (1012, 1012)
assert not F1.is_square(SSWU_Z1) and not F2.is_square(SSWU_Z2)


def iso_map(F, maps, point):
    x, y = point
    x_den = poly_eval(F, maps[1], x)
    y_den = poly_eval(F, maps[3], x)
    if x_den == F.zero or y_den == F.zero:
        return None
    return (
        F.mul(poly_eval(F, maps[0], x), F.inv(x_den)),
        F.mul(y, F.mul(poly_eval(F, maps[2], x), F.inv(y_den))),
    )


G1_ISO = (ISO_G1_X_MAP_NUMERATOR, ISO_G1_X_MAP_DENOMINATOR, ISO_G1_Y_MAP_NUMERATOR, ISO_G1_Y_MAP_DENOMINATOR)
G2_ISO = (ISO_G2_X_MAP_NUMERATOR, ISO_G2_X_MAP_DENOMINATOR, ISO_G2_Y_MAP_NUMERATOR, ISO_G2_Y_MAP_DENOMINATOR)
assert [len(m) for m in G1_ISO] == [12, 11, 16, 16] and [len(m) for m in G2_ISO] == [4, 3, 4, 4]
assert G1_ISO[1][-1] == 1 and G1_ISO[3][-1] == 1 and G2_ISO[1][-1] == (1, 0) and G2_ISO[3][-1] == (1, 0)


def map_to_g1(u):
    point = iso_map(F1, G1_ISO, sswu(F1, ISO_G1_A, ISO_G1_B, SSWU_Z1, u))
    assert g1_on_curve(point)
    return ec_mul(F1, H_EFF_G1, point)


def map_to_g2(u):
    point = iso_map(F2, G2_ISO, sswu(F2, ISO_G2_A, ISO_G2_B, SSWU_Z2, u))
    assert g2_on_curve(point)
    return ec_mul(F2, H_EFF_G2, point)


RFC_G1_NU = [
    (0x156c8a6a2c184569d69a76be144b5cdc5141d2d2ca4fe341f011e25e3969c55ad9e9b9ce2eb833c81a908e5fa4ac5f03, 0x184bb665c37ff561a89ec2122dd343f20e0f4cbcaec84e3c3052ea81d1834e192c426074b02ed3dca4e7676ce4ce48ba, 0x04407b8d35af4dacc809927071fc0405218f1401a6d15af775810e4e460064bcc9468beeba82fdc751be70476c888bf3),
    (0x147e1ed29f06e4c5079b9d14fc89d2820d32419b990c1c7bb7dbea2a36a045124b31ffbde7c99329c05c559af1c6cc82, 0x009769f3ab59bfd551d53a5f846b9984c59b97d6842b20a2c565baa167945e3d026a3755b6345df8ec7e6acb6868ae6d, 0x1532c00cf61aa3d0ce3e5aa20c3b531a2abd2c770a790a2613818303c6b830ffc0ecf6c357af3317b9575c567f11cd2c),
    (0x04090815ad598a06897dd89bcda860f25837d54e897298ce31e6947378134d3761dc59a572154963e8c954919ecfa82d, 0x1974dbb8e6b5d20b84df7e625e2fbfecb2cdb5f77d5eae5fb2955e5ce7313cae8364bc2fff520a6c25619739c6bdcb6a, 0x15f9897e11c6441eaa676de141c8d83c37aab8667173cbe1dfd6de74d11861b961dccebcd9d289ac633455dfcc7013a3),
    (0x08dccd088ca55b8bfbc96fb50bb25c592faa867a8bb78d4e94a8cc2c92306190244532e91feba2b7fed977e3c3bb5a1f, 0x0a7a047c4a8397b3446450642c2ac64d7239b61872c9ae7a59707a8f4f950f101e766afe58223b3bff3a19a7f754027c, 0x1383aebba1e4327ccff7cf9912bda0dbc77de048b71ef8c8a81111d71dc33c5e3aa6edee9cf6f5fe525d50cc50b77cc9),
    (0x0dd824886d2123a96447f6c56e3a3fa992fbfefdba17b6673f9f630ff19e4d326529db37e1c1be43f905bf9202e0278d, 0x0e7a16a975904f131682edbb03d9560d3e48214c9986bd50417a77108d13dc957500edf96462a3d01e62dc6cd468ef11, 0x0ae89e677711d05c30a48d6d75e76ca9fb70fe06c6dd6ff988683d89ccde29ac7d46c53bb97a59b1901abf1db66052db),
]
RFC_G2_NU = [
    ((0x07355d25caf6e7f2f0cb2812ca0e513bd026ed09dda65b177500fa31714e09ea0ded3a078b526bed3307f804d4b93b04, 0x02829ce3c021339ccb5caf3e187f6370e1e2a311dec9b75363117063ab2015603ff52c3d3b98f19c2f65575e99e8b78c), (0x00e7f4568a82b4b7dc1f14c6aaa055edf51502319c723c4dc2688c7fe5944c213f510328082396515734b6612c4e7bb7, 0x126b855e9e69b1f691f816e48ac6977664d24d99f8724868a184186469ddfd4617367e94527d4b74fc86413483afb35b), (0x0caead0fd7b6176c01436833c79d305c78be307da5f6af6c133c47311def6ff1e0babf57a0fb5539fce7ee12407b0a42, 0x1498aadcf7ae2b345243e281ae076df6de84455d766ab6fcdaad71fab60abb2e8b980a440043cd305db09d283c895e3d)),
    ((0x138879a9559e24cecee8697b8b4ad32cced053138ab913b99872772dc753a2967ed50aabc907937aefb2439ba06cc50c, 0x0a1ae7999ea9bab1dcc9ef8887a6cb6e8f1e22566015428d220b7eec90ffa70ad1f624018a9ad11e78d588bd3617f9f2), (0x108ed59fd9fae381abfd1d6bce2fd2fa220990f0f837fa30e0f27914ed6e1454db0d1ee957b219f61da6ff8be0d6441f, 0x0296238ea82c6d4adb3c838ee3cb2346049c90b96d602d7bb1b469b905c9228be25c627bffee872def773d5b2a2eb57d), (0x033f90f6057aadacae7963b0a0b379dd46750c1c94a6357c99b65f63b79e321ff50fe3053330911c56b6ceea08fee656, 0x153606c417e59fb331b7ae6bce4fbf7c5190c33ce9402b5ebe2b70e44fca614f3f1382a3625ed5493843d0b0a652fc3f)),
    ((0x18c16fe362b7dbdfa102e42bdfd3e2f4e6191d479437a59db4eb716986bf08ee1f42634db66bde97d6c16bbfd342b3b8, 0x0e37812ce1b146d998d5f92bdd5ada2a31bfd63dfe18311aa91637b5f279dd045763166aa1615e46a50d8d8f475f184e), (0x038af300ef34c7759a6caaa4e69363cafeed218a1f207e93b2c70d91a1263d375d6730bd6b6509dcac3ba5b567e85bf3, 0x0da75be60fb6aa0e9e3143e40c42796edf15685cafe0279afd2a67c3dff1c82341f17effd402e4f1af240ea90f4b659b), (0x19b148cbdf163cf0894f29660d2e7bfb2b68e37d54cc83fd4e6e62c020eaa48709302ef8e746736c0e19342cc1ce3df4, 0x0492f4fed741b073e5a82580f7c663f9b79e036b70ab3e51162359cec4e77c78086fe879b65ca7a47d34374c8315ac5e)),
    ((0x08d4a0997b9d52fecf99427abb721f0fa779479963315fe21c6445250de7183e3f63bfdf86570da8929489e421d4ee95, 0x16cb4ccad91ec95aab070f22043916cd6a59c4ca94097f7f510043d48515526dc8eaaea27e586f09151ae613688d5a89), (0x0c5ae723be00e6c3f0efe184fdc0702b64588fe77dda152ab13099a3bacd3876767fa7bbad6d6fd90b3642e902b208f9, 0x12c8c05c1d5fc7bfa847f4d7d81e294e66b9a78bc9953990c358945e1f042eedafce608b67fdd3ab0cb2e6e263b9b1ad), (0x04e77ddb3ede41b5ec4396b7421dd916efc68a358a0d7425bddd253547f2fb4830522358491827265dfc5bcc1928a569, 0x11c624c56dbe154d759d021eec60fab3d8b852395a89de497e48504366feedd4662d023af447d66926a28076813dd646)),
    ((0x03f80ce4ff0ca2f576d797a3660e3f65b274285c054feccc3215c879e2c0589d376e83ede13f93c32f05da0f68fd6a10, 0x006488a837c5413746d868d1efb7232724da10eca410b07d8b505b9363bdccf0a1fc0029bad07d65b15ccfe6dd25e20d), (0x0ea4e7c33d43e17cc516a72f76437c4bf81d8f4eac69ac355d3bf9b71b8138d55dc10fd458be115afa798b55dac34be1, 0x1565c2f625032d232f13121d3cfb476f45275c303a037faa255f9da62000c2c864ea881e2bcddd111edc4a3c0da3e88d), (0x043b6f5fe4e52c839148dc66f2b3751e69a0f6ebb3d056d6465d50d4108543ecd956e10fa1640dfd9bc0030cc2558d28, 0x0f8991d2a1ad662e7b6f58ab787947f1fa607fce12dde171bc17903b012091b657e15333e11701edcf5b63ba2a561247)),
]


def check_rfc_vectors():
    for u, x, y in RFC_G1_NU:
        assert map_to_g1(u) == (x, y)
    for u, x, y in RFC_G2_NU:
        result = map_to_g2(u)
        assert result == (x, y)
        assert clear_cofactor_g2_fast(iso_map(F2, G2_ISO, sswu(F2, ISO_G2_A, ISO_G2_B, SSWU_Z2, u))) == result


W2_INVERSE = None
W3_INVERSE = None


def untwist(q):
    global W2_INVERSE, W3_INVERSE
    if W2_INVERSE is None:
        w = (0, 1) + (0,) * 10
        w2 = F12.mul(w, w)
        W2_INVERSE = F12.inv(w2)
        W3_INVERSE = F12.inv(F12.mul(w2, w))
        assert F12.mul(W2_INVERSE, w2) == F12.one
    return (F12.mul(F12.from_fp2(q[0]), W2_INVERSE), F12.mul(F12.from_fp2(q[1]), W3_INVERSE))


def miller(p, q):
    px, py = F12.small(p[0]), F12.small(p[1])
    base = untwist(q)
    assert on_curve(F12, F12.small(4), base)
    t = base
    f = F12.one
    for bit in bin(-X)[3:]:
        slope = F12.mul(F12.mul(F12.small(3), F12.mul(t[0], t[0])), F12.inv(F12.add(t[1], t[1])))
        line = F12.sub(F12.sub(py, t[1]), F12.mul(slope, F12.sub(px, t[0])))
        f = F12.mul(F12.mul(f, f), line)
        t = ec_double(F12, t)
        if bit == "1":
            slope = F12.mul(F12.sub(base[1], t[1]), F12.inv(F12.sub(base[0], t[0])))
            line = F12.sub(F12.sub(py, t[1]), F12.mul(slope, F12.sub(px, t[0])))
            f = F12.mul(f, line)
            t = ec_add(F12, t, base)
    return f


def pairing_product_is_one(pairs):
    f = F12.one
    for p, q in pairs:
        if p is None or q is None:
            continue
        f = F12.mul(f, miller(p, q))
    return fpow(F12, f, (P**12 - 1) // R) == F12.one


HARD_TIMES_3 = (X - 1) ** 2 * (X + P) * (X * X + P * P - 1) + 3
assert HARD_TIMES_3 * R == 3 * (P**4 - P * P + 1)
assert (P**12 - 1) == (P**6 - 1) * (P * P + 1) * (P**4 - P * P + 1)


def fp_bytes(a):
    return a.to_bytes(64, "big")


def g1_bytes(point):
    if point is None:
        return bytes(128)
    return fp_bytes(point[0]) + fp_bytes(point[1])


def g2_bytes(point):
    if point is None:
        return bytes(256)
    return fp_bytes(point[0][0]) + fp_bytes(point[0][1]) + fp_bytes(point[1][0]) + fp_bytes(point[1][1])


class Bad(Exception):
    pass


def parse_fp(data):
    assert len(data) == 64
    if data[:16] != bytes(16):
        raise Bad("padding")
    value = int.from_bytes(data, "big")
    if value >= P:
        raise Bad("non canonical")
    return value


def parse_g1(data, subgroup):
    x, y = parse_fp(data[:64]), parse_fp(data[64:128])
    point = None if (x, y) == (0, 0) else (x, y)
    if not g1_on_curve(point):
        raise Bad("curve")
    if subgroup and not g1_in_subgroup(point):
        raise Bad("subgroup")
    if point is not None:
        assert g1_fast_subgroup(point) == g1_in_subgroup(point)
    return point


def parse_g2(data, subgroup):
    c = [parse_fp(data[i * 64 : i * 64 + 64]) for i in range(4)]
    point = None if c == [0, 0, 0, 0] else ((c[0], c[1]), (c[2], c[3]))
    if not g2_on_curve(point):
        raise Bad("curve")
    if subgroup and not g2_in_subgroup(point):
        raise Bad("subgroup")
    if point is not None:
        assert g2_fast_subgroup(point) == g2_in_subgroup(point)
    return point


def msm_gas(k, table, base):
    if k == 0:
        return 0
    return k * table[min(k, len(table)) - 1] * base // MSM_MULTIPLIER


def run_g1_add(data):
    if len(data) != 256:
        raise Bad("length")
    return G1_ADD_GAS, g1_bytes(ec_add(F1, parse_g1(data[:128], False), parse_g1(data[128:], False)))


def run_g2_add(data):
    if len(data) != 512:
        raise Bad("length")
    return G2_ADD_GAS, g2_bytes(ec_add(F2, parse_g2(data[:256], False), parse_g2(data[256:], False)))


def run_g1_msm(data):
    if len(data) == 0 or len(data) % 160 != 0:
        raise Bad("length")
    k = len(data) // 160
    total = None
    for i in range(k):
        item = data[i * 160 : i * 160 + 160]
        point = parse_g1(item[:128], True)
        total = ec_add(F1, total, ec_mul(F1, int.from_bytes(item[128:], "big"), point))
    return msm_gas(k, DISCOUNT_G1, G1_MSM_BASE_GAS), g1_bytes(total)


def run_g2_msm(data):
    if len(data) == 0 or len(data) % 288 != 0:
        raise Bad("length")
    k = len(data) // 288
    total = None
    for i in range(k):
        item = data[i * 288 : i * 288 + 288]
        point = parse_g2(item[:256], True)
        total = ec_add(F2, total, ec_mul(F2, int.from_bytes(item[256:], "big"), point))
    return msm_gas(k, DISCOUNT_G2, G2_MSM_BASE_GAS), g2_bytes(total)


def run_pairing(data):
    if len(data) == 0 or len(data) % 384 != 0:
        raise Bad("length")
    k = len(data) // 384
    pairs = []
    for i in range(k):
        item = data[i * 384 : i * 384 + 384]
        pairs.append((parse_g1(item[:128], True), parse_g2(item[128:], True)))
    answer = 1 if pairing_product_is_one(pairs) else 0
    return PAIRING_PER_PAIR_GAS * k + PAIRING_BASE_GAS, bytes(31) + bytes([answer])


def run_map_fp_to_g1(data):
    if len(data) != 64:
        raise Bad("length")
    return MAP_FP_TO_G1_GAS, g1_bytes(map_to_g1(parse_fp(data)))


def run_map_fp2_to_g2(data):
    if len(data) != 128:
        raise Bad("length")
    return MAP_FP2_TO_G2_GAS, g2_bytes(map_to_g2((parse_fp(data[:64]), parse_fp(data[64:]))))


RUNNERS = {
    0x0B: run_g1_add,
    0x0C: run_g1_msm,
    0x0D: run_g2_add,
    0x0E: run_g2_msm,
    0x0F: run_pairing,
    0x10: run_map_fp_to_g1,
    0x11: run_map_fp2_to_g2,
}


def run(address, data):
    try:
        return RUNNERS[address](data)
    except Bad:
        return None


def g1_rand(tag):
    return ec_mul(F1, 1 + rand_int(b"g1" + tag, R - 1), G1_GENERATOR)


def g2_rand(tag):
    return ec_mul(F2, 1 + rand_int(b"g2" + tag, R - 1), G2_GENERATOR)


def scalar(k):
    return (k % (1 << 256)).to_bytes(32, "big")


def raw_fp(value):
    return value.to_bytes(64, "big")


def flip(data, index, value):
    out = bytearray(data)
    out[index] = value
    return bytes(out)


def build_cases():
    cases = {a: [] for a in RUNNERS}
    g1, g2 = G1_GENERATOR, G2_GENERATOR
    a1, b1 = g1_rand(b"a"), g1_rand(b"b")
    a2, b2 = g2_rand(b"a"), g2_rand(b"b")
    off1 = find_g1_curve_point(b"off subgroup 1")
    off1b = find_g1_curve_point(b"off subgroup 2")
    off2 = find_g2_curve_point(b"off subgroup 1")
    off2b = find_g2_curve_point(b"off subgroup 2")
    assert not g1_in_subgroup(off1) and not g1_in_subgroup(off1b)
    assert not g2_in_subgroup(off2) and not g2_in_subgroup(off2b)
    small_order_1 = ec_mul(F1, R, off1)
    small_order_2 = ec_mul(F2, R, off2)
    assert small_order_1 is not None and small_order_2 is not None

    c = cases[0x0B]
    for left, right in [
        (g1, g1), (g1, ec_neg(F1, g1)), (None, g1), (g1, None), (None, None), (a1, b1), (b1, a1),
        (a1, a1), (a1, ec_neg(F1, a1)), (off1, off1b), (off1, off1), (off1, ec_neg(F1, off1)),
        (off1, a1), (small_order_1, small_order_1), (small_order_1, g1),
        (ec_double(F1, a1), a1),
    ]:
        c.append(g1_bytes(left) + g1_bytes(right))
    for i in range(6):
        c.append(g1_bytes(g1_rand(b"add l%d" % i)) + g1_bytes(g1_rand(b"add r%d" % i)))
    good = g1_bytes(a1) + g1_bytes(b1)
    c.append(good[:255])
    c.append(good + b"\x00")
    c.append(b"")
    c.append(good[:128])
    c.append(flip(good, 0, 1))
    c.append(flip(good, 15, 0x80))
    c.append(flip(good, 64 + 15, 1))
    c.append(flip(good, 128 + 7, 1))
    c.append(flip(good, 255, good[255] ^ 1))
    c.append(flip(good, 100, good[100] ^ 0x40))
    c.append(raw_fp(a1[0] + P) + raw_fp(a1[1]) + g1_bytes(b1))
    c.append(raw_fp(a1[0]) + raw_fp(a1[1] + P) + g1_bytes(b1))
    c.append(g1_bytes(a1) + raw_fp(P) + raw_fp(P))
    c.append(raw_fp(P) + raw_fp(0) + g1_bytes(b1))
    c.append(raw_fp(0) + raw_fp(2) + g1_bytes(b1))
    c.append(raw_fp(0) + raw_fp(P - 2) + g1_bytes(b1))
    c.append(raw_fp(0) + raw_fp(1) + g1_bytes(b1))
    c.append(raw_fp(P - 1) + raw_fp(P - 1) + g1_bytes(b1))
    c.append(raw_fp((1 << 384) - 1) + raw_fp(a1[1]) + g1_bytes(b1))

    c = cases[0x0D]
    for left, right in [
        (g2, g2), (g2, ec_neg(F2, g2)), (None, g2), (g2, None), (None, None), (a2, b2), (b2, a2),
        (a2, a2), (a2, ec_neg(F2, a2)), (off2, off2b), (off2, off2), (off2, ec_neg(F2, off2)),
        (off2, a2), (small_order_2, small_order_2), (ec_double(F2, a2), a2),
    ]:
        c.append(g2_bytes(left) + g2_bytes(right))
    for i in range(4):
        c.append(g2_bytes(g2_rand(b"add l%d" % i)) + g2_bytes(g2_rand(b"add r%d" % i)))
    good = g2_bytes(a2) + g2_bytes(b2)
    c.append(good[:511])
    c.append(good + b"\x00")
    c.append(b"")
    c.append(good[:256])
    c.append(flip(good, 0, 1))
    c.append(flip(good, 64 + 15, 1))
    c.append(flip(good, 128 + 15, 1))
    c.append(flip(good, 192 + 3, 1))
    c.append(flip(good, 256 + 15, 0xFF))
    c.append(flip(good, 511, good[511] ^ 1))
    c.append(flip(good, 100, good[100] ^ 0x40))
    c.append(raw_fp(a2[0][0] + P) + good[64:])
    c.append(good[:64] + raw_fp(a2[0][1] + P) + good[128:])
    c.append(good[:192] + raw_fp(a2[1][1] + P) + good[256:])
    c.append(raw_fp(0) + raw_fp(0) + raw_fp(0) + raw_fp(1) + g2_bytes(b2))
    c.append(raw_fp(P) + raw_fp(P) + raw_fp(P) + raw_fp(P) + g2_bytes(b2))

    c = cases[0x0C]
    edge_scalars = [0, 1, 2, 3, R - 1, R, R + 1, (1 << 256) - 1, 1 << 255, (1 << 64) - 1, 1 << 64, 15, 16, 17,
                    rand_int(b"s0", 1 << 256), rand_int(b"s1", R)]
    for k in edge_scalars:
        c.append(g1_bytes(a1) + scalar(k))
    c.append(g1_bytes(g1) + scalar(2))
    c.append(g1_bytes(None) + scalar(5))
    c.append(g1_bytes(None) + scalar(0))
    c.append(g1_bytes(a1) + scalar(3) + g1_bytes(b1) + scalar(5))
    c.append(g1_bytes(a1) + scalar(7) + g1_bytes(ec_neg(F1, a1)) + scalar(7))
    c.append(g1_bytes(a1) + scalar(7) + g1_bytes(a1) + scalar(R - 7))
    c.append(g1_bytes(a1) + scalar(0) + g1_bytes(b1) + scalar(0))
    c.append(g1_bytes(a1) + scalar(1) + g1_bytes(a1) + scalar(1) + g1_bytes(a1) + scalar(1))
    for count in (3, 7, 8, 9, 16, 33):
        blob = b""
        for i in range(count):
            tag = b"msm %d %d" % (count, i)
            point = g1_rand(tag)
            k = rand_int(b"k" + tag, 1 << 256)
            if i % 11 == 4:
                point = None
            if i % 13 == 6:
                k = 0
            if i % 7 == 5:
                k = rand_int(b"small" + tag, 1 << 20)
            if i == 12:
                point = g1_rand(b"msm %d %d" % (count, 11))
            if i == 14:
                point = ec_neg(F1, g1_rand(b"msm %d %d" % (count, 13)))
            blob += g1_bytes(point) + scalar(k)
        c.append(blob)
    good = g1_bytes(a1) + scalar(9) + g1_bytes(b1) + scalar(11)
    c.append(b"")
    c.append(good[:159])
    c.append(good[:161])
    c.append(good[:319])
    c.append(good + b"\x00")
    c.append(g1_bytes(off1) + scalar(1))
    c.append(g1_bytes(off1) + scalar(0))
    c.append(g1_bytes(small_order_1) + scalar(1))
    c.append(g1_bytes(a1) + scalar(1) + g1_bytes(off1) + scalar(0))
    c.append(g1_bytes(a1) + scalar(0) + flip(g1_bytes(b1), 127, g1_bytes(b1)[127] ^ 1) + scalar(0))
    c.append(flip(good, 3, 9))
    c.append(raw_fp(a1[0] + P) + raw_fp(a1[1]) + scalar(1))
    blob = b""
    for i in range(9):
        blob += g1_bytes(off1 if i == 8 else g1_rand(b"bad msm %d" % i)) + scalar(i + 1)
    c.append(blob)

    c = cases[0x0E]
    for k in [0, 1, 2, R - 1, R, R + 1, (1 << 256) - 1, rand_int(b"s2", 1 << 256)]:
        c.append(g2_bytes(a2) + scalar(k))
    c.append(g2_bytes(None) + scalar(5))
    c.append(g2_bytes(a2) + scalar(3) + g2_bytes(b2) + scalar(5))
    c.append(g2_bytes(a2) + scalar(7) + g2_bytes(ec_neg(F2, a2)) + scalar(7))
    c.append(g2_bytes(a2) + scalar(0) + g2_bytes(b2) + scalar(0))
    for count in (3, 8, 9, 17):
        blob = b""
        for i in range(count):
            tag = b"msm2 %d %d" % (count, i)
            point = g2_rand(tag)
            k = rand_int(b"k" + tag, 1 << 256)
            if i % 11 == 4:
                point = None
            if i % 13 == 6:
                k = 0
            if i == 12:
                point = g2_rand(b"msm2 %d %d" % (count, 11))
            blob += g2_bytes(point) + scalar(k)
        c.append(blob)
    good = g2_bytes(a2) + scalar(9) + g2_bytes(b2) + scalar(11)
    c.append(b"")
    c.append(good[:287])
    c.append(good[:289])
    c.append(good + b"\x00")
    c.append(g2_bytes(off2) + scalar(1))
    c.append(g2_bytes(off2) + scalar(0))
    c.append(g2_bytes(small_order_2) + scalar(1))
    c.append(g2_bytes(a2) + scalar(1) + g2_bytes(off2) + scalar(0))
    c.append(flip(good, 255, good[255] ^ 1))
    c.append(flip(good, 3, 9))
    c.append(raw_fp(a2[0][0] + P) + g2_bytes(a2)[64:] + scalar(1))

    c = cases[0x0F]
    s, t = rand_int(b"pair s", R), rand_int(b"pair t", R)
    sa1 = ec_mul(F1, s, g1)
    tg2 = ec_mul(F2, t, g2)
    st_g1 = ec_mul(F1, s * t % R, g1)
    pair = lambda p, q: g1_bytes(p) + g2_bytes(q)
    c.append(pair(g1, g2) + pair(ec_neg(F1, g1), g2))
    c.append(pair(g1, g2) + pair(g1, ec_neg(F2, g2)))
    c.append(pair(sa1, tg2) + pair(ec_neg(F1, st_g1), g2))
    c.append(pair(sa1, tg2) + pair(st_g1, ec_neg(F2, g2)))
    c.append(pair(sa1, tg2) + pair(st_g1, g2))
    c.append(pair(g1, g2))
    c.append(pair(a1, a2))
    c.append(pair(g1, g2) + pair(g1, g2))
    c.append(pair(None, g2))
    c.append(pair(g1, None))
    c.append(pair(None, None))
    c.append(pair(None, a2) + pair(a1, None) + pair(None, None))
    c.append(pair(None, a2) + pair(a1, a2))
    c.append(pair(None, a2) + pair(a1, a2) + pair(ec_neg(F1, a1), a2))
    c.append(pair(a1, a2) + pair(b1, a2) + pair(ec_neg(F1, ec_add(F1, a1, b1)), a2))
    c.append(pair(a1, a2) + pair(a1, b2) + pair(ec_neg(F1, a1), ec_add(F2, a2, b2)))
    c.append(pair(a1, a2) + pair(a1, b2) + pair(a1, ec_add(F2, a2, b2)))
    c.append(pair(ec_mul(F1, 2, a1), b2) + pair(a1, ec_neg(F2, b2)) + pair(ec_neg(F1, a1), b2) + pair(sa1, None))
    good = pair(g1, g2) + pair(ec_neg(F1, g1), g2)
    c.append(b"")
    c.append(good[:383])
    c.append(good[:385])
    c.append(good + b"\x00")
    c.append(pair(off1, g2))
    c.append(pair(g1, off2))
    c.append(pair(off1, None))
    c.append(pair(None, off2))
    c.append(pair(small_order_1, g2))
    c.append(pair(g1, small_order_2))
    c.append(good + pair(off1, off2))
    c.append(flip(good, 127, good[127] ^ 1))
    c.append(flip(good, 383, good[383] ^ 1))
    c.append(flip(good, 0, 1))
    c.append(flip(good, 128 + 64 + 15, 1))
    c.append(raw_fp(g1[0] + P) + good[64:])
    c.append(good[:128] + raw_fp(g2[0][0] + P) + good[192:])

    c = cases[0x10]
    for u in [0, 1, 2, 3, P - 1, P - 2, (P - 1) // 2, (1 << 64) - 1, 1 << 64, 1 << 380, (1 << 381) - 1]:
        c.append(raw_fp(u))
    for u, _, _ in RFC_G1_NU:
        c.append(raw_fp(u))
    for i in range(12):
        c.append(raw_fp(rand_int(b"map1 %d" % i, P)))
    c.append(raw_fp(P))
    c.append(raw_fp(P + 1))
    c.append(raw_fp((1 << 384) - 1))
    c.append(flip(raw_fp(5), 0, 1))
    c.append(flip(raw_fp(5), 15, 1))
    c.append(raw_fp(5)[:63])
    c.append(raw_fp(5) + b"\x00")
    c.append(b"")
    c.append(raw_fp(5)[16:])

    c = cases[0x11]
    for u in [(0, 0), (1, 0), (0, 1), (P - 1, P - 1), (0, P - 1), (P - 1, 0), (1, 1), ((1 << 381) - 1, 1 << 64)]:
        c.append(raw_fp(u[0]) + raw_fp(u[1]))
    for u, _, _ in RFC_G2_NU:
        c.append(raw_fp(u[0]) + raw_fp(u[1]))
    for i in range(8):
        c.append(raw_fp(rand_int(b"map2a %d" % i, P)) + raw_fp(rand_int(b"map2b %d" % i, P)))
    c.append(raw_fp(P) + raw_fp(0))
    c.append(raw_fp(0) + raw_fp(P))
    c.append(flip(raw_fp(5) + raw_fp(6), 0, 1))
    c.append(flip(raw_fp(5) + raw_fp(6), 64 + 15, 1))
    c.append((raw_fp(5) + raw_fp(6))[:127])
    c.append(raw_fp(5) + raw_fp(6) + b"\x00")
    c.append(b"")
    c.append(raw_fp(5))
    return cases


def field_cases():
    values = [0, 1, 2, P - 1, P - 2, (P - 1) // 2, (P + 1) // 2, (1 << 64) - 1, 1 << 64, (1 << 128) - 1,
              1 << 192, (1 << 256) - 1, 1 << 320, (1 << 380) + 1, P - (1 << 64), P - (1 << 320) - 1, pow(2, 384, P), pow(2, 768, P),
              P - pow(2, 384, P)]
    for i in range(10):
        values.append(rand_int(b"field %d" % i, P))
    rows = []
    for i, a in enumerate(values):
        b = values[(i * 7 + 3) % len(values)]
        inverse = pow(a, -1, P) if a else 0
        root = F1.sqrt(a)
        rows.append((a, b, (a + b) % P, (a - b) % P, a * b % P, inverse, root is not None))
    return rows


def field2_cases():
    rows = []
    specials = [(0, 0), (1, 0), (0, 1), (P - 1, P - 1), (4, 0), (P - 4, 0), (0, 4), (3, 0), (P - 3, 0)]
    for i in range(8):
        specials.append((rand_int(b"f2a %d" % i, P), rand_int(b"f2b %d" % i, P)))
    for i, a in enumerate(specials):
        b = specials[(i * 5 + 2) % len(specials)]
        inverse = F2.inv(a) if a != (0, 0) else (0, 0)
        square = F2.mul(a, a)
        rows.append((a, b, F2.mul(a, b), inverse, square, F2.is_square(a)))
    return rows


def limbs(value):
    return [(value >> (64 * i)) & ((1 << 64) - 1) for i in range(6)]


def mont(value):
    return value % P * (1 << 384) % P


def rs_limbs(value):
    return "[" + ", ".join("0x%016x" % limb for limb in limbs(value)) + "]"


def rs_fp(value):
    return "Fp { limbs: " + rs_limbs(mont(value)) + " }"


def rs_fp2(value):
    return "Fp2 { c0: " + rs_fp(value[0]) + ", c1: " + rs_fp(value[1]) + " }"


def rs_bytes(data):
    return "&[" + ", ".join("0x%02x" % b for b in data) + "]"


def rs_array(data):
    return "[" + ", ".join("0x%02x" % b for b in data) + "]"


def emit_constants():
    out = []
    w = out.append
    w("use crate::fp::Fp;")
    w("use crate::fp2::Fp2;")
    w("")
    w("pub const FP_MODULUS: [u64; 6] = %s;" % rs_limbs(P))
    assert 9 * P < 1 << 384
    w("pub const FP_TWICE_MODULUS: [u64; 6] = %s;" % rs_limbs(2 * P))
    w("pub const FP_MODULUS_BE: [u8; 48] = %s;" % rs_array(P.to_bytes(48, "big")))
    w("pub const FP_NEGATIVE_INVERSE: u64 = 0x%016x;" % (-pow(P, -1, 1 << 64) % (1 << 64)))
    w("pub const FP_ONE: Fp = %s;" % rs_fp(1))
    w("pub const FP_R_SQUARED: Fp = Fp { limbs: %s };" % rs_limbs(pow(2, 768, P)))
    w("pub const FP_MODULUS_MINUS_TWO: [u64; 6] = %s;" % rs_limbs(P - 2))
    w("pub const FP_HALF_MODULUS: [u64; 6] = %s;" % rs_limbs((P - 1) // 2))
    w("pub const FP_TWO_INVERSE: Fp = %s;" % rs_fp(pow(2, -1, P)))
    w("pub const SCALAR_MODULUS_BE: [u8; 32] = %s;" % rs_array(R.to_bytes(32, "big")))
    w("pub const SEED_MAGNITUDE: u64 = 0x%016x;" % (-X))
    w("pub const G1_B: Fp = %s;" % rs_fp(B1))
    w("pub const G2_B: Fp2 = %s;" % rs_fp2(B2))
    w("pub const G1_GENERATOR_X: Fp = %s;" % rs_fp(G1_GENERATOR[0]))
    w("pub const G1_GENERATOR_Y: Fp = %s;" % rs_fp(G1_GENERATOR[1]))
    w("pub const G2_GENERATOR_X: Fp2 = %s;" % rs_fp2(G2_GENERATOR[0]))
    w("pub const G2_GENERATOR_Y: Fp2 = %s;" % rs_fp2(G2_GENERATOR[1]))
    w("pub const G1_ENDOMORPHISM_BETA: Fp = %s;" % rs_fp(BETA))
    w("pub const G2_PSI_X: Fp2 = %s;" % rs_fp2(PSI_X))
    w("pub const G2_PSI_Y: Fp2 = %s;" % rs_fp2(PSI_Y))
    gamma = fpow(F2, XI, (P - 1) // 6)
    w("pub const FROBENIUS_COEFFICIENTS: [Fp2; 6] = [")
    for i in range(6):
        w("    %s," % rs_fp2(fpow(F2, gamma, i) if i else F2.one))
    w("];")
    gamma2 = fpow(F2, XI, (P * P - 1) // 6)
    assert gamma2[1] == 0
    w("pub const FROBENIUS_SQUARED_COEFFICIENTS: [Fp; 6] = [")
    for i in range(6):
        w("    %s," % rs_fp(pow(gamma2[0], i, P)))
    w("];")
    w("pub const G1_COFACTOR_EFFECTIVE: u64 = 0x%016x;" % H_EFF_G1)
    w("pub const G1_SSWU_A: Fp = %s;" % rs_fp(ISO_G1_A))
    w("pub const G1_SSWU_B: Fp = %s;" % rs_fp(ISO_G1_B))
    w("pub const G1_SSWU_Z: Fp = %s;" % rs_fp(SSWU_Z1))
    for name, value in (("G1_SSWU_ROOT", SSWU_Z1), ("G2_SSWU_NORM_ROOT", sum(v*v for v in SSWU_Z2))):
        root = pow(-value, (P + 1) // 4, P)
        assert (root**2 + value) % P == 0
        w("pub const %s: Fp = %s;" % (name, rs_fp(root)))
    w("pub const G1_SSWU_MINUS_B_OVER_A: Fp = %s;" % rs_fp(-ISO_G1_B * pow(ISO_G1_A, -1, P)))
    w("pub const G1_SSWU_B_OVER_ZA: Fp = %s;" % rs_fp(ISO_G1_B * pow(SSWU_Z1 * ISO_G1_A, -1, P)))
    for name, table in zip(("X_NUMERATOR", "X_DENOMINATOR", "Y_NUMERATOR", "Y_DENOMINATOR"), G1_ISO):
        w("pub const G1_ISOGENY_%s: [Fp; %d] = [" % (name, len(table)))
        for value in table:
            w("    %s," % rs_fp(value))
        w("];")
    w("pub const G2_SSWU_A: Fp2 = %s;" % rs_fp2(ISO_G2_A))
    w("pub const G2_SSWU_B: Fp2 = %s;" % rs_fp2(ISO_G2_B))
    w("pub const G2_SSWU_Z: Fp2 = %s;" % rs_fp2(SSWU_Z2))
    w("pub const G2_SSWU_MINUS_B_OVER_A: Fp2 = %s;" % rs_fp2(F2.mul(F2.neg(ISO_G2_B), F2.inv(ISO_G2_A))))
    w("pub const G2_SSWU_B_OVER_ZA: Fp2 = %s;" % rs_fp2(F2.mul(ISO_G2_B, F2.inv(F2.mul(SSWU_Z2, ISO_G2_A)))))
    for name, table in zip(("X_NUMERATOR", "X_DENOMINATOR", "Y_NUMERATOR", "Y_DENOMINATOR"), G2_ISO):
        w("pub const G2_ISOGENY_%s: [Fp2; %d] = [" % (name, len(table)))
        for value in table:
            w("    %s," % rs_fp2(value))
        w("];")
    w("pub const G1_ADD_GAS: u64 = %d;" % G1_ADD_GAS)
    w("pub const G2_ADD_GAS: u64 = %d;" % G2_ADD_GAS)
    w("pub const G1_MSM_BASE_GAS: u64 = %d;" % G1_MSM_BASE_GAS)
    w("pub const G2_MSM_BASE_GAS: u64 = %d;" % G2_MSM_BASE_GAS)
    w("pub const MSM_GAS_MULTIPLIER: u64 = %d;" % MSM_MULTIPLIER)
    w("pub const PAIRING_PER_PAIR_GAS: u64 = %d;" % PAIRING_PER_PAIR_GAS)
    w("pub const PAIRING_BASE_GAS: u64 = %d;" % PAIRING_BASE_GAS)
    w("pub const MAP_FP_TO_G1_GAS: u64 = %d;" % MAP_FP_TO_G1_GAS)
    w("pub const MAP_FP2_TO_G2_GAS: u64 = %d;" % MAP_FP2_TO_G2_GAS)
    for fork, caps in (("ISTHMUS", ISTHMUS_CAPS), ("JOVIAN", JOVIAN_CAPS)):
        for name, cap in zip(("G1_MSM", "G2_MSM", "PAIRING"), caps):
            w("pub const %s_%s_MAX_INPUT_BYTES: usize = %d;" % (fork, name, cap))
    for name, table in (("G1", DISCOUNT_G1), ("G2", DISCOUNT_G2)):
        w("pub const %s_MSM_DISCOUNT: [u16; 128] = [" % name)
        for i in range(0, 128, 16):
            w("    " + ", ".join(str(v) for v in table[i : i + 16]) + ",")
        w("];")
    w("pub const FP_R_CUBED: Fp = %s;" % rs_fp(1 << 768))
    signed62 = [(P >> (62*i)) % (1 << 62) for i in range(7)]
    w("pub const FP_MODULUS_SIGNED62: [i64; 7] = [%s];" % ", ".join(hex(v) for v in signed62))
    w("pub const FP_MODULUS_INVERSE62: u64 = %s;" % hex(pow(P, -1, 1 << 62)))
    w("pub const FP_PROGENITOR_EXPONENT: [u64; 6] = %s;" % rs_limbs((P - 3) // 4))
    return "\n".join(out) + "\n"


def emit_vectors(cases):
    out = []
    w = out.append
    names = {0x0B: "G1_ADD", 0x0C: "G1_MSM", 0x0D: "G2_ADD", 0x0E: "G2_MSM", 0x0F: "PAIRING", 0x10: "MAP_FP_TO_G1", 0x11: "MAP_FP2_TO_G2"}
    for address in sorted(cases):
        w("pub const %s_CASES: &[(&[u8], bool, u64, &[u8])] = &[" % names[address])
        for data in cases[address]:
            result = run(address, data)
            if result is None:
                w("    (%s, false, 0, &[])," % rs_bytes(data))
            else:
                w("    (%s, true, %d, %s)," % (rs_bytes(data), result[0], rs_bytes(result[1])))
        w("];")
    w("pub const FP_CASES: &[([u8; 48], [u8; 48], [u8; 48], [u8; 48], [u8; 48], [u8; 48], bool)] = &[")
    for row in field_cases():
        w("    (" + ", ".join(rs_array(v.to_bytes(48, "big")) for v in row[:6]) + ", %s)," % ("true" if row[6] else "false"))
    w("];")
    w("pub const FP2_CASES: &[([u8; 96], [u8; 96], [u8; 96], [u8; 96], [u8; 96], bool)] = &[")
    for row in field2_cases():
        w("    (" + ", ".join(rs_array(v[0].to_bytes(48, "big") + v[1].to_bytes(48, "big")) for v in row[:5]) + ", %s)," % ("true" if row[5] else "false"))
    w("];")
    w("pub const MSM_GAS_CASES: &[(usize, u64, u64)] = &[")
    for k in [1, 2, 3, 4, 16, 127, 128, 129, 130, 1000, 1806, 3211, 3212]:
        w("    (%d, %d, %d)," % (k, msm_gas(k, DISCOUNT_G1, G1_MSM_BASE_GAS), msm_gas(k, DISCOUNT_G2, G2_MSM_BASE_GAS)))
    w("];")
    return "\n".join(out) + "\n"


def rpc_call(url, address, data):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_call", "params": [
        {"to": "0x%040x" % address, "data": "0x" + data.hex(), "gas": hex(30_000_000)}, "latest"]}).encode()
    request = urllib.request.Request(url, data=body, headers={"content-type": "application/json"})
    answer = json.loads(urllib.request.urlopen(request, timeout=60).read())
    if "error" in answer:
        return None
    return bytes.fromhex(answer["result"][2:])


def check_rpc(url, cases):
    total = 0
    for address in sorted(cases):
        for index, data in enumerate(cases[address]):
            mine = run(address, data)
            theirs = rpc_call(url, address, data)
            expected = None if mine is None else mine[1]
            if theirs != expected:
                raise SystemExit("mismatch against %s at 0x%02x case %d" % (url, address, index))
            total += 1
    print("rpc check ok: %d cases against %s" % (total, url))


def main():
    check_rfc_vectors()
    probe = find_g2_curve_point(b"cofactor probe")
    assert clear_cofactor_g2_fast(probe) == ec_mul(F2, H_EFF_G2, probe)
    s, t = 0x1234567, 0x7654321
    assert pairing_product_is_one([(ec_mul(F1, s, G1_GENERATOR), ec_mul(F2, t, G2_GENERATOR)),
                                   (ec_neg(F1, ec_mul(F1, s * t, G1_GENERATOR)), G2_GENERATOR)])
    assert not pairing_product_is_one([(G1_GENERATOR, G2_GENERATOR)])
    cases = build_cases()
    with open(os.path.join(HERE, "..", "src", "constants.rs"), "w") as f:
        f.write(emit_constants())
    with open(os.path.join(HERE, "..", "src", "vectors.rs"), "w") as f:
        f.write(emit_vectors(cases))
    arguments = sys.argv[1:]
    while arguments:
        if arguments[0] == "--check-rpc":
            check_rpc(arguments[1], cases)
            arguments = arguments[2:]
        else:
            raise SystemExit("unknown argument " + arguments[0])


if __name__ == "__main__":
    main()
