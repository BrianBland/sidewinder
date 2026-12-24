import os

ROUNDS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
TURNS = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
MASK = (1 << 64) - 1
WORD = 1 << 256
COUNT = 254
PLACES = 512


def turn(x, n):
    return ((x << n) | (x >> (64 - n))) & MASK if n else x


def keccak(data):
    lanes = [[0] * 5 for _ in range(5)]
    padded = bytearray(data) + b"\x01"
    padded += bytes((-len(padded)) % 136)
    padded[-1] |= 0x80
    for block in range(0, len(padded), 136):
        for i in range(17):
            lanes[i % 5][i // 5] ^= int.from_bytes(padded[block + 8 * i:block + 8 * i + 8], "little")
        for constant in ROUNDS:
            c = [lanes[x][0] ^ lanes[x][1] ^ lanes[x][2] ^ lanes[x][3] ^ lanes[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ turn(c[(x + 1) % 5], 1) for x in range(5)]
            lanes = [[lanes[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            moved = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    moved[y][(2 * x + 3 * y) % 5] = turn(lanes[x][y], TURNS[x][y])
            lanes = [[moved[x][y] ^ ((~moved[(x + 1) % 5][y]) & moved[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            lanes[0][0] ^= constant
    return b"".join(lanes[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


def word(number):
    return (number % WORD).to_bytes(32, "big")


def number(data):
    return int.from_bytes(data, "big")


def slot_of(rule):
    slot = 0
    for step in rule:
        if step[0] == "int" or step[0] == "word":
            slot = step[1]
        elif step[0] == "text":
            slot = number(keccak(step[1].encode()))
        elif step[0] == "less":
            slot = (slot - 1) % WORD
        elif step[0] == "hash":
            slot = number(keccak(word(slot)))
        elif step[0] == "mask":
            slot &= ~0xFF
        elif step[0] == "add":
            slot = (slot + step[1]) % WORD
        elif step[0] == "key":
            slot = number(keccak(word(step[1]) + word(slot)))
        else:
            raise ValueError(step[0])
    return slot


RULES = [
    [("int", 0)],
    [("int", 1)],
    [("int", 2)],
    [("int", 3)],
    [("int", 4)],
    [("int", 5)],
    [("int", 6)],
    [("int", 7)],
    [("int", 8)],
    [("int", 9)],
    [("int", 10)],
    [("int", 11)],
    [("int", 12)],
    [("int", 13)],
    [("int", 14)],
    [("int", 15)],
    [("int", 16)],
    [("int", 17)],
    [("int", 18)],
    [("int", 19)],
    [("int", 20)],
    [("int", 21)],
    [("int", 22)],
    [("int", 23)],
    [("int", 24)],
    [("int", 25)],
    [("int", 26)],
    [("int", 27)],
    [("int", 28)],
    [("int", 29)],
    [("int", 30)],
    [("int", 31)],
    [("int", 51)],
    [("int", 53)],
    [("int", 54)],
    [("int", 55)],
    [("int", 101)],
    [("int", 103)],
    [("int", 104)],
    [("int", 254)],
    [("int", 255)],
    [("int", 256)],
    [("int", 257)],
    [("int", 0), ("hash",), ("add", 0)],
    [("int", 0), ("hash",), ("add", 1)],
    [("int", 0), ("hash",), ("add", 2)],
    [("int", 2), ("hash",), ("add", 0)],
    [("int", 2), ("hash",), ("add", 1)],
    [("int", 2), ("hash",), ("add", 2)],
    [("int", 3), ("hash",), ("add", 0)],
    [("int", 5), ("hash",), ("add", 0)],
    [("int", 5), ("hash",), ("add", 1)],
    [("int", 5), ("hash",), ("add", 2)],
    [("int", 6), ("hash",), ("add", 0)],
    [("int", 6), ("hash",), ("add", 1)],
    [("int", 6), ("hash",), ("add", 2)],
    [("int", 7), ("hash",), ("add", 0)],
    [("int", 7), ("hash",), ("add", 1)],
    [("int", 7), ("hash",), ("add", 2)],
    [("int", 8), ("hash",), ("add", 0)],
    [("int", 9), ("hash",), ("add", 0)],
    [("int", 9), ("hash",), ("add", 1)],
    [("int", 9), ("hash",), ("add", 2)],
    [("int", 9), ("hash",), ("add", 3)],
    [("int", 10), ("hash",), ("add", 0)],
    [("int", 10), ("hash",), ("add", 1)],
    [("int", 10), ("hash",), ("add", 2)],
    [("int", 10), ("hash",), ("add", 3)],
    [("int", 11), ("hash",), ("add", 0)],
    [("int", 12), ("hash",), ("add", 0)],
    [("int", 12), ("hash",), ("add", 1)],
    [("int", 12), ("hash",), ("add", 2)],
    [("int", 12), ("hash",), ("add", 3)],
    [("int", 12), ("hash",), ("add", 4)],
    [("int", 12), ("hash",), ("add", 5)],
    [("int", 13), ("hash",), ("add", 0)],
    [("int", 13), ("hash",), ("add", 1)],
    [("int", 13), ("hash",), ("add", 2)],
    [("int", 13), ("hash",), ("add", 3)],
    [("int", 14), ("hash",), ("add", 0)],
    [("int", 14), ("hash",), ("add", 1)],
    [("int", 14), ("hash",), ("add", 2)],
    [("int", 14), ("hash",), ("add", 3)],
    [("int", 15), ("hash",), ("add", 0)],
    [("int", 15), ("hash",), ("add", 1)],
    [("int", 15), ("hash",), ("add", 2)],
    [("int", 15), ("hash",), ("add", 3)],
    [("int", 16), ("hash",), ("add", 0)],
    [("int", 16), ("hash",), ("add", 1)],
    [("int", 16), ("hash",), ("add", 2)],
    [("int", 0), ("key", 1)],
    [("int", 1), ("key", 0)],
    [("int", 1), ("key", 1)],
    [("int", 1), ("key", 1), ("add", 1)],
    [("int", 1), ("key", 1), ("add", 2)],
    [("int", 1), ("key", 2)],
    [("int", 1), ("key", 2), ("add", 1)],
    [("int", 1), ("key", 2), ("add", 2)],
    [("int", 2), ("key", 1)],
    [("int", 2), ("key", 1), ("hash",), ("add", 0)],
    [("int", 2), ("key", 1), ("hash",), ("add", 1)],
    [("int", 3), ("key", 1)],
    [("int", 6), ("key", 3)],
    [("int", 6), ("key", 4)],
    [("int", 6), ("key", 17)],
    [("int", 10), ("key", 0)],
    [("int", 10), ("key", 0), ("add", 1)],
    [("int", 10), ("key", 0), ("add", 2)],
    [("text", "biconomy.storage.Nexus"), ("less",), ("hash",), ("mask",), ("add", 0), ("key", 1)],
    [("text", "biconomy.storage.Nexus"), ("less",), ("hash",), ("mask",), ("add", 1), ("key", 1)],
    [("text", "coinbase.storage.MultiOwnable"), ("less",), ("hash",), ("mask",), ("add", 0)],
    [("text", "coinbase.storage.MultiOwnable"), ("less",), ("hash",), ("mask",), ("add", 2), ("key", 0)],
    [("text", "coinbase.storage.MultiOwnable"), ("less",), ("hash",), ("mask",), ("add", 2), ("key", 0), ("hash",), ("add", 0)],
    [("text", "coinbase.storage.MultiOwnable"), ("less",), ("hash",), ("mask",), ("add", 2), ("key", 0), ("hash",), ("add", 1)],
    [("text", "coinbase.storage.MultiOwnable"), ("less",), ("hash",), ("mask",), ("add", 2), ("key", 1)],
    [("text", "coinbase.storage.MultiOwnable"), ("less",), ("hash",), ("mask",), ("add", 2), ("key", 1), ("hash",), ("add", 0)],
    [("text", "coinbase.storage.MultiOwnable"), ("less",), ("hash",), ("mask",), ("add", 2), ("key", 2)],
    [("text", "coinbase.storage.MultiOwnable"), ("less",), ("hash",), ("mask",), ("add", 2), ("key", 2), ("hash",), ("add", 0)],
    [("text", "eip1967.proxy.beacon"), ("less",)],
    [("text", "eip1967.proxy.implementation"), ("less",)],
    [("text", "fallback_manager.handler.address")],
    [("text", "fallback_manager.handler.address"), ("less",)],
    [("text", "openzeppelin.storage.EIP712"), ("less",), ("hash",), ("mask",), ("add", 2)],
    [("text", "openzeppelin.storage.EIP712"), ("less",), ("hash",), ("mask",), ("add", 3)],
    [("text", "openzeppelin.storage.ERC20"), ("less",), ("hash",), ("mask",), ("add", 2)],
    [("text", "openzeppelin.storage.ERC20"), ("less",), ("hash",), ("mask",), ("add", 3)],
    [("text", "openzeppelin.storage.ERC20"), ("less",), ("hash",), ("mask",), ("add", 4)],
    [("text", "openzeppelin.storage.Initializable"), ("less",), ("hash",), ("mask",), ("add", 0)],
    [("text", "openzeppelin.storage.Ownable"), ("less",), ("hash",), ("mask",), ("add", 0)],
    [("text", "openzeppelin.storage.ReentrancyGuard"), ("less",), ("hash",), ("mask",), ("add", 0)],
    [("word", 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffff74873927)],
]

PLAIN = [
    "001813f69336cf3a288be907bf77fa73828de17fec20f5d38b4375dd6429dc7f",
    "033054ac5f655bce0a0cb1fd5dbeaab3698280b05b725d1ee2d3a682a632b8f3",
    "03c7edcbf7192fc1b1b2c23a8cb4b1e0b2ab70c940debbaae02680f6f69cda4e",
    "0658004fbdedea8a7aee0a216c0d260b56b7ed773aab807b646473b7967092f3",
    "075771d237b1059de3892feaaec0571444fd05794625ca35d611486923d54609",
    "085ede8ca1b655c1ded3fd98b596975e323f74a74d5059c592882caea5ab697a",
    "08cbc5eaca4a48d3b3be6a34dd28f07826b368332236d16cb300cccef5e535af",
    "0b4eb02666d99ea1a6112be857824940dab8ac637665ddf4574508c448d756a7",
    "11650fffb5b79fd85e18e43c93364e5f0e166c2ba8dcd297753cdbe84f3b7c58",
    "13668de0297f82a86f970b5c32a32c7abf7958c8a52cd1feec4853d6611f5d7e",
    "163d8b01a0bd9ede51df8c64b922a82a9e4d78ea4f516573d2ea038168868719",
    "17b671ee0291dddabf83c73df64c92271b585815e0a07981109f9374caed8092",
    "182a3424242f3cb4bcebe50cf375f7860f28397832319b827c7f797907ebbf87",
    "1b07a9a255d311746e3ea9c4841513a3577acc51218ca27cc97d5cee4a468620",
    "1d12f7008f0761be48d8d79841b77e42b702fd1a0c25a31522ba9369938d1386",
    "2280a03b7dab420130e543a28366dce8525330042f070a9cb7578a738a8610a5",
    "27e5948e7faaf1549a117cee305585a72a4f3f7d142a6de8b7705fc2e2e3142a",
    "28c9fded93967a59b105840b3d3bab139315ae53f51212e9dad98979bb944a49",
    "2b953400828ce0017462931015fdb229a0cea1d718e2cb2b8c7910bc3079d181",
    "2f052db9aeaae98db931f71d892384a5203352eb4d335a5ab94814978524c8e3",
    "2fc79ace657f80554372fb8ec7c32a6f4e4593000ae001bfe7d47d44ab8d74c1",
    "32c69be597dc492f8f0d03a7ae0057832dc8fcad963ba86b4a2b93b08ff635a7",
    "3588bde53f9bc57def4a304ec709ca3231b7b4529636e75d7ce0f058c4dfe4bd",
    "3e3f304d469431d8f2267fcf244f5ff7a5e2efb6a8475163af19a21fedab4f5b",
    "3ea5ae4c2436292452cafa89d661bc29b7a20ed00a3ef0e66e9bcf05f7987c17",
    "402786bd297cbe961cdbafb56125dba56f8e9c537afdd83bca2c1934c4fc8a7f",
    "4332f884b1bdb6094d34848ebc936eb1958a540b988735cb20e4957dae332d5b",
    "443c5ca92b95fb91d341193fe24cb49fe1ace775665da3703d5a20e2d498ba54",
    "44e8518b617819859d323c4c988467309e9f5eab031618091696f59771983c9c",
    "45e896c8b7617d117bc53c0dbad2bb5ac10976df61e3a8b9b5155a4f7dac0d58",
    "476f925486c6d0430e1ee8e5bdb91b87fe802bea0b6a1bea169a2d14165fbaf6",
    "47f489a48a54ad05ab0556e04ba0e78402675d551077558fa9e6d635941a3332",
    "48b37e87b5767020fd4124c97eb5e1ddffe9b50e418fef2785d930e9ecbb943a",
    "4998f14d11328dc916a18bf367e8095e91c6c6e1dfefefd6d6b33c408d054aac",
    "4c83f5a2b576785a9ee25f460d0f31a560377d6c232dd201421e30f651fc927d",
    "5060b7c91b209623c00836cb02d7d69947f0913632a9f74dc806e3eb7a986ebf",
    "5358a8bbbba3615d04ef3cd4a2267fa8dd29d01bd9106ed8c81ae1767811509a",
    "555e384a64a5dacced5a4cbef2e95dee65436c54d402f0759c5c3ae823acecd5",
    "5af31a71190f4845aabcc27835abe7225cecee8205b42ad8e18a4e1fe2b362d9",
    "5d452155577f723f1a9cd0e9e8c87516144c84ca1feaeb6fa682c78193aaa577",
    "6079628245bc847e6265b32419791d9a20174a4e7be4ff3ae9d52caed9f99ef3",
    "6104684d3a17d917b04cb967c0b002c9a7c211a1cd062c3aa728e758f77ab081",
    "6289be525cc8c1e6de177b3e08a69631bb939c0525ed69eae578c55e046c799f",
    "64a4f97e22dc13b20ea5259e66bb4412b4c2244106918e042187566b3a33fc61",
    "6594304750b767df7468dcdbff91c37d6405c97c2e9c7bfa7dad899b8891d753",
    "6814edcefa55761eb3f91e855dfecf5181a61a32cc687621a7b31f864171589d",
    "6b11cac13ab410296c7511ee750b196e54abf50aca45a9ed4159f765900740aa",
    "6b727f487d43f478b89c6abd18bb953d6fd1b2d3572bbf1cb4ec5449a3503ac0",
    "7422bb43da66049c60514bf3e4bcdb6a3babfc7b54e251bdbd4a6efefcdfc43e",
    "7488f4921e6cd28f082316c07e780ec92817d65ab52e365ea0ff4d77926512de",
    "759a9ae2091bad31a7c410b6152b875321241d1418b8cfe4ed7ebdb8bc6bef32",
    "760964e2058866549364a0294a658167e08edbea214011376e14baf4b0b3b2a4",
    "7847e3895c7ed3e065fa1625ac2b4e13398af10f38942579c7387320c11357ce",
    "7a77cb0f88b4227e43abe2bb1893777b3a6a214408e7b25af4229a3dd4baffc2",
    "7aab684c657d2a6f212563204355c7de5691310f1373b67ab266a46f4febf235",
    "7b79f5d430897b0713e1b5c59ce7c202a542f94d7b4521c6c99546ceadefc5d8",
    "7e27df12f1549a80976b6d3d1a8fb3571ed1a4d39bce634684661348f8b3e16c",
    "80cf29f9ca345663b66dcb8e36b29c586c61971de97f2b9c22a68dca1e2e4b6b",
    "83fff6b28d07b5dfea3303953c883f2b1dc9738b082de9e973ffc41210f1326b",
    "8434ea2478df417652f8d68281f643e83d7bc9fc023e60adadf1fb5797f4db2b",
    "84ed232962bf68d04924db54f1585b12b5a28f2750db63962299cdea8c7df586",
    "85268492eda36493547e42e928d960617296fb76083e06d9b25a95c3b0e5b152",
    "85b790d83a146d9cfd872960bb5dcabb228eae70bf0258a84233a8254d4cb6e3",
    "8752b23f9ad8cb83b9460bc8473b8060bceccf7411044f7278c0913a2492609a",
    "879e2c187c6bf46bd8d56f2a1f2b8b976c4eb362fcddb7e4fdb830bc3e7bf5b6",
    "8aa6f7cb93abc1238831c46770f45a96bf21185a478ddc3439cfe4fec73665ca",
    "8c05b58d7dd400e09541128d1dd422c1595531b4c8340291f9f4da94dafcc824",
    "8e23eeb8c1d4b027dc384912c7d2d5d65b6c8c35db1d67d76dea1f960dbec703",
    "90839e9113356324ee42c7982ff7fab79f4d8022fdd644a2562fac2f9819f423",
    "90dad55a42d9f04db421b2021c5f896c7812c97bbe55dc89123c8b46375cbfba",
    "9334fea494700f0052f7e6df943dca9155bfc0b89dbd6c62d0641177ac3fae7c",
    "93d909142cab0e1c64c0f9f9fc1b0f97ac2be172b2b0f5406a6b6c36559d2c20",
    "99571f7993265220e87ea5f144edd51591c005aec05c68070eaf9f78c6d6bb38",
    "9a0786bb72f4d3e6fc797df3dcf74ff8ed512c78a87ed2e2462a2f918e0438b9",
    "9dd3f783f8f4fcadf989ae86ef99b0febef31d8b325b6cb6895daf03309247f4",
    "9e5b3411e0a6fcf244567cc5ad486f53dfb7ce3a48dbf4747091b716216303ec",
    "a47e3806031c50d28bb07ba5ed61bef9e20ba8d52ad9232d3291de20eeb6a4c3",
    "a56f4d299ab8423eaa6c995f1469f65e411b6acf09356140ead8560bbe374267",
    "a579774ba60519fb10ec94254fbb58f9c6d208b5440e9ace809b0742eae03ad0",
    "a8a3dfe2d257d796d739880582a2827ff98aa142fa691fa5031b8ab9a8fef797",
    "aa2c1f86523c25def6e99a13b4c32fa5f7b823c4314b3988ab5f853d528e96ac",
    "aa801e8f699a5a0895f0420d57a3fa8a4695e18996c8c2c55e1207d031299855",
    "ae91f2f9950e9c89631167b4495a3378d5bcb69bd09409d98d9dd7b9d0b1246f",
    "b1500bd1f9270fa65a4c213a7f6d2dfade2c272f2f8d99b1a0100dd59a49b95a",
    "b19afdbdfa6c2aa1fbd5ccac7c31d73caae760ed74c8784650ccb86b9620e25f",
    "b1b24552a432f7b713efff4b37b74236bbb3330f074910bd564e092f25dd0ba4",
    "b44103ca489c6fccd0102b81382dbe780041bc08a57cbd2313452b6940e40ec8",
    "b615805121f28bff67c5339cc0e30343c7f3ebe87c386d10e4512b6ca895196b",
    "b7ba8823949a0cdba58f7b459c810bb724f0f1fcbd5921af3f13c9453f184733",
    "b95a90a2e23145bf3b168373b4c8dfa71e2fbfa00ea415026b4b1ac324270432",
    "b9963e7f2ebdb1e1d751050af1d5726a24fc5030f3c23eb3737a075e11eff425",
    "bab7e383d54b648458a556c6743b8943bd1fedab7dd86c283f8dc22b128256f5",
    "bc3cfe629bdf4fa4631510b911843d5be5579e7ccc66624dd2cb51ba7e81fe8d",
    "c05132c3628ea2c5a838b40236c89e8c852b23eb87cf18862ab7d5c8d4324400",
    "c10369eee256a7945a3f46517242e1738072d8db099c278504369d672eb14a5f",
    "c15717698c05beb7d4102fad302456cc794b0ba9adc90fa382bcfdd07f73edbb",
    "c1c5f3c9a1afa800f48c82f13f9059a287d66f3df1da3d430410d01bdce8d407",
    "c24d693cbc880aa0924a12d203b4cb68dcbe30fff89d0c3c51732535d66e2a47",
    "c5cc20f3febd08df804851223431c0860d371b3638e3c6ba2952aecbe1748185",
    "c6808c96d19a734322a2d8d0d9538de00af620d6f6c795664a8cbd4c8ee33d82",
    "c762c717228d6babaf895e1e8c076842894b9c2a3856f65e7def73f80b017b44",
    "cdb81b844299f53d8b38afd740c207c27cffc2ce709c0e5398ea6fe84b614441",
    "cfb622021388e935c7c0520e926ea43d5c3c3c1e042df555e64a6e8a9f2c24c4",
    "d0fad85c8048f440d7387d63d4abb62c2770522296e4e6dc4d0d5a147be506a4",
    "d3779c4b2bc07a3b765acb306cc8085a4c71e5cfc5c9a1866491b606aea44e64",
    "d59c16245cd21494157c7c6c4d9888caf8b68408b15b62a47e61e295f811f49f",
    "d5a265f4c462ada125601f38bc1be69a16f26c547cb0050a360a5f17f4c91fa3",
    "d6e358db10a46744eff448cba58efd789cdf38916188e75b349b10af326cfe86",
    "d8179b133ee72fcc818afeda1a39d293fb87c6904a2b374426ddef9fab2cb111",
    "da16815d57e511d895c9bb322e23f78c38e9aa911f465176cb68f4c04de853b4",
    "da793d5ce853579b22b6e0a3613a9db89da21f59f2995fa3cdeac0d89a7525a0",
    "dd898168c8bc44b619fad7c7d76826f5f3ef01782a914ecae1ba24aa152f6cfc",
    "df6fa313aeeef6870c221bfe1d48d309741894b4ce3d273f21ee97f2ce89f00a",
    "df95af650961f6e36cd62f98df55bc511e5482816d332c8e75e2475107f68315",
    "e2acfba814cb715afb46b744ff3f9dd644a5dd4be2803552560c3633b34b2f70",
    "e4fa3bbbfd69135ef2be6dc56aa2e19e963d9d72659c14d8c857e1e32272f5b4",
    "e6e76145a28596448f89bd330c0c480b6972695c8d2cdabb1efa3643a53fe5f5",
    "ee3e81d105ee3696dfb00cba0a16e54339409caecfcb6bdaf9c0f842e4a422f7",
    "eece9e6ee6c834c21dbe898934a8a1d6aef731e601d7bc95ee5b28d2657cbcaf",
    "f13220d42ae869be4f5c4694787819b84b14a32901be950cab8d8eff8b875b46",
    "fb376a5b68b6c4dc8f72e0b08c5a9fc599b403c19b6562346d03129a65eacbfb",
    "fbb87acb5fd068108a7426d9f602dc5a73a87444d5a7360036e8cade8657d725",
    "fc8f9cdbab84b9d23822aab15dc0f44813b6800fba9e2bc291c1b45fb73bfd6b",
]

STEPS = ["int", "text", "word", "less", "hash", "mask", "add", "key"]


def places(keys):
    for first in range(32):
        for second in range(32):
            if second == first:
                continue
            third = (second + 1) % 32
            if third == first:
                continue
            found = place(keys, first, second, third)
            if found is not None:
                return (first, second, third) + found
    raise ValueError("no places")


def fold(key, second, third):
    return key[second] | (key[third] & 1) << 8


def place(keys, first, second, third):
    groups = [[] for _ in range(256)]
    for code, key in enumerate(keys):
        groups[key[first]].append(code)
    shifts = [0] * 256
    table = [0xFF] * PLACES
    for group in sorted(range(256), key=lambda g: (-len(groups[g]), g)):
        if not groups[group]:
            continue
        folds = [fold(keys[code], second, third) for code in groups[group]]
        if len(set(folds)) != len(folds):
            return None
        for shift in range(256):
            if all(table[(f + shift) % PLACES] == 0xFF for f in folds):
                break
        else:
            return None
        shifts[group] = shift
        for code, f in zip(groups[group], folds):
            table[(f + shift) % PLACES] = code
    return shifts, table


def rows(values, per, form):
    lines = []
    for at in range(0, len(values), per):
        lines.append("    " + " ".join(form % v + "," for v in values[at:at + per]))
    return "\n".join(lines)


def text_of(step):
    if step[0] == "text":
        return step[1]
    if step[0] == "word":
        return "%064x" % step[1]
    return ""


def main():
    derived = [(keccak(word(slot_of(rule))), rule) for rule in RULES]
    plain = [bytes.fromhex(key) for key in PLAIN]
    keys = sorted([key for key, _ in derived] + plain)
    assert len(keys) == COUNT and len(set(keys)) == COUNT
    code_of = {key: code for code, key in enumerate(keys)}
    first, second, third, shifts, table = places(keys)
    assert (first, second, third) == (0, 1, 2)
    for code, key in enumerate(keys):
        assert table[(fold(key, second, third) + shifts[key[first]]) % PLACES] == code
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = ["#![dialect(Rust)]", "", "pub const KEY_COUNT: usize = %d;" % COUNT, "", "pub static KEYS: [[u8; 32]; KEY_COUNT] = ["]
    for key in keys:
        out.append("    [")
        out.append(rows(list(key), 16, "0x%02x").replace("    ", "        "))
        out.append("    ],")
    out += ["];", "", "pub static SHIFTS: [u8; 256] = [", rows(shifts, 16, "0x%02x"), "];", ""]
    out += ["pub static PLACES: [u8; %d] = [" % PLACES, rows(table, 16, "0x%02x"), "];", ""]
    open(os.path.join(root, "src", "keytable.rt"), "w").write("\n".join(out))
    out = ["pub const RULES: &[(u8, &[(u8, u64, &str)])] = &["]
    for key, rule in sorted(derived):
        steps = ", ".join('(%d, %d, "%s")' % (STEPS.index(step[0]), step[1] if step[0] in ("int", "add", "key") else 0, text_of(step)) for step in rule)
        out.append("    (%d, &[%s])," % (code_of[key], steps))
    out += ["];", "", "pub const PLAIN: &[u8] = &[", rows([code_of[key] for key in sorted(plain)], 24, "%d"), "];", ""]
    open(os.path.join(root, "src", "vectors.rs"), "w").write("\n".join(out))
    out = ["from RattleGenerated.Prelude use List, [], ℕ, ◌∷◌", "", "abbrev pub keys : List (List ℕ)", "keys ="]
    for code, key in enumerate(keys):
        out.append("    %s(%s ∷ [])" % ("∷ " if code else "", " ∷ ".join("0x%02x" % byte for byte in key)))
    out += ["    ∷ []", ""]
    open(os.path.join(root, "specs", "Keys.antt"), "w").write("\n".join(out))


main()
