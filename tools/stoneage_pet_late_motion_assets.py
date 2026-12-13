"""Verified on-demand TW85 residual motion provider from existing private splits.

R4/R7/R8/R9/R10 derived grayscale indices and optional existing candidate color previews.
Neither establishes original runtime palette or timing.
Admits six residual groups and 227 verified named R4/R7/R8/R9 groups.
Bounded canvases require opt-in; a source with one sequence stays one sequence.
"""
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import struct

from stoneage_pet_private_assets import R123Assets, MAX_FRAME_BYTES, MAX_INDEX_BYTES

PINS = {
    "StoneAge-PET-R5-Part-1.zip": (124378895, "3468c2e3f7ab9225a4328245a1e9881e713b20e81a2b54b9a40b538d4cd4eee8"),
    "StoneAge-PET-R5-Part-4.zip": (124383558, "18906ef13ccf1864246202e2719133310bf93a186d67b37577765890d246385f"),
    "StoneAge-PET-R7-Index.zip": (14307842, "3633250eb0f30d1a3859edb3370a19979591901362b1f760e02d4455dd0b8cf7"),
    "StoneAge-PET-R7-Assets-2.zip": (17188641, "4a9eb097c78f956d84b47b70181a31f73982ed64965f5abf05e5200523c88986"),
    "StoneAge-PET-R9-Index.zip": (15849385, "44e9a0ba65a2fa9f960e48d20f92e8d34f55a37873ec4cdacd12e6dbf57671fa"),
    "StoneAge-PET-R9-Assets-4.zip": (7006929, "1d0792f12419426943bf4944a640e9dcc3931205cfdf40c7e1f9bd9c57a5e285"),
    "StoneAge-PET-R8-Index.zip": (10768331, "063736422bf9775c2553034417ee947276d5b76b9529b8788afacf69fa426751"),
    "StoneAge-PET-R8-Assets-1.zip": (110857622, "4bcb94205441e73fc3d9f89defbe87975971c0869f40e41fe5e0071544be3d59"),
    "StoneAge-PET-R8-Assets-2.zip": (65974781, "0eb3601c354094002bfa0bdfabe39c19161f62d5ad0bee2c22fa9d35a2783b2f"),
    "StoneAge-PET-R10-Index.zip": (12893342, "4055cd5e245fe1fb0286c79a1e69889aa243a66d6314b7f753b5026485fc4bd8"),
    "StoneAge-PET-R10-Assets-1.zip": (108139271, "1e1b6de96d2d85ac9076d483100f2eb3974b9d8f35270c0a16f93a49701cd6ee"),
}
ROUTES = {
    "r4": ("StoneAge-PET-R5-Part-1.zip", "r4-private-source-receipt.json",
           "StoneAge-PET-R5-Part-4.zip", "tw85-r4"),
    "r7": ("StoneAge-PET-R7-Index.zip", "r7-source-batch-4-receipt.json",
           "StoneAge-PET-R7-Assets-2.zip", "tw85-r7"),
    "r9": ("StoneAge-PET-R9-Index.zip", "r9-source-batch-7-receipt.json",
           "StoneAge-PET-R9-Assets-4.zip", "tw85-r9"),
    "r8a1b1": ("StoneAge-PET-R8-Index.zip", "r8-source-batch-1-receipt.json", "StoneAge-PET-R8-Assets-1.zip", "tw85-r8"),
    "r8a1b2": ("StoneAge-PET-R8-Index.zip", "r8-source-batch-2-receipt.json", "StoneAge-PET-R8-Assets-1.zip", "tw85-r8"),
    "r8a1b3": ("StoneAge-PET-R8-Index.zip", "r8-source-batch-3-receipt.json", "StoneAge-PET-R8-Assets-1.zip", "tw85-r8"),
    "r8split3": ("StoneAge-PET-R8-Index.zip", "r8-source-batch-3-receipt.json", ("StoneAge-PET-R8-Assets-1.zip", "StoneAge-PET-R8-Assets-2.zip"), "tw85-r8"),
    "r8b3": ("StoneAge-PET-R8-Index.zip", "r8-source-batch-3-receipt.json", "StoneAge-PET-R8-Assets-2.zip", "tw85-r8"),
    "r8b4": ("StoneAge-PET-R8-Index.zip", "r8-source-batch-4-receipt.json", "StoneAge-PET-R8-Assets-2.zip", "tw85-r8"),
    "r10": ("StoneAge-PET-R10-Index.zip", "r10-source-batch-1-receipt.json",
            "StoneAge-PET-R10-Assets-1.zip", "tw85-r10"),
}
GROUPS = {15: ("r4", 100015, "5c0ee051075500b27707f13b3d57326b8719acf2b21a7b4cc654a05cb4236233"),
          18: ("r4", 100018, "450072691294679e510c0e58c764e8606a73bc35e7424e7edcee9492efd641af"),
          364: ("r10", 100401, "0284af96efdff07da2b5b73ccc3f8a84a2a4158e9c653e3a4f3977293f3ec2a4"),
          395: ("r4", 100432, "d5e4f229a3f71457d000c8d07e7406423d97b321be00d587c671836d656690d1"),
          414: ("r4", 100451, "01b99009142ed6ddecdc467a324ee89b4ea5b28dfe7a8b488b8dee8a3c0d6df6"),
          417: ("r4", 100454, "13d1f6017a55d85d57af7b5a14b577ec30c50c9e48625c8b565e71d09325119a")}
# Verified against exact hf74 unified visual index (8c69875806d9dff353c60bc3834ec98197d1059d).
# (graphic, full SPR digest, source sequence count, frame occurrences)
R4_NAMED_GROUPS = {
    1185: (101501, "bec9cabbc4555eb49804d7047f07ae8033522d854420586c2eff951a84058956", 56, 448),
    461: (100650, "8e4cf461956756ec70e5808d96494eabb7838e7f72b0c6d9539189f3ecb3f359", 1, 3),
    462: (100651, "65b3c84395929eb320277c87257e368da82c3a3815c3cbe769364c1fe33fcf1a", 1, 9),
    463: (100652, "ca831a82199e1cf6677631687b21aeebdbdc6b2487ea5e623c90dbe25071f6e3", 1, 6),
    472: (100708, "8535c6af88004a70bfb3dda75fdeeb145c51c74d8af3c81262a7cf97a809fe93", 104, 488),
    473: (100709, "1b2eff18ff82663d5e19f46a01789f9eee30dd4fb62197203bee68319733ccbc", 104, 504),
    474: (100710, "c70a7f3f661114a686772cea53dafb447ca4e0a0eee0d4153afcdbede96c2806", 104, 800),
    475: (100711, "921922d7b55c107bc8e94997738d56f3fb2137953c28f15d55f1aeb39b4602f5", 104, 800),
    476: (100712, "69fe8fd1df08af8913719cabcc311a5f4da9b5bf6aaac94b8633daa03279da3e", 104, 800),
    477: (100713, "62ae20f1b257d0b34f13177f24e85becb4278cc6dee98af62367b6be4260d636", 104, 960),
    478: (100714, "b864ad36a6aa42911196c5e5fd66ac8b21f1f4da7d4c25ded038c2537809c54a", 104, 880),
    479: (100715, "49bf74e025128ae977c0ca88aeb8bcdca99c700ce4917ae5873721b0b4313bc0", 104, 800),
    480: (100716, "430af3c2ca7dd4d3c5417cd6b9c2c9317c5b626941750f17d0536466852ae57e", 104, 800),
    481: (100717, "11d3940bdef2abe299cc1189ac4575f7c829bda5e406921ecefa7c0d08d9982c", 104, 800),
    482: (100718, "d359a34f640a38aefa732de71916e2de6674644e55e474265fcb6ef4cc2160d9", 104, 960),
    483: (100719, "3c39b7e86e79328597bf6645fc3ce504f1634f3ffe300407a1ad1a37ac795a34", 104, 880),
    488: (100724, "4ed83b71e3a702a3129f143660ff3000f9eccaf3a0032cf6fa3282f410e900cd", 104, 784),
    489: (100725, "be1b1cbc6aac07076243dc0d9b219deb0e26b297a9f4b8c3b3f1273270d8babd", 104, 712),
    490: (100726, "39a03880b60c89a1ef0cae1f55f8470a4467ff9d6a5f1abf83f0486c9d1d923d", 104, 712),
    491: (100727, "0af36bc5114ab750eb61995bb0b9a45add8aad3225d526ceb0479c1bec774c2f", 104, 712),
    492: (100728, "c058f2835500a117ecd97f18fd73738d9f0903b4b56d648e3986b83f9146494b", 104, 696),
    493: (100729, "534e1cbe5809cc43124226a46632e382902a454ca4bfb3a0d532f7b2198025e0", 104, 784),
    494: (100730, "da60a55418acb416a5d9395320557c81b06af5c631820b5c528258380b0e82ae", 104, 560),
    495: (100731, "4b174e0350dccc84473e1de2b602fcc7e4e45d34e310f87d98ccc05560bc2cc8", 104, 600),
    496: (100732, "1c1b71e9e7d5eaf01f585f7a4ee66b09fc944dcfb01637b234fb89c4d7cbb4ab", 104, 600),
    497: (100733, "3771ae7cbcd45a6a963688512e70a4d3f193e6981509cb966b36624578b03fef", 104, 624),
    498: (100734, "4e6399859a65b40ebd9e8b41bb94e3e30e499cb89620e4f166a28d10712b977b", 104, 648),
}
# R7 batch 4: exact HF74 named scope; both PNG variants present in Assets-2.
R7_NAMED_GROUPS = {
    1127: (101443, "231e121a633d371571c2cf12390c65c98f6f93e34c69d67358d2a62acdb9a545", 56, 280),
    1128: (101444, "341ef6a1feba296230a1c05a7ad02550987d6eb0aaa92221f2032a526d5c8626", 56, 336),
    1129: (101445, "0830367875f84b32e4c6e060f0de755f456c5fbfe2d5e0d3f5c9289e63d0e995", 56, 336),
    1130: (101446, "6d525faf8b1cb9076badcd360a84098be2541d5360816b1e3ad6c52adad72fbf", 56, 336),
    1131: (101447, "e4c678fd3fb5c676b2c8205829a7bd059245e1d4a1d91b2ddf8bf330fb95a21a", 56, 336),
    1132: (101448, "f3dc13dc0824b3cd704448cb19420c7d622cc44e8909e9c90d532ed314a5fea8", 56, 320),
    1133: (101449, "71dacb08acc558ead7b79f1d0f5f8e53d6d1d30299a6f04df3a24e88783bc876", 56, 320),
}
R9_NAMED_GROUPS = {
    1712: (102024, "60d0757df30d1f5666aaabb67cb04e5bedc4dae797a7429af22b33450ee90990", 56, 576),
}
R8_NAMED_GROUPS = {
    1237: (101553, "f7874319783604086753f18ec3c7b60ba5c91c7279de7b9984ea1506069c1540", 56, 264),
    1238: (101554, "5a630194074079402726ab4cf0a626f62d9ee17b4b5c9ac3422001c44a8f4e14", 56, 288),
    1240: (101556, "687b6911637515ceec45b6be1e5344af26475cfbe040d69d0630006e1f77c3c8", 56, 328),
    1241: (101557, "cc1de0809b1f5ead0b0c45fae586175eb6dbd972c9ce1189ec57278e1402b3da", 56, 328),
    1242: (101558, "d9664a60536b8c00c1b8042626e5c61a8699237bba31b8ffc945f2ec0329d9a0", 56, 328),
    1243: (101559, "a04c14e941c6af70d2856f419f51f0b21c72ab13eb7ebefac0298b3cdf19f0b3", 56, 328),
    1244: (101560, "3468ac83e7e3e874d72943ca2f4d701d2e33226562404ed8bdb3a6dc12624366", 56, 296),
    1245: (101561, "2b470d3fe406b08b6686084deade244555354e81c36c33bfc86b3787666b543f", 56, 296),
    1246: (101562, "605081c320d90ef6828b3de9c2f338a77f6e08b04d0c768a7c9ddb0295929394", 56, 288),
    1247: (101563, "fa18e8075413651c1883679f20532243dd612002ac92565a4fc17fd3b1478c64", 56, 288),
    1252: (101568, "77933470e5837e55f59ffa6951d5804e2868b3b879124df3e09b0dbccabfde97", 56, 304),
    1253: (101569, "79fe9912f70892e1351c89fbccfdbcda81e92ea50da73ce6121a17e9824f3d69", 56, 304),
    1254: (101572, "22ea36295af36c098217fa93e904cce5d48b327ab02ee41bcc5df6b12586d420", 56, 616),
    1255: (101573, "13a2e7b3a372029fc4484de8c5f5f60c00cb90696c3a79e2fa6491eefe5e214e", 56, 640),
    1256: (101574, "2b0c1120bbd8d8dc3bf86b6f5fba4d65055989198f15014edeaeee4ab1ba29e9", 56, 648),
    1257: (101575, "17aa6b851efb18374ad0f0f9803c548f7fe8ddca03536e6a3caaeee2c1bac556", 56, 632),
    1258: (101570, "c82b61008d2702884213c842fb958a550a090fbf4b1f20a0a327760e12a84eda", 56, 320),
    1259: (101571, "5efac7d27b3b701e5fef9026e2d4591ad0db23de9d14801fc6f1cf29684a5791", 56, 320),
    1260: (101576, "c7749aac56ab13dafde1e304d2924ecac7ae9df6a6ec23d12ea8137013857040", 56, 312),
    1261: (101577, "791ea9984a11ae3f22f38358ce0899d3fbc5985aec01fb49f853a37a1949f674", 56, 312),
    1262: (101578, "edf28281412e0b8f1d35540ea17059ccb34deb38482d2fc732476562dedfe356", 56, 744),
    1263: (101579, "3392da7ffb2bc55e11e85fafbbf88b312e45eb39a40c88a9ec226efc3c6a49b8", 1, 4),
    1264: (101580, "8d63cad8c270dd39daee3ac9a42c5dd08b0adc47f4c6e9be08f600b32db33788", 1, 9),
    1265: (101581, "bc2bbc7629a03ff0065b73a5a0e11bebf3eeef02cd58bab605ab75ead4475ebd", 1, 5),
    1266: (101582, "493d18304e54179c008b77ce2afd866ed312a644e9e72efd81665d9102654725", 1, 4),
    1267: (101583, "1b5fa33ad17f91eaf153ca4ffb106f65655d2094409afce6f957493812243d06", 1, 4),
    1268: (101584, "2286d3dab37cafccc5894c979c25507c8fea52506a85d061a1ccf19372a8df90", 1, 4),
    1269: (101585, "04d229cf9297d0ccb6e97aab461e3e93ac1be046b708ccbf2f086b19891bf56a", 1, 4),
    1270: (101586, "f7470ceabb306323e2abb67d4b43cecee05b41dc9a9fe88d1fc736fcd3140b67", 1, 4),
    1271: (101587, "274e9cb938c80d66d80f4726d80ec9a70e6edda10a01f1f1292c43e6bed1fb50", 1, 4),
    1272: (101588, "724ac2f293613e32325bdfdcc1133cb7d73fa389e6f7ad33dbe24dc98fa9bd63", 1, 4),
    1273: (101589, "d99f942b536861917e199c2e63960aca9c19316da8b8353436c561c14c0d37e8", 1, 4),
    1274: (101590, "86177eee18c6593e831cc989dd0d376b43418446f86a13f5dc090532e8eaca89", 1, 4),
    1275: (101591, "7b8b8ae73ddf8ea9db004e9e94d26eb6507ea33e223863f1e780f3265b7e6264", 1, 4),
    1276: (101592, "c3b9572a1d6f6e2e799568b73684054b9763e3bf40cd94062dbe36014161b1bf", 1, 4),
    1277: (101593, "1e2c19daf335f935c36c524eb04e121fb37925703040b716c68cbe4c8d686530", 1, 4),
    1278: (101594, "b83e4b43e52d27e16b2206b62ecafb25a1bca46d286aea90deee4af9fe3b2fcc", 1, 4),
    1279: (101595, "18096a1b5f1e4c7a2ce4bdb80abde2e87fe5b29954a33f68b4c0eef757d95eba", 1, 4),
    1280: (101596, "c03709e483143aba481ed87f2bbf39ee2b0b0e847e03e7ec2520c7ca4a0692bf", 1, 4),
    1281: (101597, "6fa29b4227371a1495f54564e90c78c8b3c0f418864cc56f2c97fcfe519c42d1", 1, 4),
    1282: (101598, "dbd4477b9bc862c83bd8a51f5a83927496a41e361b9c5cd71505b5854983f2ee", 1, 4),
    1283: (101599, "2a310301da66c1f2c1d6264b874a770131bcd53aa9c555fee439ad826457608e", 1, 4),
    1284: (101600, "9a06dd23ff26ddda589fc667840b98158cb92acb4722cc067ee65d8576d3a7fe", 1, 4),
    1285: (101601, "b1bd8a0e36751940795d912b4215e3b4cc385081d7fdcb4edbd4afb01170a0f8", 1, 4),
    1286: (101602, "d5d3c5ffb6af02c3ba9995b820f06ae64c7aa96282d6e89977d89df1f67c2994", 1, 4),
    1287: (101603, "3933d0d85a0bf279259d18ed6f58527a8e79d279b1b50191a00bdfaff4c27d8c", 1, 4),
    1288: (101604, "01de6d4c3c3e1f52424e6dc563b5a3aa701d0017fc5cbfe8b7339bcd461b1e24", 1, 4),
    1289: (101605, "60d6e2eb384907b3ecc1e40725e691766e2a0a390b3b365c41d272cfe250291a", 1, 4),
    1290: (101606, "a0e8bc674d30f25770351235fa45833d6e4b2c70431e7dc13882aa712901eccd", 1, 6),
    1291: (101607, "77d448036e4038bccc4f5338c94d1394e32267b2c026bd14241f624701d47067", 56, 256),
    1292: (101608, "99c2c3caf10cdd4f529ca03ca4218d34f2a53b6f881882dda0a296b878eea6b5", 56, 256),
    1293: (101609, "b13b0eca8c25a7fc4fcfe91811ec774dd2a31feb4d0693ec8403c536c526b6f1", 56, 264),
    1294: (101610, "ba3f6ec936915ce90e96ffb3be5535d975f6116a45363c421470e0fc19f2e652", 56, 264),
    1295: (101611, "b3f98f97018b04ebfea76418ec7650561cda03208d9612ad8f09a031bbec4500", 1, 6),
    1296: (101612, "a747ea29d4cd5784c69b17de1a3d27440a728f0f022ae7ef5aae396b5b4b184b", 56, 288),
    1297: (101613, "58f6696a404ff683016edf6eebc80c6c7c609f8c14257c2cb0ee01c592088f46", 56, 288),
    1298: (101614, "1c08b93a800ce2493c94dd2f6a146c1c4eb08695fe77b494906cd6308d1c0fd0", 56, 288),
    1299: (101615, "61bf1e857ea4136b4043ac78830904d019f4eade7dd0f67043c2602654767126", 56, 288),
    1300: (101616, "20bae51c3689a9313ae0eb15da9082c25f613799d2546992968ac22efb7b738b", 56, 296),
    1301: (101618, "c1047678d75e683bc0707488cd0c110e434bb9ae197f34302e294e37592b34fc", 56, 288),
    1302: (101619, "2b2986bc30be07c9c63ab54e197151776e28433b6c41b8aca543b66139ebb7d7", 56, 304),
    1303: (101620, "685f481bfcb81da1e8adf3ca2219332ac9e3443f394c77f77a001eb999b71955", 56, 304),
    1304: (101621, "00c46d8b76cf67ad8cad0e5b0c0bd334b3e99a347eda6ba08b3c974830c1cac0", 56, 320),
    1305: (101622, "73cecf210d4110849b0606aa005c20432f3596d80c3e619f02ccb158f0bac94e", 56, 320),
    1306: (101617, "c6aa7c57f37f6711cace36e3bff7497b8a64eb17882f3de3f0f8f8e7fe081705", 56, 328),
    1307: (101623, "24f8ca79928993663bfa34856afbddd16e5f881fc917b1e60951220664173d70", 1, 10),
    1308: (101624, "f15966c418ef795f2d1bcbee6d5c1218884467927e7f79753af7b0ed4accf54f", 1, 6),
    1309: (101625, "37fd68970c4bdf008a547b6beb3186f2925deced3b5bad3e6ebbc3a766f8aac5", 1, 5),
    1310: (101626, "864c88511dd6b01e1710c05c0ab36dcd94864ec37c58fddffd8932d02e4d5825", 1, 6),
    1311: (101627, "c58f80d2518f676bac81b8d116b23a3e0b04e0d99b35d8d7baef00e4c5591fba", 1, 9),
    1312: (101628, "35f18778c64b8b4c1fc491cda0d82591c4735e7e8987c5f80f6e0a768de1b35f", 1, 9),
    1313: (101629, "ffd58b6aee2f3baca196a7439f279777a1e4f21185cb156ee74ff2ebf95d64d0", 1, 8),
    1314: (101630, "7fa9890a69d6becb5cd25eea63345ea16944ed053e849d642728eca85e1c2089", 1, 10),
    1315: (101631, "00684b3e3c2dad913438ba2296fff009af0dfb5fa0e22955d2da884f74a2d459", 1, 9),
    1316: (101632, "39883eee1ce29921f22833709d7d91cb2d6e32932e3a41a1c92819ae93af5229", 1, 9),
    1317: (101633, "a40b09da187d14c54bda97b359a47559118e738dfcbf61819d7d5fa88ef27662", 1, 18),
    1318: (101634, "9d0d0f0a4fb1523a6a9ecf4dbae238407ce355b208e94441f43cf151e754344e", 1, 28),
    1319: (101635, "35add61d2a01ead6acd609bb7a3d618619158599ffb7bfef4a4a9325bb03d9a2", 1, 28),
    1320: (101636, "da2f86f75fd4f29da1262ea241266cf32226793afd40161c48eb12c5f568ae3b", 1, 14),
    1321: (101637, "9d4ea7122862202150bcfbb6ec97d024dea284837a89ac2edb372e61d11afc8c", 1, 11),
    1322: (101638, "47a6f05b9c0149c2d810e3d94395a68b4db9f6564a957d7fb870c1aef98f4e1e", 1, 7),
    1323: (101639, "24b3592026f764507d27cd192f040b7db3dd85ec677b4722547dbced9a665d3c", 1, 30),
    1324: (101640, "bf3862c378a887e289a8003a7d3d72d9cf5bef2569345c7c8b806b55ce8c1203", 1, 30),
    1325: (101641, "6c594e87f11679a9a0668da171cddf78550156d4180cdf139caaaca39838043d", 1, 28),
    1326: (101642, "88b0ef10929be17a620612d87266b32489c0cb007bfc26c1cb9900516cd4a6ec", 1, 28),
    1327: (101643, "4c07f415bdbaf534e2691b3e1b3635002bf6ae007898b22cd8606c2ac60f0471", 1, 17),
}
# Existing R8 delivery: second complete batch, one group spans both splits.
R8_EXTRA_NAMED_GROUPS = {
    1134: (101450, "9c18739de80b0274910d186dc0c8afa0df801810fb3de6c35423cd9e99fe4fd1", 56, 320),
    1135: (101451, "38431c142bcb9582ac9b6e47a42665b7ea420364e4f6a0d5a384dc4eb6e34d67", 56, 320),
    1136: (101452, "62d2ddf1c9f07dfd0cb8483c0f1605ddbc5d5dbe60a05a6098deeb2471437bbe", 56, 296),
    1137: (101453, "1026fe1ead5c9bd6b6cfc5b05b4881f106de37681441f490d5978fad2f9abb4a", 56, 296),
    1138: (101454, "f0ca66e62f937180a4986f4fb649b0d63a2f05acb75dfa0aaeb8c1a4c8ac11f3", 56, 296),
    1139: (101455, "85ee0dd67d2e9213eee003f50902780a4653fb3fe0b4256fedbe05a8435a0bbc", 56, 296),
    1140: (101456, "5c601404c90101c3a521d3286b9bc28682ce43266d92941d1a1072c578dc328f", 56, 256),
    1141: (101457, "9e63d405b617cae5db16d59f5a13ec67a811f7a5b390cafd3e43f73722ac7b69", 56, 256),
    1142: (101458, "ed21832ba5329be1d504d7c83be145f117eb0ddc8caf7be05690d624074b4ab4", 56, 256),
    1143: (101459, "329fca239eb074d26e25384d4661def347428bd6c712e1a7bbfe5a96d6b8ddaf", 56, 256),
    1144: (101460, "255f91a128d2131b4ab698eb9e582234cc4e41a974c012bec3797bb13a01bb0c", 56, 296),
    1145: (101461, "b6b2e3ab83c25ebf84bf8c15ce91d7154b6998cbf53e41e672ec461eb4618370", 56, 296),
    1146: (101462, "da454bcdea56952c6e60cba416e4d3f390be4cd1d9cf343c98b0f2202b0f9f24", 56, 296),
    1147: (101463, "d8f3701010c72f9f46614dbb694763e8e75effd5349e9c008da1cda54144ee33", 56, 296),
    1148: (101464, "77097f9f594030ae5e16eee14ae6bc832996afed6f779e747f0e75fcf1ace306", 56, 288),
    1149: (101465, "f7ca99a0cdba9816c2eb0bf97ff3715f6c0a3aa52304f97fc655e699c2fd8f02", 56, 288),
    1150: (101466, "9a006cae16c4fa25df10ed6fe42a4476992a4ac9eae1a93d3a4108bc6cf59303", 56, 288),
    1151: (101467, "7f546a553a3ed41252ea773bc6aae83fc71764c53864e112832af2013f3c807e", 56, 288),
    1152: (101468, "03612b78bb564146134ee9b90b51adb638d9d79f53dfd34c48e2cf5a7b4b8f78", 56, 384),
    1153: (101469, "169d3d9de2d210124e0ffc8f126f313694802ab951eea1926469f123b90e9d03", 56, 384),
    1154: (101470, "9b091f58454a4fc1f2ef153a44bda4bd14faef9ce95c113e8bad957c2e5351ff", 56, 384),
    1155: (101471, "f3126848c0aa531909753e09fff59a3a2d7846e1b21cfb6da0560873af10746f", 56, 384),
    1156: (101472, "cd2c1e58d7744b0f567c06af6bc07468d6f3c1704a025e5ce4add71d0d0cea7a", 56, 272),
    1157: (101473, "39934184702c407f72ec7f96ff9912f48a8062d99b67dfb574810a369daf6ff3", 56, 272),
    1158: (101474, "ec4e2ee0b0bb7dcafd21aece3407d97dc1573b330f0cdfdf43cae810809fb2ac", 56, 272),
    1159: (101475, "ee54d27c937e0b8dd0ed9500694c096517d207283becbb96dae884de1dcb17bf", 56, 272),
    1160: (101476, "9422969bcb3d5bdd045df99292bf326d9091195536fc02ac6858549f6d87931a", 56, 456),
    1161: (101477, "b2b8731cf30952360fefd6bdc7d7bfdd5b068bcd1aba92b6a239a15f5c13b613", 56, 456),
    1162: (101478, "7fa4929ad97f28912df47aa6f44b779d61caa26f9a24bf51ff806296c0faacbb", 56, 456),
    1163: (101479, "58384fa3fc673bbfb56c3a8fc1c62925f7be206eba7c3cca8e3a379b59459ca9", 56, 456),
    1164: (101480, "931d250e797c52dcabb8ec03e7c3054833f6fe2445e825303f532d0177428d57", 56, 456),
    1165: (101481, "d4baf3306f250079884a8d86ec99801f849442d4e3d58497a5a46b1b7ce614aa", 56, 280),
    1166: (101482, "08b133ab774f1c5f0960456b9dbbc5dbc7022f52444fb65cc93dc4496347e70a", 56, 280),
    1167: (101483, "80f268fe6f67a24a8d0cec7683b2be94338dd84fb8195c1286fc695664a812b3", 56, 280),
    1168: (101484, "537b0d90ce64f143338f637b3cd47305a446e85fae0b73595a7f544fef32ee52", 56, 280),
    1169: (101485, "f7a9e8a71169ef362105b1cd7a8ec1c874d5b339d6618f75f90429ce4ca6aa6f", 56, 296),
    1170: (101486, "b846b9f31484f251586d7275b95792b332d31a8c5ba15fd1caf3dcc2fdffc2be", 56, 296),
    1171: (101487, "21f85e7e79d3a436d2c0e396fca0e542b33c66740ede7e764ab52054ae875f96", 56, 296),
    1172: (101488, "88013d3f146b9adbc2b152b0e1a48cbbfac1f6942b0eeb795a19fef4f1793adb", 56, 296),
    1173: (101489, "81080bab3410a81a2fe6b722a9a59677215c52dae580a152750e1d4561dbc008", 56, 255),
    1174: (101490, "661fc6a0bfffa1465b0f4f8400cf766684fc98648e9b1fb14c6e3fb7773c253b", 56, 232),
    1175: (101491, "5329caf51f3655d45420d92b431999e6928c4a11bcf7db219fa23c2642d34f7b", 1, 2),
    1176: (101492, "ef3219f23e89b936f6f693d875f23208b424ac1fbf4e6da78be45e0aba5d9838", 1, 2),
    1177: (101493, "f7c2d0695f558b972291aa4595b3d01ee37d7df1fe87384fef798bec025d985f", 56, 352),
    1178: (101494, "9264e378d5157af3f4201e6e6a3a1e23b80331e16c4f9d0868d44bbe029767a7", 56, 352),
    1179: (101495, "e315c6bbd6a8ca8a85c6ec2b5423a7a6e327e66f60237f5bdb91b4eaeceb6119", 56, 352),
    1180: (101496, "17f5c4a0f4eec66cde24269e13ca406f6874153fdbbedaeffa9bcc7161efd20d", 56, 352),
    1181: (101497, "44bddf42f15f00bbf9c3e73c7551cc490b64bf2ae3d0b1a897b938bbc52bc020", 56, 216),
    1182: (101498, "03e6e29d811094465c71b60a0752a84e78eccb43c8f4366d12ec54b234ee0863", 56, 216),
    1183: (101499, "59f740e3d51bb12a40a32538cd9bca1db200e4606327cf6296b5d2b2dd0f96e9", 56, 224),
    1184: (101500, "9e4fd75bf354aa6191dc29dabfad3e9505a703d39333649febf6ffab4c2e311b", 56, 224),
    1186: (101502, "76b481fbf5b8c1f2809c76753a2592de186476f5326f2afd9e5f2f6914ec560e", 1, 6),
    1187: (101503, "e64045b76b218cb93041e4a4d132050b8565987a6d726b6a5d6a83f0adcc6475", 1, 5),
    1188: (101504, "7f152bb4656e1c085530e094e434f111048ab758c4bc0d1394553d32435d3fcb", 1, 6),
    1189: (101505, "8f72559fdae69fa9aa89ca5c56f87cf845b0ed0de07a1d8ef363323cb9f7b4d9", 1, 6),
    1190: (101506, "8a8bbc732ebdb0ec8e2b76ddfeaf5f769336d93ae1b929057760fd87de0b0994", 1, 5),
    1191: (101507, "a02ca741dc90d8557d90ae5da204a5db68d34c937a5af7838021ff38508ba0f7", 1, 6),
    1192: (101508, "e99e8be86d1add9e265755b41d5f8d93266f80a2d2c5ed2d71429a8446f8ee8b", 1, 6),
    1193: (101509, "1124b73660681e2bbe0c9b82f2becf166bf2df671402c008e47e84db1842a4b7", 1, 6),
    1194: (101510, "d1dfa5e76771680bb5204646af7971512e9a1f5012b79bae53dd040c9feb5d2e", 1, 4),
    1195: (101511, "d82c951a71c562b67a069d27799d15c7b194c9a6f4e4bdc790de6fda8b7ae668", 1, 4),
    1196: (101512, "8e896e7656d364242fd0098ee4831a8558c3de75e7a85141d3ac8ff70f6122a7", 1, 4),
    1197: (101513, "8ec9b385b1488fb227c26a6375b3147a7db9988fb18e9088bd7635a24ca17db4", 1, 4),
    1198: (101514, "95efaaa3e46f0c0cf1e6e8a8e5e2d4bd7764dd89153781faf13305123456689c", 1, 4),
    1199: (101515, "3e67c7dfe84ea5551241812e25a2b7d5271038e2af3d98f90b0f304b8cd9fe56", 1, 4),
    1200: (101516, "2d0795a60ee7ed8fb1ca9ca8654058840ff24ed3a133c5cc192ff28abfe29d3d", 1, 4),
    1201: (101517, "f66bd57f375dd0e551ef1b2f356b8860cc663a9523cc0311ea49ca9a4560243b", 1, 4),
    1202: (101518, "0ad490fcdf0915fb052f9a35304a5dfdc0d192c3e09161d566b6bc19d8229543", 1, 4),
    1203: (101519, "bfe1381b3f6034fab9ac1ad46746c22cd47f39522ab317aa8cf06ae3a14c218d", 1, 4),
    1204: (101520, "8448f39640849e99726fb5c024f858a2d4daeed4e48bad9346ac97ad3dcabb76", 1, 4),
    1205: (101521, "12a9e3b2261a6c36767e80fef673f77bf999946289217f883fc2c5b37026bea0", 1, 4),
    1206: (101522, "b25e6b792441811dfc2b9607bb28c3d0d1652775e534432c102e7d37523cfa55", 1, 4),
    1207: (101523, "0cbb4bc8a47268578c865d4b96d049ff673e22403713caed6329610bc8b8ab3e", 1, 4),
    1208: (101524, "6c93f144668e35fcc4d98002c2de7411bf4fdb3bdbb5b63923df6d903013a1ba", 1, 6),
    1209: (101525, "e0e42ed53a365566fa379da748883e542b9642520f59457c98957cf462c7ffcc", 1, 6),
    1210: (101526, "34db2eb779782fa2b18ced14d1128b65d5ea388a7390a1e8b26052c57197a12e", 1, 6),
    1211: (101527, "08192bc842d70911228fe309b8b84c3e0b36ff2c25e1210a8c70433691a0b671", 1, 6),
    1212: (101528, "d0db50e4d16769a4691938d0c331e8b9a2d64d81a3935f8e4de90dce443e4bee", 1, 6),
    1213: (101529, "593f6bd0cec311a3f2544b6d449992f18dba4e3643c1d8a3608b0f7e5f80c1f4", 1, 6),
    1214: (101530, "f8757aeb6a0b0b1eb98838ed43f1837c446b9707c7924042291de07fcaa62e71", 56, 288),
    1215: (101531, "b72c6bb261e0cc036ca0acf79e18203c2611ef42876c9b849c1f86a3ec1f90f8", 56, 264),
    1216: (101532, "a36c967f6f5fce2e3d9c0522d63c8f43ea68e46fa931a9b16900bafd4b86f3d6", 56, 312),
    1217: (101533, "b2c9f67ef732fe5ee91a2b3f6a8d6e63033d877d1907e09ffe560c3948b97d0d", 56, 312),
    1218: (101534, "2b5f69e6b5b64a7f15ecbf6466a6c7699c07ff59e145f16c771c2061bb78da4a", 56, 304),
    1219: (101535, "61f243985803fb8ef88a00d143b0d768e580c2f8e8fc27ced43a1789fb48eaaa", 56, 304),
    1220: (101536, "d46a2dde3a6b0839eb2e642440935a9505cb83ddb27a9bce81b548e28b32fb75", 56, 296),
    1221: (101537, "34c5a43362aabf914a6ee945065354888acee4972afa3654e4f1efd7e06cf41d", 56, 296),
    1222: (101538, "9ed9716d6b436da1bd461143ab1406c015e10d5724c96e12db050dc0548920d4", 56, 312),
    1223: (101539, "fb986f73964c07b2e6fc82df1b6781ede0df3a2d92678a04be6354ef19ab91e4", 56, 312),
    1224: (101540, "54567ed4f3c2cdd24f96aaa26a5ee32ec7acd0cff222a59aa42381a2e7fee7cb", 56, 304),
    1225: (101541, "76863fcdbbe1ade52a9e23da96577d76266995a8518e78520302c8ad8af02fd9", 56, 304),
    1226: (101542, "9cfebec91ed2ddf87d0932230524a57c7dfdca7a591cc25a7bf9f5aebac80de0", 56, 312),
    1227: (101543, "4a016e2eee919b23c6a28c74a4db76e8d4f82cbccda345b1fd60981d14942df9", 56, 312),
    1228: (101544, "ff7e8fe4fff8adf0f962e61073c2e2df32733a014cf02963b9fb188dd40e0b71", 56, 288),
    1229: (101545, "dc45011cfe219850ae4124cc8dcab2f770a1d8c28573c6ab8223530a55bd8ae0", 56, 288),
    1230: (101546, "d9f2978201fabb90bee4ac6dc4350206e822bc8584acfbd5a15c691b83502307", 56, 320),
    1231: (101547, "8655f8c5e4b8e47675b12f654d85b6abacf9760b53855bebbd371c6655ceec45", 56, 320),
    1232: (101548, "190896b84c844423b24df02969574f6235141713bce01e8515c45380a477c018", 56, 312),
    1233: (101549, "5c4a20213125da91830be8595cf4cf1c312f9ca8d80b86d15da0831a5db9e6c4", 56, 312),
    1234: (101550, "990aff3e9d2369aad5e64df7982e90efd47a1a9df7855644e3beeaed91d267d1", 56, 336),
    1235: (101551, "80b63f7bc5ba3fbc188b8870ff7b6ce460f3668ab3a788ad92bd0728b300d447", 56, 336),
    1236: (101552, "a52ed391ce8b88ae53911bff6d606237bfc8542045377ca88426146159e721b2", 56, 264),
    1248: (101564, "3cb7ea546c3e95da7cd328233184dfbe00df728e99ef96af44d1234fbd4dda51", 56, 312),
    1249: (101565, "d2d89a11d8d2fe6bce708fd7214ab5cbf53aaaf5fb76179fd209b7d7f3cd3e57", 56, 312),
    1250: (101566, "79925ecfa2b4a24a421b4c48c7178c11dd316dfea19ce0d5ecf536aa72ca310d", 56, 304),
    1251: (101567, "d6611131c47198584e8f6e1cb02d0db826d05fec62de1f3dedefc5e546e98e32", 56, 304),
}
NAMED_GROUPS = {**R4_NAMED_GROUPS, **R7_NAMED_GROUPS, **R8_NAMED_GROUPS, **R8_EXTRA_NAMED_GROUPS, **R9_NAMED_GROUPS}
RESIDUAL_GROUP_IDS = frozenset(GROUPS)
GROUPS.update({gid: ("r4", row[0], row[1]) for gid, row in R4_NAMED_GROUPS.items()})
GROUPS.update({gid: ("r7", row[0], row[1]) for gid, row in R7_NAMED_GROUPS.items()})
GROUPS.update({gid: ("r9", row[0], row[1]) for gid, row in R9_NAMED_GROUPS.items()})
GROUPS.update({gid: ("r8b3" if gid < 1280 else "r8b4", row[0], row[1]) for gid, row in R8_NAMED_GROUPS.items()})
GROUPS.update({gid: ("r8a1b1" if gid <= 1181 else "r8a1b2" if gid <= 1230
                     else "r8split3" if gid == 1236 else "r8a1b3", row[0], row[1])
               for gid, row in R8_EXTRA_NAMED_GROUPS.items()})
STRICT = "STRICT_PIXEL_RECEIPT"
BOUNDED = "BOUNDED_CANVAS_RECEIPT"
SOURCE_PALETTE_SHA256 = "32870080c47537a59beaf770b6df7bd79820fd52a23825058460900494f0b4b0"
PREVIEW_PALETTE_SHA256 = "653d6fbb16ac7c48a25c8200fdb766ab7c65881182b76811a225ca928c6dc530"


def _verify_preview_palette(raw):
    """Check the historical candidate's PNG palette and index-zero transparency."""
    pos, palette, transparency = 8, [], []
    while pos + 12 <= len(raw):
        size, kind = struct.unpack_from(">I4s", raw, pos)
        end = pos + 12 + size
        if end > len(raw):
            raise ValueError("truncated candidate PNG chunk")
        data = raw[pos+8:pos+8+size]
        if kind == b"PLTE":
            palette.append(data)
        elif kind == b"tRNS":
            transparency.append(data)
        pos = end
        if kind == b"IEND":
            break
    if (pos != len(raw) or len(palette) != 1 or len(palette[0]) != 768
            or sha256(palette[0]).hexdigest() != PREVIEW_PALETTE_SHA256
            or transparency != [b"\x00"]):
        raise ValueError("candidate palette or transparency mismatch")


class LateMotionAssets:
    def __init__(self, directory, *, allow_bounded=False, color_preview=False, pins=None):
        if type(allow_bounded) is not bool or type(color_preview) is not bool:
            raise ValueError("bounded and color preview policies must be boolean")
        self.directory = Path(directory)
        self.allow_bounded = allow_bounded
        self.color_preview = color_preview
        self.pins = dict(PINS if pins is None else pins)
        if set(self.pins) != set(PINS):
            raise ValueError("incomplete late motion package pins")
        self._stack = ExitStack()
        self._archives = {}
        self._receipts = {}
        self._color_receipts = {}

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def close(self):
        self._stack.close()
        self._archives.clear()
        self._receipts.clear()
        self._color_receipts.clear()

    def _archive(self, filename):
        if filename not in self._archives:
            length, digest = self.pins[filename]
            self._archives[filename] = self._stack.enter_context(
                R123Assets(self.directory / filename, expected_bytes=length,
                           expected_sha256=digest))
        return self._archives[filename]

    def _frame_archive(self, spec, path):
        """An exact member must occur in exactly one pinned split; never guess or fall back."""
        names = (spec,) if isinstance(spec, str) else spec
        matches = [archive for filename in names
                   if path in (archive := self._archive(filename))._members]
        if len(matches) != 1:
            raise ValueError("private late motion frame missing or ambiguous across splits")
        return matches[0]

    def _receipt(self, route):
        if route not in self._receipts:
            filename, member, _, _ = ROUTES[route]
            raw = self._archive(filename)._read(member, MAX_INDEX_BYTES)
            self._receipts[route] = json.loads(raw)
        return self._receipts[route]

    def _color_receipt(self, route):
        if route not in self._color_receipts:
            filename = ROUTES[route][0]
            member = f"{ROUTES[route][3].removeprefix('tw85-')}-color-preview-receipt.json"
            doc = json.loads(self._archive(filename)._read(member, MAX_INDEX_BYTES))
            if route == "r4":
                meta = doc["palette"]
                valid = (meta["source_palette_sha256"] == SOURCE_PALETTE_SHA256
                         and meta["native_runtime_palette_verified"] is False
                         and meta["raw_index_pngs_retained"] is True)
            else:
                valid = (doc["palette_sha256"] == SOURCE_PALETTE_SHA256
                         and doc["native_runtime_palette_verified"] is False)
            if not valid:
                raise ValueError("candidate palette receipt mismatch")
            self._color_receipts[route] = doc["images"]
        return self._color_receipts[route]

    def sequence(self, *, source, source_id, graphic, spr_sha256, sequence_index):
        if source != "hf74" or not isinstance(source_id, str) or not source_id.isascii() or not source_id.isdecimal():
            raise ValueError("late motion requires explicit hf74 group ID")
        gid = int(source_id)
        if str(gid) != source_id or gid not in GROUPS:
            raise ValueError("unaccepted late motion group")
        route, expected_graphic, expected_spr = GROUPS[gid]
        if type(graphic) is not int or (graphic, spr_sha256) != (expected_graphic, expected_spr):
            raise ValueError("late motion graphic or SPR identity mismatch")
        if type(sequence_index) is not int or sequence_index < 0:
            raise ValueError("invalid source sequence index")
        data = self._receipt(route)
        group = data["motion_groups"][source_id]
        if (group["graphic"], group["spr_sha256"]) != (graphic, spr_sha256):
            raise ValueError("private receipt group identity mismatch")
        strict = group["sequences"]
        bounded = group.get("bounded_sequences", [])
        if any(group.get(k) for k in ("mixed_sequences", "sentinel_sequences", "unresolved_sequences")):
            raise ValueError("unaccepted incomplete source sequences")
        sequences = {s["index"]: (s, False) for s in strict}
        for s in bounded:
            if s["index"] in sequences:
                raise ValueError("duplicate bounded sequence")
            sequences[s["index"]] = s, True
        if len(sequences) != len(strict) + len(bounded) or set(sequences) != set(range(group["all_source_sequences"])):
            raise ValueError("late motion source sequence inventory mismatch")
        if gid in NAMED_GROUPS:
            _, _, expected_count, expected_frames = NAMED_GROUPS[gid]
            if (bounded or len(sequences) != expected_count
                    or sum(len(item[0]["frames"]) for item in sequences.values()) != expected_frames):
                raise ValueError("named source inventory differs from verified atlas")
        if sequence_index not in sequences:
            raise ValueError("late motion source sequence missing")
        seq, is_bounded = sequences[sequence_index]
        if is_bounded and not self.allow_bounded:
            raise ValueError("bounded late motion sequence requires explicit opt-in")
        _, _, archive, prefix = ROUTES[route]
        paths, grades, bitmaps = [], [], []
        for frame in seq["frames"]:
            if len(frame) != 4 or any(type(v) is not int for v in frame) or frame[0] < 0:
                raise ValueError("invalid late motion frame")
            bitmap = frame[0]
            meta = data["motion_bitmaps"][str(bitmap)]
            grade = meta.get("grade", STRICT)
            if meta["bitmap"] != bitmap or meta["path"] != f"motion-{bitmap}.png":
                raise ValueError("late motion bitmap identity mismatch")
            if grade == BOUNDED:
                boundary = meta["boundary"]
                if (not is_bounded or not self.allow_bounded or not boundary["excess_all_zero"]
                        or boundary["canvas_prefix_sha256"] != meta["indexed_pixel_sha256"]
                        or meta["strict"]["status"] != "STRICT_DECODE_REJECTED"):
                    raise ValueError("unqualified bounded late motion bitmap")
            elif grade != STRICT:
                raise ValueError("unaccepted late motion bitmap grade")
            path = prefix + "/" + meta["path"]
            self._frame_archive(archive, path)
            if self.color_preview:
                color = self._color_receipt(route).get(path)
                expected = prefix + "-color/" + meta["path"]
                if (color is None or color["path"] != expected
                        or color.get("grade", STRICT) != grade):
                    raise ValueError("unqualified candidate color frame")
                self._frame_archive(archive, expected)
                path = expected
            paths.append(path)
            grades.append(grade)
            bitmaps.append(bitmap)
        if not paths or len(paths) != seq["count"] or is_bounded != (BOUNDED in grades):
            raise ValueError("late motion frame count or grade mismatch")
        result = {"source": source, "source_id": source_id, "graphic": graphic,
                "spr_sha256": spr_sha256, "sequence_index": sequence_index,
                "scope": "TW85_BOUNDED_GRAYSCALE_SEQUENCE" if is_bounded else "TW85_STRICT_GRAYSCALE_SEQUENCE",
                "action": seq["action"], "direction": seq["direction"], "duration_raw": seq["duration"],
                "paths": paths, "bitmaps": bitmaps, "frame_grades": grades,
                "source_fields": [f[1:] for f in seq["frames"]],
                "original_timing_verified": False, "original_palette_verified": False}
        if self.color_preview:
            result["scope"] = ("TW85_BOUNDED_CANDIDATE_COLOR_SEQUENCE" if is_bounded
                               else "TW85_STRICT_CANDIDATE_COLOR_SEQUENCE")
            result["preview_palette_sha256"] = PREVIEW_PALETTE_SHA256
            result["source_palette_sha256"] = SOURCE_PALETTE_SHA256
        return result

    def runtime_sequence(self, atlas, reference, *, source, source_id, spr_sha256, sequence_index):
        if source != "hf74" or not isinstance(source_id, str) or not source_id.isdecimal():
            raise ValueError("invalid runtime late motion provider")
        gid = int(source_id)
        graphic = reference["graphic_id"]
        matches = [c for c in reference["candidates"] if c["graphic"] == graphic
                   and c["spr_sha256"] == spr_sha256]
        if len(matches) != 1:
            raise ValueError("runtime late motion provider not an exact candidate")
        if gid in RESIDUAL_GROUP_IDS:
            refs = [r for r in matches[0]["references"] if r["source"] == "hf74"
                    and r["pointer"] == ["groups", source_id]]
            rows = [r for r in atlas["runtime_residual_resources"].get(str(graphic), [])
                    if r["group_id"] == source_id and r["spr_sha256"] == spr_sha256]
            qualified = len(refs) == 1 and len(rows) == 1
        elif gid in NAMED_GROUPS:
            # Require the candidate's actual named source row to carry the
            # exact hf74 group number + digest, not only a graphic or name.
            pointers = {(r["source"], tuple(r["pointer"])) for r in matches[0]["references"]
                        if r["source"] in ("tw85_grid", "tw85_spr")}
            qualified = any(
                (row["source"], tuple(row["pointer"])) in pointers and any(
                    g["group_index"] == gid and g["graphic"] == graphic
                    and g["spr_sha256"] == spr_sha256 and g["status"] == "STRICT_COMPLETE"
                    for g in row.get("detail", {}).get("visual_reference", {}).get("motion_groups", []))
                for row in atlas["rows"])
        else:
            qualified = False
        if not qualified:
            raise ValueError("runtime late motion provider lacks exact source group reference")
        return self.sequence(source=source, source_id=source_id, graphic=graphic,
                             spr_sha256=spr_sha256, sequence_index=sequence_index)

    def read_frame(self, sequence, index):
        if type(index) is not int or not 0 <= index < len(sequence["paths"]):
            raise ValueError("late motion frame index outside sequence")
        plan = self.sequence(**{k: sequence[k] for k in
            ("source", "source_id", "graphic", "spr_sha256", "sequence_index")})
        if plan != sequence:
            raise ValueError("late motion sequence plan changed")
        route = GROUPS[int(plan["source_id"])][0]
        meta = self._receipt(route)["motion_bitmaps"][str(plan["bitmaps"][index])]
        spec = ROUTES[route][2]
        gray_path = ROUTES[route][3] + "/" + meta["path"]
        gray = self._frame_archive(spec, gray_path)._read(gray_path, MAX_FRAME_BYTES)
        if sha256(gray).hexdigest() != meta["png_sha256"]:
            raise ValueError("late motion PNG digest mismatch")
        if (len(gray) < 33 or gray[:16] != b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
                or struct.unpack(">II", gray[16:24]) != (meta["width"], meta["height"])
                or gray[24:26] != b"\x08\x00"):
            raise ValueError("late motion grayscale PNG header mismatch")
        if not self.color_preview:
            return gray
        color = self._color_receipt(route)[gray_path]
        color_path = plan["paths"][index]
        raw = self._frame_archive(spec, color_path)._read(color_path, MAX_FRAME_BYTES)
        if (sha256(raw).hexdigest() != color["sha256"] or len(raw) < 33
                or raw[:24] != gray[:24] or raw[24:26] != b"\x08\x03"):
            raise ValueError("late motion candidate color PNG mismatch")
        _verify_preview_palette(raw)
        return raw
