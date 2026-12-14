# PET 独立外观目录 R4/R6/R7 增量（候选）

#895 精确候选 CI 49337398873/job 151822870023 通过，合并 45dc51040da175a9cfc1e04d59ef04198b8d0cc5 / tree 8fb8751356748bc63b9735732b67b6437a93a672 与候选一致。1034/1353已可播放。用户要求原版阶段只归并外观，所有历史数值原样保留。

本轮实际核对缺口与现有reader：R4 1组、R6 17组、R7 97组，115个不同SPR指纹。重新取得并读取R5 Part-1/4、R6 Index/Assets-2/3/4/5、R7 Index/Assets-1/2共十份必要分包，R7复用R6跨包帧按已接受reader约束。先前R8/R9/R10及R123依赖不变。late/private reader本地Git blob与远端一致（15b37043f7c3215c2746e1500a2b25aa1153e18f / 0f6e385ef62580b17f3a58c13cbed01635ab70e1）。所有访问包通过既有固定长度及SHA256验证。

实际audit及两次独立Xvfb/Tk运行：115组新增播放入口、8463个严格动作选项（R4 56，R6 1497，R7 6910），每组首段动作共1536帧实际解码；7组窗口各3帧（R4 1组、R6/R7各3组）共21帧逐像素通过，旧计时器取消和缺图拒绝通过，两份派生回执逐字节相同，SHA256 dada39f77d4d47f45646b472c9622295c21706a25ffba13a3e6314acbdbe5463。脚本Git blob 7ac930fa026e90d426891180d4c96c1c981df52e、验证脚本081002fcec2cbe95ba7cc2c0f24b87f4780510ae、回执7eea6327a5aae00cfff725361429ac7f6f16c416。累计1149可播放/1353，204未覆盖，26944动作选项。以前44 bounded/16 sentinel仍未开放。非全动作逐帧验证，灰度现代预览非原版调色/计时，非Windows验收。不公开私有画面、不读改数值、不统计官方种类。

    python tools/pet_visual_catalog_r467.py <R123.zip> <baseline.json> <late_directory> --audit
    python tools/pet_visual_catalog_r467.py <R123.zip> <baseline.json> <late_directory>
    xvfb-run -a python tools/test_pet_visual_catalog_r467_local.py <R123.zip> <baseline.json> <late_directory>

NEXT：现有后期reader的294个精确缺口资源全部接入。剩余204组需按SPR指纹/来源位置分层回查原始资源或缺失证据，不再重复接入已通过的115组。之后继续完整动作、原版配色/计时与应用实际验收。NPC锁定。
