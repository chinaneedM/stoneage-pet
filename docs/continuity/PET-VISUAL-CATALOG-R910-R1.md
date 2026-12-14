# PET 独立外观目录 R9/R10 增量（候选）

#894 CI 49336212941/job 151818640194 成功，合并 90f98529b899d647e37fcbc4b63152adea1e6b5e / tree e13b4595be2f20f559ec432da3a05d80476711cc 与验收候选一致。原983/1353可播放。继续用户外观先归并、各版本原数值保留指令。本地复核既有late reader及private reader Git blob与远端固定版本一致。

实际读取 R9 Index/Assets-1/Assets-2、R10 Index/Assets-1 五个新增必要分包，沿用R8三包、R123及#890原固定基线。所有使用的分包由原读取器进行长度及SHA256校验，复用跨分包R9帧证据，不擅自替换。另取回的R9 Assets-3未用于本轮。53个候选物理位置只对应51个独立SPR SHA256：1550、1551、1552的图号101866及SPR指纹9124d63bc1534668b140aeaf7c04a79e988db90d902fa2e34207e2d8bc30a16d一致，只恢复一个资源入口，不计三个宠物。R9 28、R10 23组新播放入口，2,892个严格索引动作选项；44个bounded动作与16个sentinel头记录未开放播放，保留在原证据。每个新增资源首段动作合计849帧实际读取并解码。所有其他已播放入口保持不变。

本地一次audit及两次独立Xvfb/Tk运行，两个回执完全一致，SHA256 0a9826850b32776d00ba866a5d67e7964cb90e8d8601fa6fc24612a2629beaf9；六个不同资源（R9、R10各3组）的18帧实际窗口与独立画布合成逐像素相等；缺图拒绝及旧计时取消均通过。脚本Git blob 153abcc7dd2d6728dc2faa0c7e14c2d349aabc22、验证脚本 ad27b799ec9467c913bc80fcefe94602aca767be、派生回执 aac52c2f1f8b7d554662f5d56a073653ab06b0a1。可播放1034、缺口319、总资源1353、累计18481动作选项。仅灰度现代预览；非原版配色、时钟、完整动作逐帧证明或Windows实际验收。不公开原始资料/图像，不读游戏数值，不改历史参数，不确定最终宠物种类数。

    python tools/pet_visual_catalog_r910.py <R123.zip> <baseline.json> <late_directory> --audit
    python tools/pet_visual_catalog_r910.py <R123.zip> <baseline.json> <late_directory>
    xvfb-run -a python tools/test_pet_visual_catalog_r910_local.py <R123.zip> <baseline.json> <late_directory>

NEXT：现有读取器剩余115个不同资源候选（R4/R6/R7）。优先接入R7与其共享R6依赖，随后清理剩余204个无读取器候选的实际资料缺口。保留bounded/sentinel独立处理边界。NPC锁定。
