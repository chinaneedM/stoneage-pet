# PET 候选配色方向与TW10源倒计数显示（候选）

#899 CI 49344135901/job151847205125成功，合并 6edb09443ae7070fbd7c419f67fa9e59357e5b69，tree 3ee7a0c2a494940d97da9a389e02bfa8d73e6578 与候选相同。严格1342/1353，受限1349/1353，四组不完整仍拒绝。继承外观先行、历史数值原样保留。

已核对本地依赖的远端精确blob：timing 77b448ca25f8b2947ccefae31d4828d298a0aa0b、late 15b37043f7c3215c2746e1500a2b25aa1153e18f、boundary 8cd16253195f7bb033134eb4c7b729afe5afdd33、residual df22399db6053b21a49c7e356f91f4c761468ae3、catalog 2ce6ad990cf9cc578d789e718c4e580e9d9ea006。原R101证据固定blob4623037e3ef703ae7bf81acc9a5ba35eaa587517。实际检查私人旧R5生成程序明确做上下翻转并构造候选调色板；不把该历史生成方式等同原生渲染。

R8/R9/R10共8个Assets分包，每包按路径排序均匀取64对有源回执和实际灰度/彩色成员的PNG（512对，非随机抽样或全量）。原灰度文件SHA及像素SHA、候选彩图SHA、PLTE SHA及0透明、模式与尺寸核对，511对必须上下翻转，1对对称，512对重建RGBA逐字节相同。候选PLTE SHA256 653d6fbb16ac7c48a25c8200fdb766ab7c65881182b76811a225ca928c6dc530；旧源SAP指纹32870080c47537a59beaf770b6df7bd79820fd52a23825058460900494f0b4b0仅为既有证据，本轮未重读SAP或执行原客户端。新增可选候选配色模式限R8/R9/R10及其已核查边界来源，不触碰R4/R6/R7、TW10、CN50、CN85与原R123预览。候选不是已证明的原版配色/方向；未验证全部候选画面，不修改原灰度帧。

R101正帧数倒计数公式 max(1,floor(duration/(16*frames)))，本地124个TW10资源6944序列全量整数不变量核对，基础目录2742个其他预览选项保持现代100ms，不移植TW10规则。全新窗口可显式指定TW10 tick毫秒值，需要固定R101回执，未指定则100ms；正帧整数tick非原版墙钟，测试2ms/tick为研究者选择，不是用户指定原版数值。实际完整严格目录Xvfb/Tk运行，六种来源各3帧（18次窗口像素）；候选色按独立逐像素映射对照，未选来源图像保持原样。六个计时器实际推进；TW10样例10 tick×2ms=20ms，其余100ms。只验证设置和实际推进，不宣称精确墙钟延迟。严格可播放1342不变，受限模式保留但未在本轮彩色窗口测试。两次源审计结果逐字节一致SHA256 d46018fab7a8511daf6dfd631d0ce7ee00cd737c6fd9c9615b18a662ffbbc6ec；一次实际窗口回执SHA256 a152e38df1a13a8dbb7cd5d036d7c38485923d7ce570a43511ed05a55a14b22e。无原始像素或palette字节公开、无数值改写、无Windows或原客户端实际运行验收。

    python tools/pet_display_source_audit.py <late_directory> <R123.zip> <baseline.json> <R101.json>
    python tools/pet_visual_catalog_display.py <R123.zip> <baseline.json> <late_directory> <HF74.json> --candidate-color --tw10-tick-ms 2 --r101 <R101.json>
    xvfb-run -a -s '-screen 0 1400x900x24' python tools/test_pet_display_local.py <R123.zip> <baseline.json> <late_directory> <HF74.json> <R101.json>

NEXT：核查R4/R6/R7候选配色及其他来源的纵向坐标/配色依据，必要时针对实际原版运行调色与计时补证；保留未证实边界，继续外观等价与完整应用联动，不因缺失数据无限延期。NPC锁定。
