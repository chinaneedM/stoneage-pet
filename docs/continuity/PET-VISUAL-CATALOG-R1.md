# 原版宠物外观独立目录 R1（实际本地验收候选）

继承用户明确的[外观先归并、数值保留](PET-VISUAL-ONLY-RESTORATION-BOUNDARY-R1.md)；#892 合并 24b9ac34faa36443e8dae954089bd5f5aac56690，候选与合并 tree 32ca3978e57e159639433556c1c09b5d5abbd781 相同。#892 路径无适用远端CI，实际本地两个像素报告及远端脚本 blob 核验为验收依据，不称远端CI通过。

以已验收 #890 精确派生报告（JSON SHA256 1bbd51101a5136c9918b3a1865ce162760f43245bc0522557bebb0ce3d55905f）和 owner 私有 R123 ZIP 固定指纹为输入；仅取资源哈希、名称与图号，不取属性/四维/成长或获取字段。构建 1353 组资源索引，855 有可读预览/动作、498 明确未覆盖；新增40个候选仍非宠物种类。按名称、图号、哈希查询，明确选择来源/位置/动作/方向；9686 个来源动作选项（TW10 6944 全序列选项、CN50 305、TW85 grid 1889、CN85 548，后三区仅已有预览）。原帧按文件和解码像素指纹核查；100ms/帧是现代居中预览，大图最近邻等比缩放，非原版时钟/定位/调色。缺图不代替，切换时取消旧计时器。

原先窗口420x340发现176个帧文件超限（最大1056x791），修正缩放；本地两次 Xvfb/Tk 运行全部855组首帧、4个来源各3帧真实窗口像素对照、额外一张真实超大帧、过期计时器与缺图拒绝通过。两次 stdout JSON 字节一致 SHA256 f83b6c5b1d712bc73ef74c57bd484c9ae13dc0025b4f140c99141a06b5c2e05e，保存 [派生回执](../../evidence/asset-comparison/pet-visual-catalog-local-r1.json)。本地程序与验证脚本分别 blob 2ce6ad990cf9cc578d789e718c4e580e9d9ea006 / f323f227238de2aa020ecd8ff425a814a9135d4d。公开四项单元测试本地通过，远端待验收。测试通过调用窗口方法，不等同手动 Windows 验收；未验证所有动作窗口逐帧播放。

运行（已有精确R123与#890 JSON）：

    python tools/pet_visual_catalog.py <R123.zip> <pet-model-field-first.json> --audit
    python tools/pet_visual_catalog.py <R123.zip> <pet-model-field-first.json>
    xvfb-run -a python tools/test_pet_visual_catalog_local.py <R123.zip> <pet-model-field-first.json>

原私包、原画、截图及完整派生素材不公开。未做数值统一或外观强制合并。NEXT 以现有未覆盖498组为明确资源缺口，检查R5/R6/R7等后续原始动作包的真实覆盖，独立于属性、成长工作；保持来源选择与非原版预览标注，后续完整原版运行与Windows验收仍单列。PET唯一，NPC锁定。
