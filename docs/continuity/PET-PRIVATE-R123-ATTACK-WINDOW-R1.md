# PET R123 私人原动画资源真实窗口实测 R1 — 2026-12-14

基线 PET `437439a6ab18a4c616132cbce49c00c508824f8f` tree `0245ac5b0daf80416dbc5ed593ddc9a31418a8a9`，#854 精确候选 5170a05 两项 CI 49280496439、49280496458 成功并合并；无独立合并 push CI 的声明。

本轮从原私人 Library 取回完整 R123 ZIP，194908192 bytes、49414成员，SHA256 与历史 pin 一致。六个生产 Python 文件本地逐一复核 Git blob 与基线完全一致。以实际 R123Assets 读取和验证 PNG、SPR 原帧段，使用现行 CompatiblePlayback、FramebufferWindow 在 Xvfb/Tk/X11 完成两个独立实测，两次 JSON 字节相同。64 帧逐像素与独立 PNG 合成相同，八方向八次正常完成，另2起始帧比较，16声音编号、8 marker、4拒绝（含过期受控栏位），12ms 为明确选择2ms/tick现代预览。控制栏0/3并非真实存档，无原始像素/包/截图公开。未执行原版客户端或真实音频，不确认原调色或 wall-clock。

可复现命令（在有 owner 私包、Tk/X11、Pillow 的 PET checkout）：
```sh
PYTHONPATH=. xvfb-run -a python tools/pet_private_attack_window_acceptance.py <owner-local-R123.zip>
```

实跑脚本 blob `27d5b150f2de3d91bd6a603967786403baa8bc0e`，收据 blob `a3e8db9a3a5c96167011628e19b8f18636c52edc`，JSON SHA256 `d8e9b4801d2fcd67b30ebf84f1dde31e584dd9c13d7b8ed57757aecde5ad43c7`。公开 CI 不挂载私人包。私人包读取成功是本轮实际新取证，不重新上传原件。#854实际源战斗→同包像素、此实跑真实私包→现行兼容预览各自成立；两者尚未在一个真实战斗/存档运行联合，不能拼成已验收全链。

NEXT：将真实轮次的前置拥有快照、明确已认证私包源选项及当前实际窗口接合于同一运行，补原版同部署战斗命令→动作/方向链；原客户端全运行、正式宠物身份、调色、时间和音频均未闭合。PET唯一，NPC锁定。
