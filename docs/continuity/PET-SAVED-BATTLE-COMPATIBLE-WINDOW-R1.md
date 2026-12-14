# PET 真实存档战斗轮次到兼容源窗口联合验收 R1

2026-12-14。PET 基线 `b1a8153f4d9c4aef1f2529997cd7fc01c5745b7c` tree `e82e336bad22a5b13cb49351da5313f7fa43b580`；#855 证据 CI 49282834550 已通过并合并，私人 R123 受控栏位 64 帧证据保留。主仓 c7b1a88 正常 PET 复原、NPC 锁定。

新增可选实际源生命周期回调：从原始 mixed25 捕获宠物、磁盘保存、重新加载、独立攻击与骑乘对照的实际轮次，结算并重新加载后读前轮拥有快照，明确选择 R123 100297/PET-000048 八方向序列。使用已存在的真实 atlas 候选检查、生产 RuntimeRosterAssets / CompatiblePlayback / FramebufferWindow。逐帧 X11 与独立 PNG 合成比对；拒绝骑乘者攻击；升级后更换 roster 快照使旧计划失效；检查回调前后全部实际存档文件字节和两份拥有状态不变。不改已有历史生命周期报告。

**公开 CI 只使用合成图像/帧 ID，真实 mixed25 数据/真实捕获/存档/战斗轮次/atlas/桌面窗口仍实跑。** 私人 R123 需提供完整认证包，不能以合成通过或 #855 的受控栏位证据替代此次实际联合私包验收。该脚本的两种模式均显式选择，无自动替换。

在已按 pet-source-lifecycle.yml 准备的 PET checkout、共享运行时、原始 mixed25 RAR/提取 EXE、精确 atlas checkout、Tk/X11/Pillow 下（从共享 checkout 运行）：

```sh
PYTHONPATH="$PET_ROOT:$PWD:$PWD/tests" xvfb-run -a python3 -m tools.pet_saved_battle_compatible_acceptance \
  --archive /path/to/verified-mixed25.rar --exe /path/to/gmsv.exe \
  --atlas-archive /path/to/pinned-atlas --r123 /path/to/owner-R123.zip
```

公开验收将使用 `--synthetic`；同一脚本私包模式不下载、不上传、不输出图片、音频或原始资料，只返回派生计数。当前尚无真实私包联合运行记录，不宣称通过。仍需原版战斗指令/对象 action/direction 同部署证据；现代选定预览计时和色彩非原版证明，不改玩法、不提前新作。