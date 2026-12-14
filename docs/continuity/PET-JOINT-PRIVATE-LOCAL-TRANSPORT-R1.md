# 私有真实战斗与 R123 动画联合验收：本地阻塞修正候选

从 #887 已合并 `49dc4ffe5b6c5e528b18cda16700ee641781e830` 继续，局部辅助图号0已经闭合（原返回0、状态3不变），不再扩展与当前联合验收无关的登记路径。真实私包联合仍以 #856 的 [现有程序](PET-SAVED-BATTLE-COMPATIBLE-WINDOW-R1.md) 为唯一执行入口，不改其验收标准。

## 复现环境问题
本地实际读取用户已有 R123（194908192 B，SHA256 0ef83c9b85ca009aa7624492060c26ef33c948d1858cb8dd839a2929e84ea7d5）和 mixed25 RAR（361255180 B，SHA256 d71e2e6766e8eac9f3fd1a8d3ab910b4b903daaf5f26f4077f07660d0102faa5），均匹配历史固定指纹。当前 Debian 13 libarchive 3.7.4 在唯一 gmsv.exe（原目录 1897867 B、CRC32 6e31b63a）读取到1835008 B后返回 -30 / File CRC error；部分数据不得用于原机或复原运行。原档未证明损坏。git ls-remote 实测 DNS 无法解析 GitHub；不能直接获取三仓精确依赖。

## 最小运输修正
复用既有源生命周期工作流及原合成像素窗口验证，不新增私人原件获取。用 Python audit hook 在现有运行中记录实际读取的公共 Git 文件，校验当前 blob/长度和 SHA256，仅输出该次执行所需的公开依赖、准确 commit/tree 对象及清单（不是完整 checkout）。原私有 RAR、R123、提取程序、原画、临时存档均不进入 artifact。另使用 Debian 13 官方签名 APT 元数据获取 unar 及依赖的 .deb，输出带 SHA256 清单的临时工具包；本地以非系统安装方式解包，不更改主机。公开 CI 的 synthetic 仍然只证明合成像素；真实私包必须本地独立实测。两个运输产物待 CI、下载、清单及本地执行验证；失败不合并。

NEXT 优先验证实际 unar 对同一 RAR 的提取及既有程序真实 R123 联合运行，保留同版本归属、原版计时/调色及完整应用待验收。不得将传输包或合成运行计为完成模块。PET唯一，NPC锁定。

## 2026-12-14 实际闭环验收（#888 后）

- #888 候选 `2a536cd411e93439701a5de738daed0015dfe85d` 的 CI `49328471986` 通过；合并 `338a2c87bd401354efc289784051dd599e8647d8`，tree `5478db6a07cea364676594d30a851de2c413f7fd` 与候选一致。实际 CI checkout 为 `844b79becd570b0dbf826e64b89a1a6228fedb71`，与同一候选 tree 对应。
- Debian 13 签名 APT 的 unar 临时工具 artifact `16775122517`，ZIP SHA256 `dce37801136ebd52a0319cbcacd66b81217bf2faf60bb7dc82c3500278e83177`；123 个 deb 清单逐一通过，不做系统安装。本地 unar 1.10.8 从同一 SHA256 的原 mixed25 RAR 提取 3,031 个服务端文件；逐项原始长度及 CRC 全部吻合、无缺失/多出。唯一 gmsv.exe 1897867 B、CRC32 6e31b63a、SHA256 `d5b08dbcbf9e8736ba8598e38e5901f123d2bff544a9cae53a9ff88ce1971e00`，此前 libarchive 的截断/CRC 错误定位为当前解压器路径问题，不是原档损坏。
- 公开依赖 artifact `16776661206` ZIP SHA256 `28e259fc61adaeb35e7f91ae763789083f39abf90c6bc5367b664bb26e2da0a4`；manifest SHA256 `edd5d269929e4dfeaeec08cd3f5e3dabdd9f173e83f4ad53b3a617bde44a8e34`；459 项，25572355 B，各项 SHA256/Git object 检查通过，实际 remote tree/commit 独立核对。PET 36、shared 183、atlas 234 公开文件与 6 个 commit/tree 对象；仅部分对象视图，不冒充完整 checkout。shared `46eb236dc5722b808f5d3f8a8ecba273fc924e3f` / tree `167d103f59d14e12bf0bc9d9e87c19487ca80b0c`；atlas `7bf545da9fc0c82253682c1f542c49ffe6e71ca3` / tree `8555efe6aec6890438efab85cd6358233f0bd050`。关键 PET 程序及 atlas 锁的 Git blob 与远端 tree 逐项核对一致（联合入口 `a8fb5b757db3eef94f77814c87419c033d3e3d9a`、生命周期 `80be2be434d01984cc0749f4e038909fc331331c`、R123 reader `0f6e385ef62580b17f3a58c13cbed01635ab70e1`、atlas 锁 `e6fbeea3b02a9b9aebc676d956d60082595781a0`）。
- 在 Debian 13 / Python 3.13.5 / Xvfb-X11 本地，以已有实际源生命周期程序和明确的 `--r123` 参数独立执行两次真实私包联合，两个 565 B stdout JSON 逐字节一致。原 R123 的 49414 ZIP 成员 CRC 全通过。派生原始结果：[JSON](../../evidence/source-screen/pet-saved-battle-compatible-window-private-r123-r1.json)，SHA256 `8b5813f535868b82131a257a8cb4519cd9dfd2df3241a61d67ce51f3b4517a11`，Git blob `d4f915d5777b43b7e8d39bac47c4af730169966b`。八方向 64 帧实际窗口像素验证、实际源回合、实际存档重读、独立宠物参与/骑乘拒绝/过期绑定拒绝均通过，原存档字节未变，非 synthetic pixels。
- 验收边界：真实私包和原始像素未发布；仍非原版客户端实机执行，原生战斗动作映射、原版调色/实时时钟、音频未验证。显式跨载体视觉选择不证明同版本官方部署，不推断总宠物物种数。

NEXT：关闭本地解压与依赖运输阻塞、#856 真实 R123 联合验证已通过，不重复执行同一范围。回到 PET 整体收口，优先同一来源下宠物图鉴/初始属性/成长/获取证据和完整可操作应用的联合验收；原版动作映射/调色/时间保持单列。PET唯一，NPC锁定。
