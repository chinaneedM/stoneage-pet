# PET 桌面运行首版：统一窗口候选

现行主仓 #880 确立先运行整体、再补细节。新增统一桌面入口，不重新解析原始资源，不引入新存档格式。基础目录只需既有 R123 与 #890 baseline；完整目录可明确提供晚期扩展包与 HF74。缺扩展不阻碍基础模式，错误扩展不能悄悄降级。显示名称仅取基础四个直接PC载体动作记录；晚期包装层继承名称暂不展示，保留图号和来源组，不展示未证基线标签。搜索、显式来源选择、播放/暂停、逐帧、失败清屏；持有栏与图鉴分离。

Python 3.12 + Tk + Pillow。示例（路径由所有者在本地提供）：

    python tools/pet_desktop_module_host.py --r123 /path/R123.zip --baseline /path/baseline.json

完整目录另加 `--late-directory /path/splits --hf74 /path/HF74.json`；受限动作与候选配色须显式选择。

`--runtime-config` 可接入现有共享 recovered25 运行时与持久化服务，JSON 包含 governance, bootstrap, client_dat_dir, npc_dir, setup, server_data_dir, server_map_root, mapset, client_adrn, save_root（字符串路径，相对配置文件目录）。使用隔离存档目录；共享运行时未接通时仍可看图鉴。持有栏新建、读档、保存通过原有应用接口，未新增宠物授予/捕捉/经验/战斗按钮，后续接入真实应用命令。默认出战只读显示，未推断未证 selector flag。

公共 CI 的窗口测试用合成图像和受控会话；实际私包加载、完整原版运行时配置、真实 Windows 用户验收仍待复验。此处不是宠物 R1 里程碑完成，不解锁地图。原数据、版权和 PC 来源门禁不变。

Linux CI 临时导出精确公开 Python 代码用于私包本地复验（不含原始图像、存档或私有定位）。
