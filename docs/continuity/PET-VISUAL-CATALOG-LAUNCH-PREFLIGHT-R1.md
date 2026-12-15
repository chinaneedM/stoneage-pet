# PET 本地完整目录启动前置检查（候选）

承接 #904。当前 owner-local 目录严格1342/1353，显式受限1349/1353；四组残缺资源保留手动查阅。此次不新增历史数据、不复读大型私包。现有 CLI 新增 `--preflight-only`，也可独立执行 `python tools/pet_visual_catalog_launch.py <R123.zip> <baseline.json> <late_directory> <HF74.json>`。

检查 R123 及 PINS/ADDITIONAL 全部已固定分包的路径和长度；baseline/HF74/关系回执身份；显式 tick 时 R101 身份与原合同；同一物理输入重复使用。汇总缺件、错长度或摘要失败，不输出私人路径。预检长度通过不代表整包 SHA256 通过，正式启动仍调用现存完整 DisplayCatalog，保持全部原哈希、PNG及像素校验，预检不重复读取大型包。预检不下载、不写入私有资产、不自动启动外部软件。失败退出码2，成功只表示可进入强校验加载阶段。

真实原包 Windows 完整运行仍未验证；公共CI只使用合成文件和既有公开关系回执，不声称实际私包加载。原版渲染、时钟、最终物种数未知；不改历史属性，NPC锁定。
