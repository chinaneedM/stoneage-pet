# PET 外观独立目录 R8 增量 — 2026-12-15（候选）

遵循用户外观归并、属性原样保留指令。#893 已通过精确候选CI 49334899112 / 49334897386，并合入 807ecdbfd836fb59672210108ee625d519792ea6，tree e8bc9c821791be69016cbe017b7f6308d1ffff9a 与候选相同。原目录1353个资源候选、855可读预览、498缺口。复用固定原始R123和#890报告、已接受late reader（blob 15b37043f7c3215c2746e1500a2b25aa1153e18f）与private reader（0f6e385ef62580b17f3a58c13cbed01635ab70e1），本地逐一比对Git blob。现有后期读取器对498缺口提供294组精确资源候选（非已经读取），优先R8的128组。实际取回三包，reader按已固定字节长度与SHA256验身份，不新增私人公开资料。保留其余已有目录选项。

实际执行一次audit、两次独立Xvfb/Tk验收，后两份JSON逐字节一致，SHA256 e02d729e9fea7e09d1e3f7419a362b21eec640dc57dfd403e4eab5d4caf3db2f，原回执blob 308385da079bc548af91ee27a55ddea684310575。新增128组可播放入口、5903个已按原索引验证的可选动作（并非全动作逐帧解码），每组第一段动作全部1571帧实际读取、校验和解码。三个不同R8资源实际窗口各3帧像素核对通过，切换时旧计时器取消、缺图拒绝。可播放983、未覆盖370、总候选1353不变。仅灰度预览（非原版调色），100ms现代预览节奏。无数值读取/改写，无模型强制合并、官方种类数、全动作或Windows实际验收宣称。

复现（同目录包含已固定三份R8分包）：

    python tools/pet_visual_catalog_late.py <R123.zip> <baseline.json> <late_directory> --audit
    python tools/pet_visual_catalog_late.py <R123.zip> <baseline.json> <late_directory>
    xvfb-run -a python tools/test_pet_visual_catalog_late_local.py <R123.zip> <baseline.json> <late_directory>

NEXT：其余166组已索引后期精确资源候选（R4/R6/R7/R9/R10）按已有包实际接入；204组无此reader候选另查原始资源。不可把同一序列样本当成整模完成。按外观先运行，不等待属性统一。NPC锁定。
