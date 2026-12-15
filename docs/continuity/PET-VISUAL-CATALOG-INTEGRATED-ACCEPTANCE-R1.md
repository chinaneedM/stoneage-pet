# PET 完整桌面目录运行验收入口（候选）

承接 #905。统一验收入口针对实际 InspectionWindow（包含来源关系和残缺逐帧），不是旧版分散窗口。按来源及 scope 各选一项，优先多帧，检查首/中/末、选中动作、实际计时器推进和搜索清除；遍历四个残缺资源的全部79个源位置，确认60有图、17缺编号、2几何异常不进入播放。最终强制复核1353资源、严格1342/31017动作或显式受限1349/31024动作，以及每种来源均有样本。可选实际画布屏幕像素比较；不将重复读取同一解码器称为独立原始像素解码。报告只含计数及平台，不保存截图、原图、私人路径。

    python tools/pet_visual_catalog_acceptance.py <R123.zip> <baseline.json> <late_directory> <HF74.json> --framebuffer
    python tools/pet_visual_catalog_acceptance.py <R123.zip> <baseline.json> <late_directory> <HF74.json> --allow-bounded --candidate-color --r101 <R101.json> --tw10-tick-ms 2 --framebuffer

第二种模式的2ms是自选测试tick，非原版。无显示环境时不声称画布或Windows验收；屏幕比较要求画布完整可见，不覆盖系统安全策略。公共CI为合成资源的真实Tk窗口与计时器测试，不读取私包、不声称全原图实测。NEXT：具备实际原包与图形环境后执行两套完整目录验收，并继续有新证据的跨载体外观、原版渲染。历史属性不改写，NPC锁定。
