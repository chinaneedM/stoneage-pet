# PET 204组外观目录缺口实读（候选）

#896 精确候选 CI 49338662937/job 151827458724 通过，合并 6fd081c3b70048290a4debcb7c82644ceb5625b6 / tree e760fd140dfd339e5bec6656f2ad788a51b3a64a 与候选一致。原1149/1353可播放，204缺口。本轮不读写游戏属性，遵从用户原版阶段外观先行。

实读原固定HF74（Git blob 8c69875806d9dff353c60bc3834ec98197d1059d），204组均为PET71原有动作证据：163严格完整、39有限画布完整、2无完整序列。读取原固定R9/R10 Index的11份批次回执，逐组精确核对图号、SPR指纹、头序号全集、帧数总量，204/204唯一匹配。既有R9/R10分包指纹不变，补充owner保管R9 Assets-3与R10 Assets-2的本轮实测长度/整包SHA256；不称此前已固定的整包身份，逐个使用的PNG同时匹配先前固定索引中的文件SHA和解码像素SHA。

193组（R9 161，R10 32）恢复至少一段严格动作入口。新增4049严格动作、39333帧次、31947不同PNG全部实际读入解码，逐个文件SHA256、索引像素SHA256、模式和尺寸核对。71 bounded、3 mixed、2 unresolved及24条严格但缺同载体直接帧的序列不开放；后24条在536/538/540三组各8条，三组仍有95条其他严格序列。无跨包猜测或帧替换。剩余11组无严格可播放入口：1536/1544 mixed；819/1329/1465/1479/1482/1495/1586 bounded；1369/1541 unresolved。保留精确组号和原证据，后续优先核对mixed及bounded是否有可忠实运行的来源路径，再处理两组不完整。旧44 bounded与16 sentinel限制仍保持。

一次完整audit及一次独立Xvfb/Tk运行共同字段一致，两次均重新完整读取新增动作全部帧；实际6组18帧窗口像素对照、缺图拒绝和旧计时取消通过。第二次额外窗口复验触发本地工具超时，未计通过。审计JSON SHA256 ba11dbeb16b3e0770c3cf840c2f57ebbf682a290e8197a27a4f52d17bd43f2bb，窗口回执SHA256 9d442f037ab67991858e009ec9d36a0f82870ae4594785f376e69afd63624def/blob d661f886414a6a38f7bea2cc08d2656d5e5afb57。204组逐项派生报告可用 --write-rows 重生，58757B/SHA256 e0ed0d652456fe93fef922b746d65e6ba581d1953d8116969f585dc0e19d4caf。实际执行代码blob df22399db6053b21a49c7e356f91f4c761468ae3，测试blob 531018644e7f27654793b3803bfade1e78ee7752。累计1342/1353可播放，30993动作选项；99.19%是当前资源播放入口覆盖率，不是物种数或模块完成率。非原版调色、原版时钟、全目录全动作逐帧或Windows通过，不公开私有图像。

运行：

    python tools/pet_visual_catalog_residual.py <R123.zip> <baseline.json> <late_directory> <HF74.json> --audit --write-rows residual-rows.json
    xvfb-run -a python tools/test_pet_visual_catalog_residual_local.py <R123.zip> <baseline.json> <late_directory> <HF74.json>

NEXT：先做11组和24条跨包严格缺帧的有界处理，保留不完整边界；再收口真正独立外观及原版配色/计时、应用联动验收。历史数值原样保留，NPC锁定。
