"""Offline Chinese inspection view. No scripts, network, or writable game state."""
from html import escape

if __package__:
    from .pet_settlement_observer import SOURCES
else:
    from pet_settlement_observer import SOURCES


LABELS = ("宠物独立参战", "玩家骑乘出手", "连续培养 · 第一战", "连续培养 · 第二战")
NOTES = (
    "玩家与敌方先等待，随后宠物出手。队伍栏位 0 和战斗位置 1 指向同一只宠物。",
    "玩家出手，宠物获得骑乘经验。这里没有宠物单独出手的记录。",
    "从捕获后的存档开始。整条结算与骑乘对照相同，来自另一条试验路径。",
    "接续第一战。攻击记录没有变化，但宠物已有 1 点经验，这次刚好升级。",
)


def card(index, record):
    actor = "宠物" if record.attacker == "pet:0" else "玩家"
    level, exp, threshold = record.before
    new, remaining, next_threshold = record.after
    step = "升至 " + str(new) + " 级" if new > level else "等级不变"
    return f"""
    <article class="p{index}">
      <header><h2>{LABELS[index]}</h2><b>{step}</b></header>
      <ol>
        <li><span>出手</span><div><strong>{actor}攻击</strong>
            <p>战斗位置 {record.battle_slot} → 敌方位置 {record.target}　·　事件序号 {record.sequence}（从 0 起）</p></div></li>
        <li><span>命中</span><div><strong>目标生命 {record.hp_before} → {record.hp_after}</strong>
            <p>记录伤害 {record.damage}　·　实际扣血 {record.hp_lost}</p></div></li>
        <li><span>结算</span><div><strong>宠物经验 +{record.pet_exp}</strong>
            <div class="levels"><div><em>战前</em>{level} 级 · {exp}/{threshold}</div>
            <i>→</i><div><em>战后</em>{new} 级 · {remaining}/{next_threshold}</div></div></div></li>
      </ol>
      <aside>{NOTES[index]}</aside>
      <details><summary>查看记录出处</summary><code>{escape(record.key)}/battle_events/{record.sequence}</code>
        <p>上方路径定位出手事件。同一场的宠物状态变化记录在该事件列表旁的 changes 字段中。</p></details>
    </article>"""


def growth_comparison(common):
    """Use the measured post-level rows, with no derived gameplay formula."""
    parts = []
    for label, example in zip(("受控转生", "任务奖励流程"), common["post_rebirth"][1::2], strict=True):
        g = example["transition"]["growth"]
        cells = "".join(f"<td>{value}</td>" for value in g["increments"])
        parts.append(f'<tr><th scope="row">{label}</th>{cells}</tr>')
    return f"""
<section class="delivery growth">
<header><h2>同样升到 2 级，成长增量相同吗？</h2></header>
<p>两条转生路径分别从 1 级开始。每场获得 1 点经验，都是第二场升级，四项内部增量中有三项不同。升级后，生命上限分别为 {common["post_rebirth"][1]["transition"]["changes"][0]["after"]["max_hp"]} 和 {common["post_rebirth"][3]["transition"]["changes"][0]["after"]["max_hp"]}。</p>
<table><thead><tr><th scope="col">转生路径</th><th scope="col">体力</th><th scope="col">力量</th>
<th scope="col">韧性</th><th scope="col">敏捷</th></tr></thead><tbody>{"".join(parts)}</tbody></table>
<p>两条记录的成长参数不同。表中是这次升级的内部增量，不能直接当成面板属性，也不能凭这两个样本断定哪条路径更强。</p>
<details><summary>查看两条路径的参数</summary>
{growth_parameters(common)}
<p>四列依次对应内部字段 vital、strength、toughness、dexterity。AI 按原记录显示，未换算成界面数值。</p>
</details></section>"""


def growth_parameters(common):
    result = []
    for title, item in zip(("受控转生", "任务奖励流程"), common["post_rebirth"][1::2], strict=True):
        g = item["transition"]["growth"]
        change = item["transition"]["changes"][0]
        result.append(f'<p>{title}　生命上限 {change["before"]["max_hp"]} → {change["after"]["max_hp"]}　成长档位 {g["rank"]}　分配值 {g["allocation"]}　'
                      f'AI {g["ai_before"]} → {g["ai_after"]}</p>')
    return "".join(result)


GROWTH_STYLE = """
.growth table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums;margin:14px 0 0}
.growth td,.growth th{font-weight:560;text-align:right;padding:10px 13px;border-bottom:1px solid #d8e0dc}
.growth thead th{color:#166352;font-size:14px;background:#edf3ee}
.growth th:first-child{text-align:left}
@media(max-width:550px){.growth td,.growth th,.growth thead th{font-size:13px;padding:8px 4px}}
"""


def delivery_panel(receipt):
    common = receipt["common"]
    counts = common["control_and_observed_calls_each"]
    checks = common["checks"]
    paths = receipt["instances"]
    names = [("原固定版本", "delivery-observed.json"), ("对照版本", "delivery-comparison.json")]
    origins = "".join(
        f'<p>{label}　{escape(paths[name]["shared_commit"][:10])}</p>'
        f'<code>{escape(paths[name]["run_id"])}</code>' for label, name in names)
    metrics = (("回合处理", counts["resolve"]), ("经验结算", counts["settle"]),
               ("写入存档", counts["write"]), ("读回存档", counts["reload"]))
    totals = "".join(f"<div><span>{title}</span><strong>{value} 次</strong></div>"
                     for title, value in metrics)
    return f"""
<section class="delivery">
<header><h2>重复通知会多发经验吗？</h2><b>两版复验通过</b></header>
<p>这组试验中没有多发。每个版本分别关闭和开启观察器，各跑一次完整流程。同一版本的两次运行中，逐次结算结果、存档内容和读档状态都相同。</p>
<h3>每次完整流程的记录</h3>
<div class="counts">{totals}</div>
<p>上方四场战斗是完整流程的一部分。每个版本中，观察器都接收了 {checks["accepted"]} 条有效通知。另送入的 {checks["duplicate"]} 条重复通知、{checks["closed"]} 条取消或读档后的通知和 {checks["foreign_run"]} 条其他轮次的通知均被拒绝。</p>
<details><summary>查看复验版本和运行编号</summary>
<p>每条事件用运行编号、试验分支、场次和事件序号区分。两次受控运行各有 {17 if "post_rebirth" in common else 9} 条事件。存档内容只在同一版本内逐项比对。</p>
<div class="ids">{origins}</div>
<p>来源　stoneage-pet · #{receipt["producer"]["pr"]} · 运行 {receipt["producer"]["run"]} · 归档 {receipt["producer"]["artifact"]}。已核对四份结果文件的字节数及 SHA-256。</p>
<p>本页展示受控离线试验的记录。打开页面不会运行原版客户端或访问你的游戏存档。</p></details>
</section>"""


DELIVERY_STYLE = """
.delivery{background:#fff;border:1px solid #d8ded9;border-radius:14px;padding:20px 26px;margin-top:20px;break-inside:avoid}
.delivery>p{margin:12px 0 0;font-size:15px}.delivery h3{margin:18px 0 8px}
.counts{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}
.counts div{background:#edf3ee;padding:12px 16px;border-radius:7px;display:flex;justify-content:space-between;align-items:center;gap:4px}
.counts span{color:#405e55;font-size:14px}.counts strong{color:#16594e;white-space:nowrap}
.delivery .ids{padding:6px 0}.ids code{color:#193e36;padding:0 0 6px}
@media(max-width:820px){.delivery{padding:16px}.counts{grid-template-columns:1fr 1fr}.counts div{padding:10px 8px}
.counts strong{font-size:16px}.counts span{font-size:13px}.delivery header{flex-wrap:wrap;gap:7px}.delivery h2{font-size:18px}}
"""


def render(records, *, delivery=None):
    by_source = {r.key: r for r in records}
    if len(records) != len(SOURCES) or set(by_source) != set(SOURCES.values()):
        raise ValueError("expected the four distinct source pointers")
    records = tuple(by_source[key] for key in SOURCES.values())
    choices = []
    panels = []
    for i, r in enumerate(records):
        if i % 2 == 0:
            choices.append('<h3>' + ("同档对照 · 分别读档" if not i else "连续培养 · 依次结算") + '</h3>')
        checked = " checked" if i == 0 else ""
        choices.append(f'<label><input type="radio" name="record" value="{i}"{checked}>'
                       f'<span>{LABELS[i]}</span><b>+{r.pet_exp} 经验</b></label>')
        panels.append(card(i, r))
    head, foot = HEAD, FOOT
    if delivery is not None:
        full = "post_rebirth" in delivery["common"]
        head = head.replace("</style>", DELIVERY_STYLE + (GROWTH_STYLE if full else "") + "</style>")
        growth = growth_comparison(delivery["common"]) if full else ""
        foot = foot.replace("<footer>", delivery_panel(delivery) + growth + "<footer>")
    return head + "".join(choices) + "</fieldset><section>" + "".join(panels) + "</section>" + foot


HEAD = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>石器时代 · 宠物参战与经验结算</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f6f5f0;color:#192f30;font:16px/1.6 system-ui,"Microsoft YaHei",sans-serif}
main{max-width:1060px;margin:auto;padding:32px 32px 24px}header,.mast,.levels,label{display:flex;align-items:center}
header,.mast{justify-content:space-between;gap:12px}.mast{padding-bottom:13px;border-bottom:1px solid #b5c5bf;
font-size:13px;font-weight:650;letter-spacing:.06em}.mast span:last-child{color:#516865;letter-spacing:.02em}
h1,h2,h3,p,ol{margin:0}h1{font:700 clamp(28px,4vw,42px)/1.3 "Noto Serif CJK SC","SimSun",serif;margin:23px 0 9px}
p{color:#506260}.intro{max-width:860px}.tags{font-size:13px;color:#506260;margin:12px 0 24px}
.grid{display:grid;grid-template-columns:36% 1fr;gap:26px;align-items:start}
fieldset{min-width:0;padding:0;border:none;margin:0}legend{position:absolute;clip-path:inset(100%);width:1px;height:1px;overflow:hidden}
h3{font-size:13px;letter-spacing:.09em;color:#536964;margin:5px 0 10px}h3:not(:first-of-type){margin-top:23px}
label{background:#fff;border:1px solid #d8ded9;border-radius:9px;padding:16px 14px;margin-bottom:8px;gap:10px;cursor:pointer}
label:hover{border-color:#287567}label:focus-within{outline:3px solid #c08033;outline-offset:2px}
input{margin:0;accent-color:#176254;width:16px;height:16px;flex-shrink:0}
label span{font-weight:620}label b,header b{font-size:13px;color:#166352;white-space:nowrap}
label b{margin-left:auto}label:has(input:checked){background:#154b43;border-color:#154b43;color:white}
label:has(input:checked) b{color:#e9d7a3}label:has(input:checked) input{accent-color:#e8d5a0}
article{background:white;border:1px solid #d8ded9;border-radius:14px;padding:22px 28px}
h2{font-size:22px}header{padding-bottom:15px;border-bottom:1px solid #e4e8e4}
header b{background:#e8f2ea;padding:3px 10px;border-radius:6px}
ol{list-style:none;padding:3px 0 14px}li{display:grid;grid-template-columns:52px 1fr;margin-top:13px}
li span{color:#875518;font-size:14px;padding-top:4px}strong{font-size:18px}
li p,details p{font-size:14px;margin-top:2px}.levels{gap:14px;margin-top:5px;flex-wrap:wrap;font-weight:610}
em,i{font-style:normal;color:#63716c}em{font-weight:400;font-size:13px;margin-right:7px}
aside{background:#f5f4ed;border-left:3px solid #c59248;padding:10px 14px;font-size:14px}
details{margin-top:13px;font-size:13px}summary{color:#226259;cursor:pointer}code{display:block;overflow-wrap:anywhere;padding:8px 0}
footer{margin-top:24px;border-top:1px solid #c9d2ce;padding-top:14px;font-size:13px}footer p{margin:5px 0}
@supports selector(:has(*)){
 @media screen{
 .grid:has(input:checked) article{display:none}
 .grid:has([value="0"]:checked) .p0,.grid:has([value="1"]:checked) .p1,
 .grid:has([value="2"]:checked) .p2,.grid:has([value="3"]:checked) .p3{display:block}
 }}
@media(max-width:820px){main{padding:20px 16px}.grid{grid-template-columns:1fr;gap:12px}
label{padding:10px 12px;margin-bottom:6px}article{padding:18px 16px}.mast{font-size:12px}
h3:not(:first-of-type){margin-top:14px}.tags{margin-bottom:12px}.levels{gap:7px;font-size:14px}li{grid-template-columns:43px 1fr}
h2{font-size:19px}.intro{font-size:15px}}
@media print{fieldset{display:none}.grid{display:block}article{break-inside:avoid;margin-bottom:12px}main{padding:0}}
</style></head>
<body><main><div class="mast"><span>石器时代　/　宠物研究</span><span>PC · recovered25</span></div>
<h1>宠物参战与经验结算</h1>
<p class="intro">从同一份捕获存档出发，宠物独立出手获得 3 点经验，玩家骑乘出手时宠物获得 1 点。再看连续两战，能看出相同的攻击记录为什么会带来不同的升级结果。</p>
<div class="tags">模板 113　·　变体 119　·　队伍栏位 0　·　敌方等级 3　·　受控样本 #786</div>
<div class="grid"><fieldset><legend>选择一条结算记录</legend>
"""
FOOT = """
</div>
<footer><b>怎样读这四条记录</b>
<p>前两条各自从同一存档开始，后两条属于另一条连续培养记录。只有连续两战可以接着计算。切换记录只改变显示，不执行战斗、发放经验或写入存档。</p>
<p>试验固定了指令、随机输入和敌方剩余生命。玩家的记录伤害为 148，敌方只剩 1 点生命，实际只扣 1 点。结果仅适用于这组样本，尚不能确定自然参战条件或原版动作编号。</p>
<p>来源　stoneage-pet · #786 · 运行 49122980045 · 归档 16679688323。已核对两份结果文件的 SHA-256。</p>
</footer></main></body></html>
"""
