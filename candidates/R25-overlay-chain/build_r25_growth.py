import json,zipfile,hashlib,pathlib,subprocess,re
from fractions import Fraction
P=pathlib.Path(__file__).parent
BASE=P/'StoneAge-PET-R25-V1-Skill-Variants.zip'
assert hashlib.sha256(BASE.read_bytes()).hexdigest()=='2fa02a1879fe40e871f1bff8119607cba898f63349696ce2636d7f76ba9c24bd'
with zipfile.ZipFile(BASE) as z:
 assert z.testzip() is None
 html=z.read('index-r25-v1-skill-variants.html').decode()
pre,rest=html.split('<script type="application/json" id="data">',1)
raw,tail=rest.split('</script>',1); d=json.loads(raw)
assert d['sources']['hf91']['git_blob']=='fd074895ec2460325cdaf2e82b08037786551b80'
assert d['sources']['hf77']['git_blob']=='6ebbcd96359f3462dd0e7b7424ed3823305074cc'
assert d['sources']['hf78']['git_blob']=='9a187a56056a188d632130cc7adbe6d9ce1daba9'
# Exact HF91 endpoint transcription in source order, rechecked against HF77/HF78 in tool layer.
rows=[
[755,-1,0,120,[57,15,7,7],[1256,323,162,167]],
[755,-1,1,120,[58,14,7,8],[1312,319,175,168]],
[755,-1,2,120,[58,14,7,8],[1292,331,162,170]],
[777,-1,3,125,[64,15,9,9],[1334,321,188,193]],
[901,-1,4,121,[83,20,15,10],[1311,316,238,160]],
[901,-1,5,120,[83,19,16,10],[1294,306,240,160]],
[902,-1,6,120,[87,20,14,10],[1357,313,224,161]],
[903,-1,7,120,[82,21,15,9],[1283,335,225,159]],
[903,-1,8,120,[86,20,14,10],[1304,333,225,160]],
[904,-1,9,48,[82,19,13,13],[556,135,92,88]],
[904,-1,10,120,[82,20,13,13],[1294,313,213,207]],
[904,-1,11,120,[84,20,13,12],[1299,307,213,208]],
[904,0,0,122,[81,18,11,14],[1268,302,195,212]],
[904,1,0,120,[76,17,13,14],[1183,282,204,208]],
[904,1,1,120,[78,19,12,12],[1193,301,197,195]],
[904,2,0,121,[80,19,14,13],[1261,311,213,209]],
[904,3,0,122,[76,18,12,11],[1191,298,194,185]],
[904,3,1,122,[73,19,12,12],[1200,290,212,188]],
[904,3,2,122,[80,18,13,13],[1236,290,210,203]],
[904,3,3,122,[78,18,11,12],[1195,291,186,204]],
[904,3,4,122,[77,18,11,14],[1242,287,188,212]],
[904,3,5,122,[76,20,13,12],[1230,314,214,200]],
[904,3,6,122,[72,19,11,12],[1160,302,187,154]],
[904,3,7,122,[78,18,14,11],[1215,257,211,185]],
[904,3,8,122,[81,19,12,12],[1270,306,190,191]],
[904,3,9,122,[79,18,11,12],[1246,288,189,192]],
[904,3,10,122,[77,18,12,11],[1225,293,187,185]],
[904,3,11,122,[77,18,12,12],[1213,288,188,198]],
[904,4,0,122,[81,19,13,13],[1251,314,215,211]],
]
pins={755:(239,'47855258b200826c5e0c3749dafe5634de65b8880c826ce46f7a89bb46d356a1','91148c636e4b0fbda05111a2dd916aafdadb82faf906022836c38da26429e037'),777:(261,'9f185b4be2c6dfdb35185995764239be26a4aab819794b939ace04d9360978b7','10355387d0d292f3e0b9ac7da8ff591bb689cfab98b5c50a2d40e968ba53618e'),901:(310,'448b6d664c3084910b474d35c43cad5e5d25cf2dec8dafa7689c25c3df768909','b0be513517601d4d023fbc701b01990e645adfb2655734650f9205ae1c9402ac'),902:(311,'1063648c3709a71ca6ea1d68d119e400ef1d35c099549dd8a0af5331885c3f71','a5ea9f52d8f05fd6dc56a3cd95da3b171583c7d015a2de3b13974bedf91920c5'),903:(312,'6b7299f1dd6a0be0b8c327f07439003e61c828007b1807eb67a8aa382aeeab2b','50d1079ce96b06c907da8c6ab7b6e8c344552d9147daf550ce3068c42bd5af81'),904:(313,'5265aa40ff002553082e7d3727b6449ef69f982ea5340dbbcce9ff2079f5ee7d','65e0206db37f862a19eee824f289e157bd71d0626b6dea4a499c10e750626648')}
posts=[('2012-03-02','1330697158.A.9DF'),('2012-03-05','1330957690.A.55C'),('2012-03-13','1331571059.A.555'),('2012-03-16','1331830092.A.CB5'),('2012-04-12','1334223812.A.2C0')]
D={}
for j,(i,post,row,level,start,end) in enumerate(rows):
 k='TW75-TEMPLATE-'+str(i); v=d['late_profiles'][k]; pos,sha,saved=pins[i]; assert (v['source_position'],v['row_sha256'],v['selected_row_sha256'])==(pos,sha,saved)
 group=D.setdefault(k,dict(template_id=i,name=v['original_name'],position=pos,claimed_row_sha256=sha,saved_row_sha256=saved,samples=[]))
 delta=[b-a for a,b in zip(start,end)]; exact=[str(Fraction(n,level-1)) for n in delta+[sum(delta[1:])]]
 conflict={22:{'field':'敏捷','reported':'1.42','recomputed':'142/121'},23:{'field':'攻击','reported':'2.22','recomputed':'239/121'}}.get(j)
 photo=j==21
 group['samples'].append(dict(hf91_index=j,source='hf77' if post<0 else 'hf78',pointer=['rows',row] if post<0 else ['posts',post,'rows',row],date='2011-07-07（转载日期，原样本日期未知）' if post<0 else posts[post][0],url='https://www.pttweb.cc/bbs/StoneAge/M.1310015071.A.E53' if post<0 else 'https://www.pttweb.cc/bbs/StoneAge/M.'+posts[post][1],grade='转载原样本；HF78镜像已匹配12条数值，原版部署未证' if post<0 else '2012年玩家记录；非运营商原始日志',initial_level_assumption=1,initial=start,final_level=level,final=end,average_exact=exact,average_decimal=[f'{float(Fraction(n)):.4f}' for n in exact],claimed_witness=j not in [22,23],saved_witness=j not in [17,22,23],conflict=conflict,photo_final_panel_verified=photo,title_body_catalogue_conflict=post==2,official_deployment_verified=False))
assert len(D)==6 and sum(len(g['samples']) for g in D.values())==29
assert sum(s['claimed_witness']+s['saved_witness'] for g in D.values() for s in g['samples'])==53
assert 'r25_growth_endpoint_samples' not in d
before=json.dumps(d,ensure_ascii=False,separators=(',',':'))
d['r25_growth_endpoint_samples']=D
fn='''function r25GrowthEndpoints(p,r){
 if(r.source!=="tw75"||!r.detail)return;
 const v=d.r25_growth_endpoint_samples["TW75-TEMPLATE-"+r.detail.template_id];if(!v)return;
 const s=make("section","",p);s.id="r25-growth-endpoints";
 make("h3","历史等级面板 · 两套条件成长模型对照",s);
 make("p",v.name+" ｜ "+v.samples.length+" 条样本。初值假定为一级、未转生、无额外属性修正；此处的平均值由原始初末值重算，不是官服成长范围。",s);
 table(s,"逐样本面板与平均每级增量",["来源日期","初值（血攻防敏）","末级","末值（血攻防敏）","每级血/攻/防/敏/攻防敏合计","标称档路径","保存档路径","异常"],v.samples.map(x=>[x.date,x.initial.join(" / "),x.final_level,x.final.join(" / "),x.average_decimal.join(" / "),x.claimed_witness?"找到":"未找到",x.saved_witness?"找到":"未找到",[x.conflict?x.conflict.field+"原报 "+x.conflict.reported+"；重算 "+x.conflict.recomputed:"",x.title_body_catalogue_conflict?"原帖标题正文编号不同":"",x.photo_final_panel_verified?"历史截图末值已核；一级面板不可见":""].filter(Boolean).join("；")||"无已知算术冲突"]));
 make("p","找到路径仅证明该条件模型能构造相同端点；未找到不代表不可达。不可据此识别当年真实主档、随机过程或成长概率。原始出处和逐条见证索引如下。",s);
 json(s,"来源、精确分数及模型见证索引",v);
 make("small","HF91 Git blob "+d.sources.hf91.git_blob,s);
}
'''
assert tail.count('function show(r){')==1 and tail.count('showLate(p,r);r25SkillVariants(p,r);')==1
newtail=tail.replace('function show(r){',fn+'\nfunction show(r){').replace('showLate(p,r);r25SkillVariants(p,r);','showLate(p,r);r25SkillVariants(p,r);r25GrowthEndpoints(p,r);')
newpre=pre.replace('R25-V1','R25-V2')
encoded=json.dumps(d,ensure_ascii=False,separators=(',',':')).replace('</','<\\/')
output=newpre+'<script type="application/json" id="data">'+encoded+'</script>'+newtail
check=json.loads(output.split('<script type="application/json" id="data">',1)[1].split('</script>',1)[0]);assert check.pop('r25_growth_endpoint_samples')==D and json.dumps(check,ensure_ascii=False,separators=(',',':'))==before
(P/'r25-growth-fixture.json').write_text(json.dumps({'data':D,'source':d['sources']['hf91'],'function':fn},ensure_ascii=False),encoding='utf8')
(P/'r25-growth-script.js').write_text(newtail.split('<script>',1)[1].split('</script>',1)[0],encoding='utf8')
subprocess.run(['node','--check',str(P/'r25-growth-script.js')],check=True)
Z=P/'StoneAge-PET-R25-V2-Growth-Endpoints.zip'
with zipfile.ZipFile(Z,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 z.writestr('index-r25-v2-growth-endpoints.html',output)
 z.writestr('README-R25-V2.txt','解压到完整 R25-V1 / R24 图鉴目录，打开 index-r25-v2-growth-endpoints.html。新增6个模板的29条历史面板样本，不含新图片。保存算法仅作条件模型。\n')
with zipfile.ZipFile(Z) as z:assert z.testzip() is None
receipt=dict(base_sha256=hashlib.sha256(BASE.read_bytes()).hexdigest(),zip_sha256=hashlib.sha256(Z.read_bytes()).hexdigest(),zip_bytes=Z.stat().st_size,templates=6,samples=29,paths_replayed_tool_layer=53,both=26,claimed_only=1,neither=2,arithmetic_conflicts=2,source_rows_preserved=len(d['rows']),late_profiles_preserved=len(d['late_profiles']),early_profiles_preserved=len(d['profiles']),original_data_invariant=True,crc=True,js_syntax=True,browser_verified=False,official_closures=0)
(P/'R25-V2-growth-receipt.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2),encoding='utf8');print(receipt)
