import json,hashlib,zipfile,re,collections,pathlib
P=pathlib.Path(__file__).resolve().parent
base=P/'StoneAge-PET-R25-V2-Growth-Endpoints.zip'
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha(base.read_bytes())=='d112663f0fac7b1b87a0d59c40a0029cae58ab79ee9d779c48047b596e38e8ae'
with zipfile.ZipFile(base) as z:
 assert z.testzip() is None
 s=z.read('index-r25-v2-growth-endpoints.html').decode()
pat=r'(<script type="application/json" id="data">)(.*?)(</script>)';m=re.search(pat,s,re.S);d=json.loads(m[2]);assert len(d['rows'])==5924 and len(d['late_profiles'])==467 and len(d['profiles'])==124
pins={'hf85':'0420bd51d0629ab19972a7710e98877f5e9e3144','hf86':'19cce2787fc6aa75dd1d6cb6751980dafe192c87','hf87':'a18c6d69c49069f54e4139f916e64d90d387dbfd','hf94':'354e2aeaea8806def8386f9c070f78e9d5414374','hf95':'67ebe7717422e6ececc56e50bce31065bb72e2c0'}
assert all(d['sources'][k]['git_blob']==v for k,v in pins.items())
# Exact remote HF87 residual order, position, category; cross-check original per-row hash against master profile.
expected=[(55,31,'D'),(56,32,'D'),(115,75,'N'),(116,76,'N'),(130,90,'N'),(131,91,'L'),(132,92,'L'),(135,95,'N'),(136,96,'N'),(147,103,'N'),(161,108,'T'),(162,109,'T'),(163,110,'T'),(164,111,'T'),(335,187,'N'),(724,208,'D'),(797,281,'N'),(809,293,'N'),(822,306,'N'),(854,309,'Q'),(913,317,'Q'),(914,318,'Q'),(966,330,'Q'),(993,344,'D'),(994,345,'D'),(1042,386,'Q'),(1045,387,'E'),(1075,416,'N'),(1076,417,'N'),(1099,436,'N'),(1103,438,'N'),(1140,453,'E'),(1145,454,'E')]
cats={'D':'EXISTING_COMPATIBLE_DOCUMENTARY_REFERENCE','N':'REQUIRES_NEW_SOURCE','L':'NAMED_LV1_LOCATION_NO_POSITIVE_SAVED_ROUTE','T':'SAVED_TRAINER_SCRIPT_LITERAL','Q':'TEMPORARY_TASK_ROLE_CANDIDATE','E':'EGG_OR_HATCH_MAPPING_UNRESOLVED'}
labels={'D':'已有属性相容文献，实际发放待证','N':'严格取得证据不足，需新来源','L':'历史一级出没地点线索，保存表无有效遇敌路线','T':'保存训练师赠宠脚本候选，官服投放待证','Q':'临时任务宠候选，不等于永久拥有','E':'蛋与孵化产物对应未证'}
acq={}
def profile(i):return d['late_profiles'][f'TW75-TEMPLATE-{i}']
def ref(p,src,ptr):
 r=[x for x in p['r12_skill_acquisition']['historical_references'] if x['source']==src and x['pointer']==ptr];assert len(r)==1;return r[0]['record']
for idx,(i,pos,cat) in enumerate(expected):
 p=profile(i);r=ref(p,'hf87',['residual',idx]);assert (r['template_id'],r['tw75_row_index'],r['category'],r['row_sha256'],r['master_name'],r['graphic'],r['master_elements'])==(i,pos,cats[cat],p['row_sha256'],p['original_name'],p['graphic'],p['claimed_elements_raw']);assert r['official_acquisition_verified'] is False and r['retain_strict_gap'] is True and r['selected_positive_routes']==0
 ctx=[x for x in p['r12_skill_acquisition']['historical_references'] if x['source'] in ('hf85','hf86') and x['pointer'][0] in ('context','starter_variants')]
 for x in ctx: assert x['record']['row_sha256']==p['row_sha256']
 acq[p['source_observation_id']]={'kind':'RESIDUAL','label':labels[cat],'source':'hf87','pointer':['residual',idx],'record':r,'context':ctx,'formal_acquisition_verified':False}
for i,src in [(738,'hf85'),(784,'hf86'),(1133,'hf87')]:
 p=profile(i);r=ref(p,src,['rows',0]);assert r['template_id']==i and r['row_sha256']==p['row_sha256'] and r['master_elements']==r['source_elements']==p['claimed_elements_raw'] and not r['official_acquisition_verified'];acq[p['source_observation_id']]={'kind':'PERIOD_REFERENCE','label':'同期名称与属性相容的取得记载（非同部署证明）','source':src,'pointer':['rows',0],'record':r,'context':[],'formal_acquisition_verified':False}
assert len(acq)==36
# HF95 direct remote source record summary, retain exact HF94 pointer, role and source qualifications.
skill={}
for idx,name,sk in [(2,'索維爾','狂野之心'),(3,'索迪斯','狂野之心'),(4,'布魯多基','挑釁反擊'),(5,'哈斯多基','挑釁反擊'),(6,'畢格多基','挑釁反擊'),(7,'普德多基','挑釁反擊'),(1,'多奇','淨化之風')]:
 rs=[r for r in d['rows'] if r['source']=='hf94' and r['pointer']==['rows',idx]];assert len(rs)==1 and name in rs[0]['labels']
 desc= ('转载称单体攻击提升五回合；名义按攻击50%增幅，玩家称实际按防御50%，冲突未证。' if idx in (2,3) else '转载称强制指定目标、一次50%伤害反射、三行动回合有效；未取得服务器代码或运行记录。' if idx>=4 else '转载称效果相当于二级高级净化；仅明确指融合形态，不能推广到基础宠物。')
 skill[f'hf94:rows:{idx}']={'name':name,'skill':sk,'role':'FUSION_FORM_ONLY_IDENTITY_UNRESOLVED' if idx==1 else 'REPORTED_ELIGIBILITY_NOT_BIRTH_SKILL','lines':[159,160] if idx==1 else [139,144] if idx in (2,3) else [150,152],'claim':desc,'effect_conflict':idx in (2,3),'url':'https://www.lovesa.cc/thread-16-1-1.html','date':'2020-08-29','qualification':'LATER_EDITED_COMMUNITY_REPOST_NOT_INDEPENDENT_PERIOD_OR_OPERATOR_EVIDENCE','official_skill_verified':False,'official_birth_skill_verified':False,'runtime_verified':False}
assert len(skill)==7
js='''function r25Acquisition(p,r){
 if(r.source!=="tw75"||!r.detail)return;
 const v=d.r25_acquisition_status["TW75-TEMPLATE-"+r.detail.template_id];if(!v)return;
 const q=v.record,s=make("section","",p);s.id="r25-acquisition-status";
 make("h3","取得方式 · 来源资格与缺项",s);make("p",v.label,s);
 if(v.kind==="RESIDUAL"){
  make("p","保存表正权重遇敌路线："+q.selected_positive_routes+"；匹配资格："+q.selected_match+"。实例存在不等于可捕捉。",s);
  table(s,"保存实例（非野外捕获证明）",["实例ID","等级范围","原宠物标志"],q.selected_instances.map(x=>[x.instance_id,x.level.join("–"),x.pet_flag]));
  if(q.original_npc_candidates.length)table(s,"保存训练师脚本定位",["路径","行号","行散列"],q.original_npc_candidates.map(x=>[x.path,x.line,x.line_sha256]));
  if(q.prior_role)make("p","历史角色限定："+q.prior_role,s);
  for(const x of v.context){if(x.record.note)make("p",x.record.note,s);if(x.record.ordinary){const a=x.record;table(s,"新手与普通宠物必须分开",["模板","基础四维","initnum","lvup"],[[a.template_id,a.base.join(" / "),a.initnum,a.lvup_literal],[a.ordinary.template_id,a.ordinary.base.join(" / "),a.ordinary.initnum,a.ordinary.lvup_literal]]);}}
  make("p","严格取得缺项仍保留；重开条件："+q.reopen_on.join(" / "),s);
 }else{
  if(q.acquisition_summary)make("p",q.acquisition_summary,s);
  if(q.acquisition){const a=q.acquisition; if(a.quest)make("p",a.quest+"；等级条件 "+a.level_requirement_literal+"；前置 "+a.prerequisite+"；终点 "+a.final_map+" "+a.final_coordinates.join(",")+"；随机奖池 "+a.reward_pool_size+" 种，概率未知。",s);if(a.map)make("p",a.map+"；指定交换宠物："+a.eligible_exchange_pets.join("、")+"；报道交换宠："+a.reported_exchanged_pet+"；非人人保证获得。",s);}
  if(q.note)make("p",q.note,s);make("p","官服同部署和实际发放仍未验证。",s);
 }
 json(s,"完整来源与原始记录",v);make("small",v.source+" Git blob "+d.sources[v.source].git_blob,s);
}
function r25LateSkill(p,r){
 if(r.source!=="hf94"||!r.pointer)return;
 const v=d.r25_late_skill_roles["hf94:"+r.pointer.join(":")];if(!v)return;
 const s=make("section","",p);s.id="r25-late-skill-role";make("h3","历史技能资格 · "+v.skill,s);
 make("p",v.role==="FUSION_FORM_ONLY_IDENTITY_UNRESOLVED"?"仅融合形态的记载，基础形态资格未证。":"玩家转载所称学技资格，不是天生技能证明。",s);make("p",v.claim,s);make("p",v.date+" ｜ 后期编辑转载，非独立同期官方证据；实际技能效果及运行未证。",s);json(s,"来源与保留冲突",v);make("small","HF95 Git blob "+d.sources.hf95.git_blob,s);
}
'''
assert s.count('function show(r){')==1 and s.count('r25GrowthEndpoints(p,r);}')==1 and s.count('familyFields(p,r);')==1
new=dict(d,r25_acquisition_status=acq,r25_late_skill_roles=skill)
enc=json.dumps(new,ensure_ascii=False,separators=(',',':')).replace('</','<\\/')
out=s[:m.start(2)]+enc+s[m.end(2):];out=out.replace('function show(r){',js+'\nfunction show(r){').replace('r25GrowthEndpoints(p,r);}','r25GrowthEndpoints(p,r);r25Acquisition(p,r); }').replace('familyFields(p,r);','familyFields(p,r);r25LateSkill(p,r);').replace('档案 R25-V2','档案 R25-V3').replace('档案 R25-V2','档案 R25-V3')
assert json.loads(re.search(pat,out,re.S)[2])==new
assert {k:v for k,v in new.items() if k not in ('r25_acquisition_status','r25_late_skill_roles')}==d
# syntax check delivered complete script and exercise actual new functions separately using DOM doubles.
(P/'r25-v3-inline.js').write_text(re.findall(r'<script>(.*?)</script>',out,re.S)[0]);(P/'r25-v3-functions.js').write_text(js)
fixture={'data':{'r25_acquisition_status':acq,'r25_late_skill_roles':skill,'sources':{k:d['sources'][k] for k in pins}},'acq':list(acq),'skills':list(skill)}
(P/'r25-v3-fixture.json').write_text(json.dumps(fixture,ensure_ascii=False))
zipout=P/'StoneAge-PET-R25-V3-Acquisition-Skills.zip'
with zipfile.ZipFile(zipout,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 z.writestr('index-r25-v3-acquisition-skills.html',out)
 z.writestr('README-R25-V3.txt','解压覆盖完整 R25-V2/R24 图鉴目录（保留全部既有资源卷），打开 index-r25-v3-acquisition-skills.html。此包为字段增量，无新图片。实际浏览器播放待验收。\n')
with zipfile.ZipFile(zipout) as z:assert z.testzip() is None
receipt={'base_sha256':sha(base.read_bytes()),'zip_sha256':sha(zipout.read_bytes()),'zip_bytes':zipout.stat().st_size,'acquisition_positions':len(acq),'residual_categories':dict(collections.Counter(v['record']['category'] for v in acq.values() if v['kind']=='RESIDUAL')),'period_references':3,'skill_positions':len(skill),'source_pins':pins,'prior_data_unchanged':True,'official_closures':0,'browser_verified':False}
(P/'R25-V3-acquisition-receipt.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2));print(json.dumps(receipt,ensure_ascii=False))
