import json, hashlib, zipfile, pathlib, re, subprocess
P=pathlib.Path(__file__).parent
BASE=P.parent/'r24-recheck/StoneAge-PET-R24-Integrated-Index.zip'
SHA=lambda b:hashlib.sha256(b).hexdigest()
assert SHA(BASE.read_bytes())=='9ebc9b87870a6cc7b17ca2b2153a9ba2df8caafe2c1cea5ceff62ac6ca21bc5d'
# Exact extracted comparison fields of HF98 Git blob c2f9cab4bc2d75f3dca89fe118f3578eaacbc839.
# collision,left ID,left position,left digest,left routes,right ID,right position,right digest,right routes,slot,left value,right value,selected definition index,comparison definition index,reward crosswalk index
specs=[
(2,2,1,'f899e3c726eefc1f078b8a01bc179f997064a8337ceea90025f9322246272123',[2,2,0],1061,402,'876fcf45af6fd1c9f6a33015b9d13452e9e0d5a254ccb4412acc53e5cfdf2215',[0,0,0],2,None,201,18,19,None),
(10,34,18,'a9c2ec7a4864bcead0bb9238c5620e0f8d1cb32e69faa091c80a5039a6dc6f39',[2,2,0],1064,405,'ea62e2d64453b0608f8f7ec77d8840c4593f057bbd725cf61c37d05e4239f543',[0,0,0],2,None,540,22,23,None),
(17,100,61,'a0898adbad7e06b47f7951de3d2cd3e023c37f25838f8d9807c341a4312db0c0',[0,0,0],301,169,'1f7c3a9f57e4d208743ba7b22fcfd2087b9f32b8d9927fa3edb0e78b8a800302',[35,35,1],3,80,None,12,12,20),
(18,102,63,'8778cd1dc285be816c546802eed0b171938976d6426e977c55dabd781b63aef0',None,1063,404,'b46cbc023d2a813d77fb4e294a46a26dfaf1e9aaa31499806478cd022570d60c',None,2,None,572,None,27,None),
(20,105,66,'4f64ded05756b4766d0d841da7413b3b69266dd06ecc871981134a916ba8341b',[0,0,0],302,170,'4ee5141c63814cbca7694bed974057772254de3d18634a0e9aed2072bbbf57d1',[0,0,0],3,90,None,13,13,21),
(21,106,67,'dd9fea1fe302f2c197ce01ae5d4d3a4fc12f28ffe4057c0077c5f9b42cdcef9f',[0,0,0],303,171,'4b8a7573a855330f7dcb50556f74e28c1a836da9b822b694f26b4210352e2b97',[9,9,0],2,110,None,15,15,22),
(23,112,72,'60b7b120f72600d8ce052660779fdae6942d43b01f3246f40e132475a82c8ee5',[8,8,0],1062,403,'4e480cd4fb82b107fa5be35481a618e98c1e3a1ab16ed19889a9d50bbdec219c',[0,0,0],2,None,200,17,18,None),
(32,169,116,'cc527ee40d798ece0f98d8f3f5487d0dbb42b0d53295f02418ca32b85752074f',[0,0,0],1051,392,'62c0d4b217b347b5a0a3abf1245f14c10d3d6913faf55e8b55a3fcb23a76ade7',[0,0,0],2,541,None,23,24,None),
(50,811,295,'5295b02d170744095c1bea9e63449f833e77bbf75d8ca5cd815f9bb2df9c7f57',[0,0,0],979,333,'a1217d217b77d0bd4e25da0e158bc930854b8902a1fce5c45aee8abdf22ba8ef',[0,0,0],2,None,541,23,24,None)]
with zipfile.ZipFile(BASE) as z:
 h=z.read('index-r24-cn85-integrated.html').decode()
start='<script type="application/json" id="data">'; a=h.index(start)+len(start); b=h.index('</script>',a); d=json.loads(h[a:b]); orig=h[a:b]
assert d['sources']['hf98']['git_blob']=='c2f9cab4bc2d75f3dca89fe118f3578eaacbc839'
records={}; pairs=[]
for i,l,lp,lh,lr,r,rp,rh,rr,slot,lv,rv,sd,cd,reward in specs:
 x,y=[d['late_profiles'][f'TW75-TEMPLATE-{j}'] for j in (l,r)]
 assert (x['source_position'],x['row_sha256'],y['source_position'],y['row_sha256'])==(lp,lh,rp,rh)
 assert (x['original_name'],x['graphic'])==(y['original_name'],y['graphic'])
 assert x['claimed_skill_slots'][slot]==lv and y['claimed_skill_slots'][slot]==rv
 assert [j for j,(u,v) in enumerate(zip(x['claimed_skill_slots'],y['claimed_skill_slots'])) if u!=v]==[slot]
 assert len(x['claimed_skill_slots'])==len(y['claimed_skill_slots'])
 for p,route in [(x,lr),(y,rr)]:
  if route is not None: assert len(p['positive_routes'])==route[0] and p['comparison_grade']=='EXACT_SHARED_TEMPLATE_ROW'
  else: assert p['comparison_grade']!='EXACT_SHARED_TEMPLATE_ROW'
  assert all(v is None for v in p['formal_fields'].values())
 owner=x if lv is not None else y; sid=lv if lv is not None else rv
 names=[s['name'] for s in owner['saved_named_skill_slots'] if s['skill_id']==sid and s['slot_index']==slot]
 if sd is not None: assert len(names)==1
 else: assert not names
 if reward is not None: assert y['saved_reward_instance_id'] is not None and x['saved_reward_instance_id'] is None
 row={'collision_index':i,'name':x['original_name'],'graphic':x['graphic'],'slot_index':slot,'skill_id':sid,'saved_skill_name':names[0] if names else None,'selected_definition_index':sd,'comparison_definition_index':cd,'qualification':'SAVED_CONFIGURED_SLOT_DEFINITION_NOT_BIRTH_PROOF' if sd is not None else 'NO_EXACT_SELECTED_SLOT_COMPARISON_ONLY','reward_crosswalk_index':reward,'official_birth_skills_verified':False,'official_acquisition_verified':False,'official_identity_verified':False,'variants':[]}
 for p,route in [(x,lr),(y,rr)]:
  row['variants'].append({'template_id':p['template_id'],'position':p['source_position'],'row_sha256':p['row_sha256'],'comparison_grade':p['comparison_grade'],'skill_slots':p['claimed_skill_slots'],'source_positive_routes':route[0] if route is not None else None,'saved_reward_instance_id':p['saved_reward_instance_id'],'official_acquisition_verified':False})
 for p in (x,y): records[p['source_observation_id']]=row
 pairs.append(row)
assert len(records)==18 and len(pairs)==9
assert sum(x['selected_definition_index'] is not None for x in pairs)==8
assert len({x['skill_id'] for x in pairs})==8
# Preserve original serialized JSON bytes, insert a separate dictionary only.
newjson=orig[:-1]+',"r25_skill_variant_roles":'+json.dumps(records,ensure_ascii=False,separators=(',',':')).replace('</','<\\/')+'}'
assert json.loads(newjson).pop('r25_skill_variant_roles')==records
check=json.loads(newjson);del check['r25_skill_variant_roles'];assert check==d
h=h[:a]+newjson+h[b:]
func='''function r25SkillVariants(p,r){
 if(r.source!=="tw75"||!r.detail)return;
 const key="TW75-TEMPLATE-"+r.detail.template_id;
 const v=d.r25_skill_variant_roles[key];if(!v)return;
 const s=make("section","",p);s.id="r25-skill-variants";
 make("h3","同名同图号 · 技能与取得配置变体",s);
 make("p",v.name+" ｜ 图号 "+v.graphic+" ｜ 差异技能槽 "+(v.slot_index+1)+" ｜ 技能ID "+v.skill_id+(v.saved_skill_name?"（保存定义："+v.saved_skill_name+"）":"（仅后期比较编号，原保存定义未证）"),s);
 table(s,"两个来源模板分开记录",["模板编号","技能配置","正权重路线记录","奖励实例","来源资格"],v.variants.map(q=>[String(q.template_id)+(q.template_id===r.detail.template_id?"（本条）":""),q.skill_slots.map(x=>x===null?"空":String(x)).join(" / "),q.source_positive_routes===null?"未证":String(q.source_positive_routes),q.saved_reward_instance_id===null?"未建立关联":String(q.saved_reward_instance_id),q.comparison_grade]));
 make("p","同名、同图号不等于同一出生配置。路线记录不等于玩家实际捕获，奖励实例不等于实际发放；不能将某一变体的配置技能赋给另一变体。",s);
 json(s,"原始行散列与证据边界",v);make("small","来源 Git blob "+d.sources.hf98.git_blob,s);
}
'''
assert h.count('function show(r){')==1
h=h.replace('function show(r){',func+'\nfunction show(r){',1)
assert h.count('if(r.source==="tw75"&&r.detail)showLate(p,r);')==1
h=h.replace('if(r.source==="tw75"&&r.detail)showLate(p,r);','if(r.source==="tw75"&&r.detail){showLate(p,r);r25SkillVariants(p,r);}',1)
h=h.replace('离线宠物来源档案 R24','离线宠物来源档案 R25-V1',1).replace('离线研究入口 R24 ｜','离线研究入口 R25-V1 ｜ 同名同图号技能变体对照 ｜',1)
js=h[h.index('<script>',h.index('id="data"'))+8:h.rindex('</script>')]
(P/'test-r25.js').write_text(js,encoding='utf-8');subprocess.run(['node','--check',str(P/'test-r25.js')],check=True)
# Evaluate the real new rendering function with a deterministic DOM harness for each affected record + controls.
harness='''const assert=require('assert');const d=JSON.parse(require('fs').readFileSync(process.argv[2],'utf8'));let calls=[];function make(t,x,p){calls.push([t,x]);return {id:''}}function table(p,t,heads,rows){calls.push(['table',rows])}function json(p,t,v){calls.push(['json',v])}\n'''+func+'''\nfor(const [key,v] of Object.entries(d.r25_skill_variant_roles)){calls=[];r25SkillVariants({}, {source:'tw75',detail:{template_id:Number(key.split('-').at(-1))}});assert.equal(calls.filter(x=>x[0]==='table').length,1);const rows=calls.find(x=>x[0]==='table')[1];assert.equal(rows.length,2);assert.equal(rows.filter(x=>x[0].includes('本条')).length,1);assert(calls.some(x=>x[0]==='json'&&x[1]===v));}for(const r of [{source:'tw75',detail:{template_id:1}},{source:'cn85_original',detail:{template_id:2}},{source:'tw75'}]){calls=[];r25SkillVariants({},r);assert.equal(calls.length,0)}console.log('PASS 18 variant screens + 3 negative controls (DOM doubles)');'''
(P/'test_r25_variants.js').write_text(harness,encoding='utf-8')
(P/'r25-fixture.json').write_text(json.dumps({'r25_skill_variant_roles':records,'sources':{'hf98':d['sources']['hf98']}},ensure_ascii=False),encoding='utf-8')
subprocess.run(['node',str(P/'test_r25_variants.js'),str(P/'r25-fixture.json')],check=True)
out=P/'StoneAge-PET-R25-V1-Skill-Variants.zip'
with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 z.writestr('index-r25-v1-skill-variants.html',h)
 z.writestr('README-R25-V1.txt','解压到完整 R24 整合图鉴目录，打开 index-r25-v1-skill-variants.html。仅新增资料页，不含新增原图。真实浏览器播放待验收；同名同图号模板的配置差异非正式官服身份或实际取得。')
with zipfile.ZipFile(out) as z: assert z.testzip() is None
receipt={'base_zip_sha256':SHA(BASE.read_bytes()),'source_git_blob':d['sources']['hf98']['git_blob'],'pairs':pairs,'summary':{'pairs':9,'template_positions':18,'saved_definition_pairs':8,'comparison_only_pairs':1,'reward_link_pairs':3,'official_closures':0,'all_previous_data_preserved':True,'js_syntax':'PASS','dom_double_checks':21,'actual_browser_verified':False,'new_original_pixels':0},'zip':{'name':out.name,'bytes':out.stat().st_size,'sha256':SHA(out.read_bytes())}}
(P/'R25-V1-skill-variant-receipt.json').write_text(json.dumps(receipt,ensure_ascii=False,indent=2),encoding='utf-8');print(json.dumps({'zip':receipt['zip'],'summary':receipt['summary'],'rows':[(x['name'],x['skill_id'],x['saved_skill_name']) for x in pairs]},ensure_ascii=False))
