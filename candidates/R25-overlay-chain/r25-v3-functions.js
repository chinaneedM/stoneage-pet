function r25Acquisition(p,r){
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
