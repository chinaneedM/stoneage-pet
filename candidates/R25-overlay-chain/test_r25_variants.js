const assert=require('assert');const d=JSON.parse(require('fs').readFileSync(process.argv[2],'utf8'));let calls=[];function make(t,x,p){calls.push([t,x]);return {id:''}}function table(p,t,heads,rows){calls.push(['table',rows])}function json(p,t,v){calls.push(['json',v])}
function r25SkillVariants(p,r){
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

for(const [key,v] of Object.entries(d.r25_skill_variant_roles)){calls=[];r25SkillVariants({}, {source:'tw75',detail:{template_id:Number(key.split('-').at(-1))}});assert.equal(calls.filter(x=>x[0]==='table').length,1);const rows=calls.find(x=>x[0]==='table')[1];assert.equal(rows.length,2);assert.equal(rows.filter(x=>x[0].includes('本条')).length,1);assert(calls.some(x=>x[0]==='json'&&x[1]===v));}for(const r of [{source:'tw75',detail:{template_id:1}},{source:'cn85_original',detail:{template_id:2}},{source:'tw75'}]){calls=[];r25SkillVariants({},r);assert.equal(calls.length,0)}console.log('PASS 18 variant screens + 3 negative controls (DOM doubles)');