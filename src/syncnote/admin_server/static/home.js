/* 홈(게이트 통과 뒤). gate.js 의 $ 를 같이 쓰므로 함수 안에 둠 */
"use strict";
(()=>{
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
const p2=n=>String(n).padStart(2,"0"),stamp=t=>{const d=new Date(t*1000);return `${d.getMonth()+1}/${d.getDate()} ${p2(d.getHours())}:${p2(d.getMinutes())}`};
const q=s=>document.querySelector(s),DAY="일월화수목금토";
async function get(path){const r=await fetch(path,{cache:"no-store"});if(!r.ok)throw 0;return r.json()}
function draw(o){
  const a=o.alfred,sa=q("#st-alfred");
  sa.textContent=a.running?`${a.running} 실행 중`:!a.session?"세션 없음":a.failed?`${a.failed}단계 실패`:a.verified?"세션 점검 통과":"세션 있음, 점검 필요";
  sa.className="state"+(!a.running&&(!a.session||a.failed)?" bad":"");
  const st=q("#st-timetable");
  if(o.timetable_error){st.textContent=o.timetable_error;st.className="state bad"}
  else if(o.upcoming){const d=new Date(o.upcoming.start);st.className="state";st.textContent=`다음 수업 ${o.upcoming.name}, ${d.getMonth()+1}/${d.getDate()}(${DAY[d.getDay()]}) ${p2(d.getHours())}:${p2(d.getMinutes())}`}
  else{st.className="state";st.textContent="예정된 수업 없음"}
  q("#no-key").hidden=o.approval_ready;
  const ss=q("#sessions");ss.replaceChildren(...o.sessions.map(s=>{const li=el("li"),g=el("div","g",s.device+(s.me?" (이 기기)":""));g.append(el("small","",`${s.user} · ${s.ip}`));li.append(g,el("time","",stamp(s.since)));return li}));
  q("#revoke").hidden=!o.sessions.some(s=>!s.me);
  const ev=q("#events");ev.replaceChildren(...o.events.map(x=>{const li=el("li"),g=el("div","g"+(x.ok?"":" no"),x.event+(x.detail?` · ${x.detail}`:""));g.append(el("small","",[x.device,x.ip].filter(Boolean).join(" · ")));li.append(g,el("time","",stamp(x.at)));return li}));
}
async function load(poll){if(q("#home").hidden)return;try{draw(await get("/api/overview"+(poll?"?poll":"")))}catch{if(!poll)q("#st-alfred").textContent=q("#st-timetable").textContent="상태를 읽지 못했습니다"}}
q("#revoke").addEventListener("click",async()=>{await fetch("/api/sessions/revoke",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});load()});
new MutationObserver(()=>load()).observe(q("#home"),{attributes:true,attributeFilter:["hidden"]});
setInterval(()=>{if(!document.hidden)load(true)},15000);load();
})();
