/* 홈(게이트 통과 뒤). gate.js 의 $ 와 겹치지 않게 함수 안에 둠 */
"use strict";
(()=>{
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
const q=s=>document.querySelector(s),DAY="일월화수목금토",FEW=5;
const p2=n=>String(n).padStart(2,"0"),stamp=t=>{const d=new Date(t*1000);return `${d.getMonth()+1}/${d.getDate()} ${p2(d.getHours())}:${p2(d.getMinutes())}`};
let all=false,last=null;
async function get(path){const r=await fetch(path,{cache:"no-store"});
  if(r.status===401){try{sessionStorage.setItem("expired","1")}catch{/* 안내만 빠짐 */}location.reload();return new Promise(()=>{})}
  if(r.status!==200)throw 0;return r.json()}
function state(id,text,tone){const e=q(id);e.textContent=text;if(tone)e.dataset.tone=tone;else delete e.dataset.tone}
function row(main,sub,time,bad){const li=el("li"),g=el("div",bad?"bad":"",main);g.append(el("small","",sub));li.append(g,el("time","",time));return li}
function draw(o){
  last=o;const a=o.alfred;
  if(a.running)state("#st-alfred",`${a.running} 실행 중`,"warn");
  else if(!a.session)state("#st-alfred","세션 없음. 1단계부터 시작하세요","bad");
  else if(a.failed)state("#st-alfred",`${a.failed}단계 실패. 로그를 확인하세요`,"bad");
  else if(a.verified)state("#st-alfred","세션 점검 통과","ok");
  else state("#st-alfred","세션 있음. 2단계에서 점검하세요","warn");
  if(o.timetable_error)state("#st-timetable",o.timetable_error,"bad");
  else if(o.upcoming){const d=new Date(o.upcoming.start);state("#st-timetable",`다음 수업 ${o.upcoming.name}, ${d.getMonth()+1}/${d.getDate()}(${DAY[d.getDay()]}) ${p2(d.getHours())}:${p2(d.getMinutes())}`)}
  else state("#st-timetable","예정된 수업 없음");
  q("#no-key").hidden=o.approval_ready;
  q("#sessions").replaceChildren(...o.sessions.map(s=>row(s.device+(s.me?" (이 기기)":""),`${s.user} · ${s.ip}`,stamp(s.since))));
  q("#revoke").hidden=!o.sessions.some(s=>!s.me);
  const ev=all?o.events:o.events.slice(0,FEW),m=q("#more");
  q("#events").replaceChildren(...(ev.length?ev.map(x=>row(x.event+(x.detail?` · ${x.detail}`:""),[x.device,x.ip].filter(Boolean).join(" · "),stamp(x.at),!x.ok)):[el("li","empty","아직 활동이 없습니다.")]));
  m.hidden=o.events.length<=FEW;m.textContent=all?"접기":`${o.events.length}개 모두 보기`;m.setAttribute("aria-expanded",String(all));
}
async function load(poll){if(q("#home").hidden)return;try{draw(await get("/api/overview"+(poll?"?poll":"")))}catch{if(!poll){state("#st-alfred","상태를 읽지 못했습니다","bad");state("#st-timetable","상태를 읽지 못했습니다","bad")}}}
q("#more").addEventListener("click",()=>{all=!all;draw(last)});
q("#revoke").addEventListener("click",async()=>{const b=q("#revoke");b.disabled=true;try{await fetch("/api/sessions/revoke",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"})}catch{/* 아래에서 다시 읽음 */}b.disabled=false;load()});
new MutationObserver(()=>load()).observe(q("#home"),{attributes:true,attributeFilter:["hidden"]});
setInterval(()=>{if(!document.hidden)load(true)},15000);load();
})();
