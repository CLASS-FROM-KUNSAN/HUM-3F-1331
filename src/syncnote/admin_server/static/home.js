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
async function post(path,body){try{const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const o=await r.json().catch(()=>({}));
  if(r.status===401||o.error==="lockdown"){location.reload();return new Promise(()=>{})}
  return {status:r.status,data:o}}catch{return {status:0,data:{message:"서버에 연결할 수 없습니다."}}}}
/* 확인 창. code=true 면 이 작업 하나에만 쓰는 인증 앱 코드를 받음. send 가 끝나면 닫음 */
function confirmBox(title,text,label,code,send){
  const d=el("dialog"),f=el("div","dialog-body"),h=el("h2","",title),box=el("div","field"),l=el("label","","인증 앱 6자리 코드"),i=el("input","key"),
    e=el("p","err"),acts=el("div","dialog-acts"),no=el("button","btn","취소"),go=el("button",code?"btn btn-primary":"btn btn-danger",label);
  h.id="cf-h";d.setAttribute("aria-labelledby","cf-h");i.id="cf-code";l.htmlFor=i.id;i.inputMode="numeric";i.autocomplete="one-time-code";i.maxLength=7;i.spellcheck=false;
  e.setAttribute("role","alert");e.hidden=true;no.type=go.type="button";box.append(l,i);acts.append(no,go);f.append(h,el("p","sub",text));if(code)f.append(box);f.append(e,acts);d.append(f);document.body.append(d);
  const run=async()=>{if(go.disabled)return;const v=i.value.trim();if(code&&!v){e.textContent="6자리 코드를 입력하세요.";e.hidden=false;i.focus();return}
    go.disabled=true;const r=await send(v);go.disabled=false;i.value="";
    if(r.status===200){d.close();return}
    e.textContent=r.status===423?`여러 번 틀려 잠겼습니다. ${Math.ceil(r.data.retry_after/60)}분 뒤에 다시 시도하세요.`:r.data.message||"서버가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요.";e.hidden=false;if(code)i.focus()};
  go.addEventListener("click",run);no.addEventListener("click",()=>d.close());i.addEventListener("keydown",ev=>{if(ev.key==="Enter"){ev.preventDefault();run()}});
  d.addEventListener("close",()=>{d.remove();load()});d.showModal();
}
const control=(title,text,label,body)=>confirmBox(title,text,label,true,code=>post("/api/control",{...body,code}));
function act(li,label,name,fn){const b=el("button","btn btn-quiet",label);b.type="button";b.setAttribute("aria-label",name);b.addEventListener("click",fn);li.append(b);return li}
function drawControl(c){
  const alarm=c.on;
  q("#alarm").hidden=!alarm;if(alarm)q("#alarm-text").textContent=`경보 중입니다. 이유: ${c.why} (${stamp(c.at)}). 최근 활동과 접속 중인 기기를 확인한 뒤 해제하세요.`;
  q("#totp-state").textContent=c.totp?"인증 앱이 등록돼 있습니다. 경보 해제와 기기 차단은 이 코드로만 됩니다.":"인증 앱이 등록되지 않아 경보가 나면 접속할 수 없습니다. 서버 PC에서 scripts\\setup.bat 또는 scripts\\doctor.bat을 실행해 등록하세요.";
  q("#blocked-box").hidden=!c.blocked.length;
  q("#blocked").replaceChildren(...c.blocked.map(b=>act(row(b.name||b.ip,b.ip,""),"해제",`${b.name||b.ip} 차단 해제`,()=>control("기기 차단 해제",`${b.name||b.ip}에서 다시 접속할 수 있게 합니다.`,"해제",{action:"unblock",ip:b.ip,device:b.name}))));
}
function drawSeal(s){
  const e=q("#seal"),bad=s.state==="broken";e.className=bad?"err":"sub";
  e.textContent=bad?`기록이 바뀌었거나 빠졌습니다: ${s.why}. 서버 PC에서 scripts\\admin_audit.bat을 실행하세요.`:
    s.state!=="ok"?"기록 봉인을 아직 점검하지 않았습니다.":
    `봉인된 기록 ${s.count}개, ${stamp(s.checked)}에 점검. ${s.anchored?`GitHub에는 ${stamp(s.anchored)}까지 남겼습니다.`:"GitHub에는 아직 남기지 못했습니다."}`;
}
function draw(o){
  last=o;const a=o.alfred;drawControl(o.alarm);drawSeal(o.seal);
  if(a.running)state("#st-alfred",`${a.running} 실행 중`,"warn");
  else if(!a.session)state("#st-alfred","세션 없음. 1단계부터 시작하세요","bad");
  else if(a.failed)state("#st-alfred",`${a.failed}단계 실패. 로그를 확인하세요`,"bad");
  else if(a.verified)state("#st-alfred","세션 점검 통과","ok");
  else state("#st-alfred","세션 있음. 2단계에서 점검하세요","warn");
  if(o.timetable_error)state("#st-timetable",o.timetable_error,"bad");
  else if(o.upcoming){const d=new Date(o.upcoming.start);state("#st-timetable",`다음 수업 ${o.upcoming.name}, ${d.getMonth()+1}/${d.getDate()}(${DAY[d.getDay()]}) ${p2(d.getHours())}:${p2(d.getMinutes())}`)}
  else state("#st-timetable","예정된 수업 없음");
  q("#no-key").hidden=o.approval_ready;
  q("#sessions").replaceChildren(...o.sessions.map(s=>{const li=row(s.device+(s.me?" (이 기기)":""),`${s.user} · ${s.ip}`,stamp(s.since));
    return s.me||!o.alarm.totp?li:act(li,"차단",`${s.device} 차단`,()=>control("기기 차단",`${s.device}의 접속을 끊고 다시 들어오지 못하게 합니다.`,"차단",{action:"block",ip:s.ip,device:s.device}))}));
  q("#revoke").hidden=!o.sessions.some(s=>!s.me);
  const ev=all?o.events:o.events.slice(0,FEW),m=q("#more");
  q("#events").replaceChildren(...(ev.length?ev.map(x=>row(x.event+(x.detail?` · ${x.detail}`:""),[x.device,x.ip].filter(Boolean).join(" · "),stamp(x.at),!x.ok)):[el("li","empty","아직 활동이 없습니다.")]));
  m.hidden=o.events.length<=FEW;m.textContent=all?"접기":`${o.events.length}개 모두 보기`;m.setAttribute("aria-expanded",String(all));
}
async function load(poll){if(q("#home").hidden)return;try{draw(await get("/api/overview"+(poll?"?poll":"")))}catch{if(!poll){state("#st-alfred","상태를 읽지 못했습니다","bad");state("#st-timetable","상태를 읽지 못했습니다","bad")}}}
q("#alarm-clear").addEventListener("click",()=>control("경보 해제","평소처럼 다른 승인 방법도 다시 쓸 수 있게 합니다.","경보 해제",{action:"clear"}));
q("#lock").addEventListener("click",()=>confirmBox("긴급 잠금","모든 접속을 끊고 실행 중인 작업을 멈춥니다. 웹에서는 풀 수 없습니다. 서버 PC에서 scripts\\admin_unlock.bat을 실행해 학번, 비밀번호, GitHub 토큰, 인증 앱을 모두 맞춰야 풀립니다.","잠그기",false,async()=>{await post("/api/control/lock",{});location.reload();return new Promise(()=>{})}));
q("#more").addEventListener("click",()=>{all=!all;draw(last)});
q("#revoke").addEventListener("click",async()=>{const b=q("#revoke");b.disabled=true;try{await fetch("/api/sessions/revoke",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"})}catch{/* 아래에서 다시 읽음 */}b.disabled=false;load()});
new MutationObserver(()=>load()).observe(q("#home"),{attributes:true,attributeFilter:["hidden"]});
setInterval(()=>{if(!document.hidden)load(true)},15000);load();
})();
