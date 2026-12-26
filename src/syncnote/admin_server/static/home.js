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
  const al=q("#alert");al.hidden=!o.alert;
  if(o.alert)al.firstElementChild.textContent=`경계 중 — ${o.alert.reason} 등 ${o.alert.count}건(처음 ${stamp(o.alert.first_at)}). 승인은 인증 앱 코드로만 받고, 풀려면 아래 '경계 해제'.`;
  q("#control-hint").textContent=o.totp_ready?"아래 작업은 인증 앱 코드로만 합니다. 코드를 넣고 버튼을 누르세요."
    :"인증 앱(TOTP)이 설정돼 있지 않아 통제 기능을 쓸 수 없습니다. 서버 PC 에서 setup.bat 또는 doctor.bat 을 실행해 설정하세요.";
  q("#control").querySelectorAll("button,input").forEach(b=>b.disabled=!o.totp_ready);
  q("[data-act=clear_alert]").hidden=!o.alert;
  q("#sessions").replaceChildren(...o.sessions.map(s=>row(s.device+(s.me?" (이 기기)":""),`${s.user} · ${s.ip}`,stamp(s.since))));
  q("#revoke").hidden=!o.sessions.some(s=>!s.me);
  const ev=all?o.events:o.events.slice(0,FEW),m=q("#more");
  q("#events").replaceChildren(...(ev.length?ev.map(x=>row(x.event+(x.detail?` · ${x.detail}`:""),[x.device,x.ip].filter(Boolean).join(" · "),stamp(x.at),!x.ok)):[el("li","empty","아직 활동이 없습니다.")]));
  m.hidden=o.events.length<=FEW;m.textContent=all?"접기":`${o.events.length}개 모두 보기`;m.setAttribute("aria-expanded",String(all));
}
async function load(poll){if(q("#home").hidden)return;try{draw(await get("/api/overview"+(poll?"?poll":"")))}catch{if(!poll){state("#st-alfred","상태를 읽지 못했습니다","bad");state("#st-timetable","상태를 읽지 못했습니다","bad")}}}
q("#more").addEventListener("click",()=>{all=!all;draw(last)});
q("#revoke").addEventListener("click",async()=>{const b=q("#revoke");b.disabled=true;try{await fetch("/api/sessions/revoke",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"})}catch{/* 아래에서 다시 읽음 */}b.disabled=false;load()});
/* 통제: 요청 → 403(이 작업 승인 필요) → 인증 앱 코드로 승인 → 같은 요청 다시. 서버가 TOTP 로 받은 승인만 받음 */
async function post(path,body){const r=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  return {status:r.status,data:await r.json().catch(()=>({}))}}
q("#control").addEventListener("submit",e=>e.preventDefault());
q("#control").querySelectorAll("[data-act]").forEach(b=>b.addEventListener("click",async()=>{
  const err=q("#control-err"),code=q("#ctl-code").value.trim(),say=t=>{err.textContent=t;err.hidden=!t};
  if(!/^[0-9]{6}$/.test(code)){say("인증 앱의 6자리 코드를 먼저 넣으세요.");q("#ctl-code").focus();return}
  if(b.dataset.act==="lockdown"&&!confirm("지금 잠그면 모든 접속이 끊기고, 서버 PC 에서만 풀 수 있습니다. 잠글까요?"))return;
  b.disabled=true;say("");
  try{
    const body={action:b.dataset.act};let r=await post("/api/control",body);
    if(r.status===403&&r.data.error==="approve"){
      const a=await post("/api/approve/totp",{code});
      if(a.status!==200){say(a.status===401?`코드가 맞지 않거나 이미 쓴 코드입니다. ${a.data.left}번 더 틀리면 잠깁니다.`:a.status===423?"여러 번 틀려 잠겼습니다. 잠시 뒤 다시 시도하세요.":(a.data.message||"승인하지 못했습니다."));return}
      r=await post("/api/control",body)}
    if(r.status===200){q("#ctl-code").value="";say("");if(b.dataset.act==="revoke_all"||b.dataset.act==="lockdown"){location.reload();return}load()}
    else say(r.data.message||`하지 못했습니다(${r.status}).`);
  }catch{say("서버가 응답하지 않습니다.")}
  finally{b.disabled=false}}));
new MutationObserver(()=>load()).observe(q("#home"),{attributes:true,attributeFilter:["hidden"]});
setInterval(()=>{if(!document.hidden)load(true)},15000);load();
})();
