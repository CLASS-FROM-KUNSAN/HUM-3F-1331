/* 서버 계약
   GET  /api/gate          -> 상태
   POST /api/gate/student  {id, password}   -> 상태 | 401 wrong {left} | 423 limited {retry_after} | 503 not_configured
   POST /api/gate/pc       {user, password} -> 상태 | 401 wrong {left} | 423 limited {retry_after}
   POST /api/gate/totp     {code} -> 상태 | 422 totp {left} | 423 limited {retry_after}   (경보 중에만)
   POST /api/gate/logout   -> 상태
   상태 = {server, step:"device"|"student"|"pc"|"totp"|"done", device:{ok,name,ip,reason}, student, pc_user}
   reason = "not_tailnet" | "unknown_device" | "tailscale_down" | "blocked"
   실패의 모양과 문구는 net.js · errors.py
   단계 판단은 서버 세션이 합니다. 이 화면을 고쳐도 문은 열리지 않아야 합니다. */
"use strict";
const $=s=>document.querySelector(s), NEXT={device:0,student:1,pc:2,totp:3,done:4}, IDS=["g-device","g-student","g-pc","g-totp"];
const REASON={
  not_tailnet:"Tailscale 망 밖에서 들어온 접속입니다. 이 기기에서 Tailscale을 켜고 다시 확인하세요.",
  unknown_device:"이 기기가 서버의 Tailscale 기기 목록에 없습니다. 서버와 같은 계정으로 로그인했는지 확인하세요.",
  tailscale_down:"서버 PC의 Tailscale이 꺼져 있거나 로그아웃되어 기기를 확인할 수 없습니다. 서버 PC에서 Tailscale을 켜세요.",
  blocked:"이 기기는 관리 서버에서 차단됐습니다. 다른 기기에서 인증 앱 코드로 차단을 풀 수 있습니다."};
function card(i,state,mark){const e=$("#"+IDS[i]);e.dataset.state=state;e.querySelector(".badge").textContent=mark;return e}
/* 서버에 닿지 못함 · 본체가 꺼짐 등: 기기 탓으로 보이지 않게 단계를 감추고 이유만. 풀릴 수 있는 것은 10초마다 다시 */
let again=0;
function fail(r){
  $("#gates").hidden=$("#home").hidden=true;$("#server").textContent="연결할 수 없음";
  $("#down-title").textContent=r.title;$("#down-msg").textContent=r.message;$("#down").hidden=false;
  clearTimeout(again);if(r.retry)again=setTimeout(load,10000);
}
function render(s){
  const n=NEXT[s.step]??0, d=s.device||{}, bad=!d.ok;
  const a=s.alarm||{};
  $("#down").hidden=true;clearTimeout(again);
  $("#gates").hidden=n===4; $("#home").hidden=n!==4; $("#g-totp").hidden=n!==3;
  $("#server").textContent=s.server?(n===4?s.server+"에 연결됨":s.server+"에 접속합니다"):"연결할 수 없음";
  IDS.forEach((_,i)=>card(i,i<n?"done":i===n?(i===0&&bad?"failed":"next"):"todo",i<n?"✓":i===0&&bad?"!":String(i+1)));
  const ds=$("#g-device .step-sum"); ds.replaceChildren();
  if(d.ok){const b=document.createElement("b"),t=document.createElement("span");b.textContent=d.name;t.textContent=d.ip;t.className="num";ds.append(b,t)}
  else ds.textContent=d.ip?d.ip:"확인 실패";
  $("#device-fail").hidden=!bad; if(bad)$("#device-msg").textContent=REASON[d.reason]||`이 기기를 확인하지 못했습니다(이유: ${d.reason||"알 수 없음"}). 잠시 뒤 다시 확인하세요.`;
  $("#g-student .step-sum").textContent=n>1?s.student||"":""; $("#g-pc .step-sum").textContent="";
  $("#f-student").hidden=n!==1; $("#f-pc").hidden=n!==2; $("#f-totp").hidden=n!==3||!a.totp; $("#totp-none").hidden=n!==3||!!a.totp;
  if(n===3)$("#totp-why").textContent=`비정상 접속이 의심되어 한 번 더 확인합니다. 이유: ${a.why}`;
  $("#who").textContent=n===4?[s.pc_user,d.name].filter(Boolean).join(" · "):"";
  if(n===4)$("#expired").hidden=true;
  if(n===1)$("#sid").focus(); if(n===2)$("#pcu").focus(); if(n===3&&a.totp)$("#tcode").focus(); if(n===4)$("#home a").focus({preventScroll:true});
}
async function load(){
  $("#retry").disabled=$("#down-retry").disabled=true;
  const r=await net.api("/api/gate");$("#retry").disabled=$("#down-retry").disabled=false;
  if(r.ok)render(r.data);else fail(r);
}
const timers={};
function wire(id,path,read){
  const f=$(id),err=f.querySelector(".err"),go=f.querySelector("[type=submit]"),label=go.textContent,inputs=[...f.querySelectorAll("input")],pw=inputs[1]||inputs[0];
  const say=t=>{err.textContent=t;err.hidden=!t};
  const mark=v=>inputs.forEach(i=>v?i.setAttribute("aria-invalid","true"):i.removeAttribute("aria-invalid"));
  function lock(sec){
    clearInterval(timers[id]); const end=Date.now()+sec*1000; go.disabled=true; go.textContent="잠김";
    const tick=()=>{const k=Math.ceil((end-Date.now())/1000);
      if(k<=0){clearInterval(timers[id]);go.disabled=false;go.textContent=label;say("");mark(false);return}
      const m=Math.floor(k/60),x=String(k%60).padStart(2,"0");
      say(`여러 번 틀려 잠겼습니다. ${m}:${x} 뒤에 다시 시도하거나, 서버 PC에서 scripts\\admin_unlock.bat을 실행해 푸세요.`)};
    tick(); timers[id]=setInterval(tick,1000); err.setAttribute("aria-live","off");
  }
  f.addEventListener("submit",async e=>{
    e.preventDefault(); if(go.disabled)return;
    const empty=inputs.find(i=>i.required&&!i.value.trim());
    if(empty){mark(false);empty.setAttribute("aria-invalid","true");say(id==="#f-totp"?"6자리 코드를 입력하세요.":empty===pw?"비밀번호를 입력하세요.":id==="#f-student"?"학번을 입력하세요.":"사용자명을 입력하세요.");empty.focus();return}
    say("");mark(false);go.disabled=true;go.textContent="확인 중…";
    const r=await net.api(path,read(inputs));
    go.disabled=false;go.textContent=label;pw.value="";
    if(r.ok){inputs[0].value="";render(r.data)}
    else if(r.error==="wrong"||r.error==="totp"){mark(true);say(r.message);pw.focus()}
    else if(r.error==="limited")lock(r.data.retry_after||300);
    else if(r.error==="device"||r.error==="order"||r.error==="no_totp")load();
    else say(net.say(r));
  });
}
wire("#f-student","/api/gate/student",i=>({id:i[0].value.trim(),password:i[1].value}));
wire("#f-pc","/api/gate/pc",i=>({user:i[0].value.trim(),password:i[1].value}));
wire("#f-totp","/api/gate/totp",i=>({code:i[0].value.trim()}));
$("#totp-retry").addEventListener("click",load);
document.querySelectorAll("[data-pw]").forEach(b=>b.addEventListener("click",()=>{
  const i=b.previousElementSibling,on=i.type==="password";i.type=on?"text":"password";b.textContent=on?"숨김":"표시";b.setAttribute("aria-label",on?"비밀번호 숨김":"비밀번호 표시");i.focus()}));
$("#retry").addEventListener("click",load);$("#down-retry").addEventListener("click",load);
$("#logout").addEventListener("click",async()=>{const r=await net.api("/api/gate/logout",{});if(r.ok)render(r.data);else fail(r)});
/* 관리 화면에서 401 로 돌아왔으면 왜 처음부터인지 알려 줌(common.js 가 표시를 남김) */
if(location.search==="?expired"){$("#expired").hidden=false;history.replaceState(null,"","/")}
try{if(sessionStorage.getItem("expired"))$("#expired").hidden=false;sessionStorage.removeItem("expired")}catch{/* 저장소를 못 쓰는 브라우저 */}
load();
