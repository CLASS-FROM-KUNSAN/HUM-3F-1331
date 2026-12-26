/* 서버 계약
   GET  /api/gate          -> 상태
   POST /api/gate/student  {id, password}   -> 상태 | 401 {left} | 423 {retry_after}
   POST /api/gate/pc       {user, password} -> 상태 | 401 {left} | 423 {retry_after}
   POST /api/gate/logout   -> 상태
   POST /api/gate/totp     {code}           -> 상태 | 401 {left} | 423 {retry_after}   (경계 중일 때만)
   상태 = {server, step:"device"|"student"|"pc"|"totp"|"totp_setup"|"done", device:{ok,name,ip,reason}, student, pc_user,
           alert, totp_ready, setup_hint}
   reason = "not_tailnet" | "unknown_device" | "tailscale_down"
   단계 판단은 서버 세션이 합니다. 이 화면을 고쳐도 문은 열리지 않아야 합니다. */
"use strict";
const $=s=>document.querySelector(s), NEXT={device:0,student:1,pc:2,totp:3,totp_setup:3,done:4}, IDS=["g-device","g-student","g-pc","g-totp"], DONE=4;
const REASON={
  not_tailnet:"Tailscale 망 밖에서 들어온 접속입니다. 이 기기에서 Tailscale을 켜고 다시 확인하세요.",
  unknown_device:"이 기기가 서버의 Tailscale 기기 목록에 없습니다. 서버와 같은 계정으로 로그인했는지 확인하세요.",
  tailscale_down:"서버 PC의 Tailscale이 꺼져 있거나 로그아웃되어 기기를 확인할 수 없습니다. 서버 PC에서 Tailscale을 켜세요.",
  offline:"서버에 연결할 수 없습니다. 서버 PC가 켜져 있는지, 이 기기의 Tailscale이 연결되어 있는지 확인하세요."};
async function call(path,body){
  const r=await fetch(path,body===undefined?{cache:"no-store"}:{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  return {status:r.status,data:await r.json().catch(()=>({}))};
}
function card(i,state,mark){const e=$("#"+IDS[i]);e.dataset.state=state;e.querySelector(".badge").textContent=mark;return e}
function render(s){
  const n=NEXT[s.step]??0, d=s.device||{}, bad=!d.ok, setup=s.step==="totp_setup";
  $("#gates").hidden=n===DONE; $("#home").hidden=n!==DONE;
  $("#g-totp").hidden=!(s.alert||n===3);              /* 경계 중에만 보이는 4번째 게이트 */
  $("#server").textContent=s.server?(n===DONE?s.server+"에 연결됨":s.server+"에 접속합니다"):"연결할 수 없음";
  IDS.forEach((_,i)=>card(i,i<n?"done":i===n?(i===0&&bad?"failed":"next"):"todo",i<n?"✓":i===0&&bad?"!":String(i+1)));
  const ds=$("#g-device .step-sum"); ds.replaceChildren();
  if(d.ok){const b=document.createElement("b"),t=document.createElement("span");b.textContent=d.name;t.textContent=d.ip;t.className="num";ds.append(b,t)}
  else ds.textContent=d.ip?d.ip:"확인 실패";
  $("#device-fail").hidden=!bad; if(bad)$("#device-msg").textContent=REASON[d.reason]||REASON.not_tailnet;
  $("#g-student .step-sum").textContent=n>1?s.student||"":""; $("#g-pc .step-sum").textContent="";
  $("#f-student").hidden=n!==1; $("#f-pc").hidden=n!==2;
  $("#f-totp").hidden=n!==3||setup; $("#totp-setup").hidden=!(n===3&&setup);
  if(setup){card(3,"failed","!");$("#totp-setup-msg").textContent="경계 중인데 인증 앱(TOTP)이 설정돼 있지 않아 들어갈 수 없습니다. "+(s.setup_hint||"")}
  $("#who").textContent=n===DONE?[s.pc_user,d.name].filter(Boolean).join(" · "):"";
  if(n===DONE)$("#expired").hidden=true;
  if(n===1)$("#sid").focus(); if(n===2)$("#pcu").focus(); if(n===3&&!setup)$("#totp").focus();
  if(n===DONE)$("#home a").focus({preventScroll:true});
}
async function load(){
  $("#retry").disabled=true;
  try{const r=await call("/api/gate");render(r.data)}catch{render({step:"device",device:{ok:false,reason:"offline"}})}
  $("#retry").disabled=false;
}
const timers={};
function wire(id,path,mismatch,read){
  const f=$(id),err=f.querySelector(".err"),go=f.querySelector("[type=submit]"),label=go.textContent,inputs=[...f.querySelectorAll("input")],pw=inputs[1];
  const say=t=>{err.textContent=t;err.hidden=!t};
  const mark=v=>inputs.forEach(i=>v?i.setAttribute("aria-invalid","true"):i.removeAttribute("aria-invalid"));
  function lock(sec){
    clearInterval(timers[id]); const end=Date.now()+sec*1000; go.disabled=true; go.textContent="잠김";
    const tick=()=>{const k=Math.ceil((end-Date.now())/1000);
      if(k<=0){clearInterval(timers[id]);go.disabled=false;go.textContent=label;say("");mark(false);return}
      const m=Math.floor(k/60),x=String(k%60).padStart(2,"0");
      say(`여러 번 틀려 잠겼습니다. ${m}:${x} 뒤에 다시 시도하세요.`)};
    tick(); timers[id]=setInterval(tick,1000); err.setAttribute("aria-live","off");
  }
  f.addEventListener("submit",async e=>{
    e.preventDefault(); if(go.disabled)return;
    const empty=inputs.find(i=>i.required&&!i.value.trim());
    if(empty){mark(false);empty.setAttribute("aria-invalid","true");say(empty===pw?"비밀번호를 입력하세요.":id==="#f-student"?"학번을 입력하세요.":"사용자명을 입력하세요.");empty.focus();return}
    say("");mark(false);go.disabled=true;go.textContent="확인 중…";
    let r; try{r=await call(path,read(inputs))}catch{r={status:0}}
    go.disabled=false;go.textContent=label;pw.value="";
    if(r.status===200){inputs[0].value="";render(r.data)}
    else if(r.status===401){mark(true);say(mismatch+(r.data.left>0?` ${r.data.left}번 더 틀리면 잠깁니다.`:""));pw.focus()}
    else if(r.status===423)lock(r.data.retry_after||300);
    else if(r.status===403||r.status===409)load();
    else say("서버가 응답하지 않습니다. 잠시 뒤 다시 시도하세요.");
  });
}
wire("#f-student","/api/gate/student","학번 또는 비밀번호가 맞지 않습니다.",i=>({id:i[0].value.trim(),password:i[1].value}));
wire("#f-pc","/api/gate/pc","사용자명 또는 비밀번호가 맞지 않습니다.",i=>({user:i[0].value.trim(),password:i[1].value}));
document.querySelectorAll("[data-pw]").forEach(b=>b.addEventListener("click",()=>{
  const i=b.previousElementSibling,on=i.type==="password";i.type=on?"text":"password";b.textContent=on?"숨김":"표시";b.setAttribute("aria-label",on?"비밀번호 숨김":"비밀번호 표시");i.focus()}));
$("#retry").addEventListener("click",load);
$("#totp-recheck").addEventListener("click",load);
/* 4번째 게이트: 인증 앱 코드(입력칸이 하나라 wire 대신 따로) */
(()=>{const f=$("#f-totp"),i=$("#totp"),err=f.querySelector(".err"),go=f.querySelector("[type=submit]");
  const say=t=>{err.textContent=t;err.hidden=!t};
  f.addEventListener("submit",async e=>{e.preventDefault();if(go.disabled)return;
    const code=i.value.trim();if(!/^[0-9]{6}$/.test(code)){say("6자리 숫자를 넣으세요.");i.focus();return}
    go.disabled=true;say("");let r;try{r=await call("/api/gate/totp",{code})}catch{r={status:0,data:{}}}go.disabled=false;i.value="";
    if(r.status===200)render(r.data);
    else if(r.status===401)say(`코드가 맞지 않거나 이미 쓴 코드입니다.${r.data.left>0?` ${r.data.left}번 더 틀리면 잠깁니다.`:""} 다음 코드를 기다려 넣으세요.`);
    else if(r.status===423)say(`여러 번 틀려 잠겼습니다. ${Math.ceil((r.data.retry_after||300)/60)}분 뒤에 다시 시도하세요.`);
    else if(r.status===409)load();
    else say("서버가 응답하지 않습니다. 잠시 뒤 다시 시도하세요.");
    i.focus()})})();
$("#logout").addEventListener("click",async()=>{try{render((await call("/api/gate/logout",{})).data)}catch{load()}});
/* 관리 화면에서 401 로 돌아왔으면 왜 처음부터인지 알려 줌(common.js 가 표시를 남김) */
if(location.search==="?expired"){$("#expired").hidden=false;history.replaceState(null,"","/")}
try{if(sessionStorage.getItem("expired"))$("#expired").hidden=false;sessionStorage.removeItem("expired")}catch{/* 저장소를 못 쓰는 브라우저 */}
load();
