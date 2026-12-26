/* 관리 화면 공통: 요청 · 승인 창. 권한 판단은 모두 서버가 합니다(여기서는 안내만).
   401 gate = 처음부터 · 403 approve = 승인 키 필요 · 그 밖은 {message} */
"use strict";
const $=s=>document.querySelector(s);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e};
async function call(path,body){
  let r;
  try{r=await fetch(path,body===undefined?{cache:"no-store"}:{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})}
  catch{return {status:0,data:{message:"서버에 연결할 수 없습니다. 이 기기의 Tailscale과 서버 PC를 확인하세요."}}}
  const data=await r.json().catch(()=>({}));
  if(r.status===401&&data.error==="gate"){try{sessionStorage.setItem("expired","1")}catch{/* 안내만 빠짐 */}location.href="/";return new Promise(()=>{})}
  return {status:r.status,data};
}
const failText=r=>r.data.message||"서버가 요청을 처리하지 못했습니다. 잠시 뒤 다시 시도하세요.";

/* 화면 위 안내문. act = [버튼 글자, 할 일] */
function msg(text,act,tone="bad"){
  const m=$("#msg");m.hidden=!text;m.dataset.tone=tone;m.replaceChildren(el("span","",text||""));
  if(text&&act){const b=el("button","btn",act[0]);b.type="button";b.addEventListener("click",act[1]);m.append(b)}
}
function status(text,tone){const p=$("#status");p.textContent=text;p.dataset.tone=tone}

/* 승인이 남은 시간. 서버가 준 초로 맞추고 1초마다 줄임(판단은 서버가 함) */
let approvalEnd=0;
function showApproval(sec){approvalEnd=Date.now()+(sec||0)*1000;tickApproval()}
function tickApproval(){const k=Math.max(0,Math.round((approvalEnd-Date.now())/1000)),e=$("#approval");e.hidden=!k;
  if(k)e.firstElementChild.textContent=`승인됨. ${Math.floor(k/60)}:${String(k%60).padStart(2,"0")} 동안 승인 키를 다시 묻지 않습니다.`}
setInterval(tickApproval,1000);

/* 승인 키 창. 승인되면 true, 닫으면 false */
function askApproval(what){
  return new Promise(done=>{
    const d=el("dialog"),h=el("h2","","승인이 필요한 작업"),p=el("p","sub",what),f=el("div","dialog-body"),
      box=el("div","field"),l=el("label","","승인 키"),i=el("input","key"),e=el("p","err"),a=el("div","dialog-acts"),
      no=el("button","btn","취소"),go=el("button","btn btn-primary","승인");
    h.id="ap-h";d.setAttribute("aria-labelledby","ap-h");
    i.id="ap-key";l.htmlFor=i.id;i.type="password";i.autocomplete="off";i.placeholder="XXXX-XXXX-XXXX-XXXX-XXXX";i.spellcheck=false;
    e.setAttribute("role","alert");e.hidden=true;no.type=go.type="button";
    box.append(l,i);a.append(no,go);f.append(h,p,box,e,a);d.append(f);document.body.append(d);
    let ok=false;
    const say=t=>{e.textContent=t;e.hidden=!t};
    const send=async()=>{
      if(go.disabled)return; if(!i.value.trim()){say("승인 키를 입력하세요.");i.focus();return}
      go.disabled=true;const r=await call("/api/approve",{key:i.value});go.disabled=false;i.value="";
      if(r.status===200){ok=true;showApproval(r.data.approved);d.close();return}
      if(r.status===401)say(`승인 키가 맞지 않습니다. ${r.data.left}번 더 틀리면 잠깁니다.`);
      else if(r.status===423)say(`여러 번 틀려 잠겼습니다. ${Math.ceil(r.data.retry_after/60)}분 뒤에 다시 시도하세요.`);
      else if(r.status===503)say("서버 PC에 승인 키가 없습니다. 그 PC에서 python -m syncnote admin-server --new-key 를 실행하세요.");
      else say(failText(r));
      i.focus();
    };
    go.addEventListener("click",send);no.addEventListener("click",()=>d.close());
    i.addEventListener("keydown",ev=>{if(ev.key==="Enter"){ev.preventDefault();send()}});
    d.addEventListener("close",()=>{d.remove();done(ok)});
    d.showModal();i.focus();
  });
}
/* 위험한 요청: 403 approve 면 승인 창을 띄우고 한 번 더 보냄. 취소하면 null */
async function guarded(path,body,what){
  let r=await call(path,body);
  if(r.status===403&&r.data.error==="approve"){if(!await askApproval(what))return null;r=await call(path,body)}
  return r;
}
