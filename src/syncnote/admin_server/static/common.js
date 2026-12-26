/* 관리 화면 공통: 요청 · 승인 창. 권한 판단은 모두 서버가 합니다(여기서는 안내만).
   401 gate = 처음부터 · 403 approve = 승인 코드 필요 · 그 밖은 {message} */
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
  if(k)e.firstElementChild.textContent=`승인됨 — 승인한 작업 한 번만 실행됩니다(${Math.floor(k/60)}:${String(k%60).padStart(2,"0")} 안에). 다른 작업은 다시 승인합니다.`}
setInterval(tickApproval,1000);

/* 승인 창. 승인되면 true, 닫으면 false.
   info.tier==="totp"(통제 기능·경계 중): 인증 앱(TOTP) 코드만. 설정이 없으면 서버 PC 에서 설정하라고 안내.
   그 밖: GitHub 비공개 권고에 승인 코드를 올림(TOTP 가 설정돼 있으면 '인증 앱 코드로' 도 됨). */
function askApproval(what,info={}){
  return new Promise(done=>{
    const d=el("dialog"),h=el("h2","","승인이 필요한 작업"),p=el("p","sub",what),f=el("div","dialog-body"),
      n=el("p","note"),nt=el("span"),link=el("a","btn btn-block","GitHub에서 코드 보기"),
      box=el("div","field"),l=el("label","","승인 코드 8자리"),i=el("input","key"),e=el("p","err"),a=el("div","dialog-acts"),
      make=el("a","btn btn-block","소유자 토큰 만들기"),again=el("button","btn btn-quiet","코드 다시 받기"),no=el("button","btn","취소"),go=el("button","btn btn-primary","승인"),
      useTotp=el("button","btn btn-block","인증 앱 코드로 승인");
    h.id="ap-h";d.setAttribute("aria-labelledby","ap-h");n.append(nt);n.setAttribute("role","status");
    i.id="ap-code";l.htmlFor=i.id;
    /* 토큰 이름은 매번 달리(같은 이름이면 GitHub 이 'Note has already been taken' 으로 막음) */
    const stamp=new Date().toISOString().replace(/[-:T]/g,"").slice(0,14);
    make.href=`https://github.com/settings/tokens/new?scopes=repo,workflow&description=sync-note-once-${stamp}`;make.target="_blank";make.rel="noopener noreferrer";make.hidden=true;
    link.target="_blank";link.rel="noopener noreferrer";link.hidden=true;
    e.setAttribute("role","alert");e.hidden=true;again.type=no.type=go.type=useTotp.type="button";useTotp.hidden=!info.totp_ready;
    box.append(l,i);a.append(again,no,go);f.append(h,p,n,link,make,useTotp,box,e,a);d.append(f);document.body.append(d);
    let ok=false,byToken=false,byTotp=false,shut=false;
    /* 입력칸 하나를 코드용/토큰용으로 바꿔 씀 */
    const mode=t=>{byToken=t;byTotp=false;make.hidden=!t;link.hidden=true;link.textContent="GitHub에서 코드 보기";l.textContent=t?"GitHub 토큰 (classic, repo + workflow)":"승인 코드 8자리";
      i.type=t?"password":"text";i.inputMode=t?"text":"numeric";i.autocomplete=t?"off":"one-time-code";i.maxLength=t?255:8;i.spellcheck=false;go.textContent=t?"토큰 확인":"승인"};
    /* 인증 앱(TOTP) — 최고 권한. 통제 기능과 경계 중에는 이것만 */
    const totp=(why)=>{byToken=false;byTotp=true;make.hidden=link.hidden=useTotp.hidden=again.hidden=true;box.hidden=false;
      h.textContent=info.tier==="totp"?"인증 앱 확인이 필요한 작업":"인증 앱으로 승인";l.textContent="인증 앱 6자리 코드";
      i.type="text";i.inputMode="numeric";i.autocomplete="one-time-code";i.maxLength=6;i.value="";go.textContent="승인";
      say("");note(why?"warn":"info",(why||"")+"인증 앱(Google Authenticator 등)이 보여 주는 6자리 코드를 넣으세요. 같은 코드는 한 번만 쓸 수 있습니다.");
      go.disabled=i.disabled=false;i.focus()};
    const noTotp=(hint)=>{byTotp=false;box.hidden=true;make.hidden=link.hidden=useTotp.hidden=again.hidden=true;
      h.textContent="인증 앱이 설정돼 있지 않습니다";
      note("bad","이 작업은 인증 앱(TOTP)으로만 승인할 수 있습니다. "+(hint||"서버 PC 에서 setup.bat 또는 doctor.bat 을 실행해 설정하세요."));
      go.textContent="닫기";go.disabled=false;ok=false;shut=true};
    /* 토큰으로 승인된 뒤: 서버가 그 토큰을 자동 폐기한 결과를 알림. 확인을 못 했으면 직접 지우라고 안내 */
    const revoke=r=>{
      ok=true;showApproval(r.approved);make.textContent="토큰 목록 열기";make.href="https://github.com/settings/tokens";
      box.remove();again.remove();no.remove();say("");go.disabled=false;
      p.textContent=`${r.login} 계정으로 확인했습니다. 서버는 토큰을 저장하지 않았습니다.`;
      if(r.revoked==="revoked"){h.textContent="토큰을 자동으로 폐기했습니다";
        note("ok","GitHub이 이 토큰을 더 받지 않는 것까지 확인했습니다. GitHub에서 폐기 알림 메일이 갈 수 있습니다.");
        make.hidden=true;go.textContent="계속";go.focus();return}
      if(r.revoked==="requested"){h.textContent="토큰 폐기를 요청했습니다";
        note("info","GitHub이 폐기 요청을 받았고 곧 반영됩니다. 몇 분 뒤 토큰 목록에서 sync-note-once 로 시작하는 토큰이 사라졌는지 확인하세요.");
        go.textContent="계속";make.focus();return}
      h.textContent="토큰을 지금 폐기하세요";
      note("warn","자동 폐기에 실패했습니다. "+(r.expires?"":"이 토큰은 만료일이 없어 지우지 않으면 계속 쓸 수 있습니다. ")+"GitHub 토큰 목록에서 sync-note-once 로 시작하는 토큰 옆의 Delete를 누르세요.");
      go.textContent="폐기했습니다. 계속";make.focus();
    };
    const say=t=>{e.textContent=t;e.hidden=!t};
    const note=(tone,t)=>{n.dataset.tone=tone;nt.textContent=t};
    const locked=r=>`여러 번 틀려 잠겼습니다. ${Math.ceil(r.data.retry_after/60)}분 뒤에 다시 시도하세요.`;
    const ask=async()=>{
      say("");i.value="";mode(false);again.disabled=go.disabled=i.disabled=true;
      note("info","GitHub 취약점 보고에 코드를 올리는 중…");
      const r=await call("/api/approve/request",{});again.disabled=false;
      if(r.status===403&&r.data.error==="totp_required"){   /* 그사이 경계가 올라감 */
        if(r.data.totp_ready){info.tier="totp";totp("비정상 접속이 감지돼 경계 중입니다. ")}else noTotp(r.data.setup_hint);return}
      const chk=r.data&&r.data.check?` 확인값 ${r.data.check} — GitHub에 보이는 값과 같은지 보세요.`:"";
      if(r.status===502&&r.data.console){             /* 권한 분리: 토큰은 웹으로 받지 않음 → 서버 PC 콘솔 */
        box.hidden=true;link.hidden=true;make.hidden=true;
        note("bad",`${failText(r)} 서버 PC에서 python -m syncnote admin-server --owner-token 을 실행해 이 작업을 승인하세요.${chk}`);
        go.textContent="서버 PC에서 승인했습니다. 계속";go.disabled=false;ok=true;go.focus();return}
      if(r.status===502&&r.data.token){
        mode(true);note("bad",`${failText(r)} 대신 ${r.data.owner}/${r.data.repo} 소유자의 토큰으로 확인할 수 있습니다. 넣은 토큰은 확인한 뒤 바로 폐기하며 되돌릴 수 없습니다. 다른 곳에서 쓰는 토큰 말고 새로 만들어 넣으세요.`);
        go.disabled=i.disabled=false;i.focus();return}
      if(r.status!==200){note("bad",r.status===423?locked(r):failText(r));return}
      note("ok",`코드를 올렸습니다. 저장소 관리자만 볼 수 있고 ${Math.ceil(r.data.expires_in/60)}분 안에 한 번 쓸 수 있습니다.${chk}`);
      link.href=r.data.url;link.hidden=false;go.disabled=i.disabled=false;i.focus();
    };
    const send=async()=>{
      if(go.disabled)return; if(ok||shut){d.close();return}
      const code=i.value.trim();if(!code){say(byToken?"토큰을 붙여 넣으세요.":"승인 코드를 입력하세요.");i.focus();return}
      if(byTotp){
        if(!/^[0-9]{6}$/.test(code)){say("6자리 숫자를 넣으세요.");i.focus();return}
        go.disabled=true;const t=await call("/api/approve/totp",{code});go.disabled=false;i.value="";
        if(t.status===200){ok=true;showApproval(t.data.approved);d.close();return}
        if(t.status===401)say(`코드가 맞지 않거나 이미 쓴 코드입니다. ${t.data.left}번 더 틀리면 잠깁니다. 다음 코드를 기다려 넣으세요.`);
        else if(t.status===423)say(locked(t));
        else if(t.status===409&&t.data.error==="totp_not_set")noTotp(t.data.message);
        else say(failText(t));
        i.focus();return}
      go.disabled=true;if(byToken){link.hidden=true;go.textContent="확인하고 폐기하는 중…"}
      const r=await (byToken?call("/api/approve/token",{token:code}):call("/api/approve",{code}));go.disabled=false;i.value="";if(byToken)go.textContent="토큰 확인";
      if(r.status===200&&byToken){revoke(r.data);return}
      if(r.status===200){ok=true;showApproval(r.data.approved);d.close();return}
      if(r.status===401)say(`승인 코드가 맞지 않습니다. ${r.data.left}번 더 틀리면 잠깁니다.`);
      else if(r.status===423)say(locked(r));
      else if(r.status===410)say("코드가 끝났거나 다른 기기에서 새로 받았습니다. 코드를 다시 받으세요.");
      else say(failText(r));
      if(r.data.alive){e.textContent+=" 방금 넣은 토큰은 폐기하지 않아 아직 쓸 수 있습니다. 새로 만든 것이면 토큰 목록에서 지우세요.";
        link.textContent="토큰 목록 열기";link.href="https://github.com/settings/tokens";link.hidden=false}
      i.focus();
    };
    again.addEventListener("click",ask);go.addEventListener("click",send);no.addEventListener("click",()=>d.close());
    useTotp.addEventListener("click",()=>totp(""));
    i.addEventListener("keydown",ev=>{if(ev.key==="Enter"){ev.preventDefault();send()}});
    d.addEventListener("close",()=>{d.remove();done(ok)});
    d.showModal();
    if(info.tier==="totp"){if(info.totp_ready)totp("");else noTotp(info.setup_hint)}
    else ask();
  });
}
/* 위험한 요청: 403 approve 면 승인 창을 띄우고 한 번 더 보냄. 취소하면 null */
async function guarded(path,body,what){
  let r=await call(path,body);
  if(r.status===403&&r.data.error==="approve"){if(!await askApproval(what,r.data))return null;r=await call(path,body)}
  return r;
}
