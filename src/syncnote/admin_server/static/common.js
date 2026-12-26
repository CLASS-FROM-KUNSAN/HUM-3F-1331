/* 관리 화면 공통: 요청 · 승인 창. 권한 판단은 모두 서버가 합니다(여기서는 안내만).
   요청과 실패의 모양은 net.js. approve = 승인 창을 띄움 · 그 밖은 title·message 를 그대로 */
"use strict";
const $=s=>document.querySelector(s);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e};
const call=net.api,failText=net.say;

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

/* 승인 코드 창. 열리면 서버가 GitHub 취약점 보고에 코드를 올림. 승인되면 true, 닫으면 false */
function askApproval(what,by={}){
  return new Promise(done=>{
    const d=el("dialog"),h=el("h2","","승인이 필요한 작업"),p=el("p","sub",what),f=el("div","dialog-body"),
      n=el("p","note"),nt=el("span"),link=el("a","btn btn-block","GitHub에서 코드 보기"),
      box=el("div","field"),l=el("label","","승인 코드 8자리"),i=el("input","key"),e=el("p","err"),a=el("div","dialog-acts"),
      make=el("a","btn btn-block","소유자 토큰 만들기"),again=el("button","btn btn-quiet","코드 다시 받기"),app=el("button","btn btn-block","인증 앱 코드로 승인"),no=el("button","btn","취소"),go=el("button","btn btn-primary","승인");
    h.id="ap-h";d.setAttribute("aria-labelledby","ap-h");n.append(nt);n.setAttribute("role","status");
    i.id="ap-code";l.htmlFor=i.id;
    /* 토큰 이름은 매번 달리(같은 이름이면 GitHub 이 'Note has already been taken' 으로 막음) */
    const stamp=new Date().toISOString().replace(/[-:T]/g,"").slice(0,14);
    make.href=`https://github.com/settings/tokens/new?scopes=repo,workflow&description=sync-note-once-${stamp}`;make.target="_blank";make.rel="noopener noreferrer";make.hidden=true;
    link.target="_blank";link.rel="noopener noreferrer";link.hidden=true;
    e.setAttribute("role","alert");e.hidden=true;again.type=app.type=no.type=go.type="button";app.hidden=true;
    box.append(l,i);a.append(again,no,go);f.append(h,p,n,link,make,box,e,app,a);d.append(f);document.body.append(d);
    let ok=false,byToken=false,byApp=false;
    /* 입력칸 하나를 코드용/토큰용으로 바꿔 씀 */
    const mode=t=>{byApp=false;byToken=t;app.hidden=!by.totp;box.hidden=false;again.textContent="코드 다시 받기";make.hidden=!t;link.hidden=true;link.textContent="GitHub에서 코드 보기";l.textContent=t?"GitHub 토큰 (classic, repo + workflow)":"승인 코드 8자리";
      i.type=t?"password":"text";i.inputMode=t?"text":"numeric";i.autocomplete=t?"off":"one-time-code";i.maxLength=t?255:8;i.spellcheck=false;go.textContent=t?"토큰 확인":"승인"};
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
    /* 인증 앱: GitHub 을 거치지 않음. 경보 중에는 이것만 됨 */
    const useApp=()=>{mode(false);byApp=true;ok=false;box.hidden=false;app.hidden=true;again.textContent="GitHub 코드로 받기";say("");l.textContent="인증 앱 6자리 코드";i.maxLength=7;i.value="";
      if(by.alarm){again.hidden=true;note("warn","경보 중이라 인증 앱 코드로만 승인할 수 있습니다.")}else note("info","인증 앱에 지금 보이는 코드를 넣으세요. 코드 하나는 한 번만 쓸 수 있습니다.");
      again.disabled=go.disabled=i.disabled=false;i.focus()};
    const note=(tone,t)=>{n.dataset.tone=tone;nt.textContent=t};
    const ask=async()=>{
      say("");i.value="";mode(false);again.disabled=go.disabled=i.disabled=true;
      note("info","GitHub 취약점 보고에 코드를 올리는 중…");
      const r=await call("/api/approve/request",{});if(byApp)return;again.disabled=false;
      const chk=r.data&&r.data.check?` 확인값 ${r.data.check} — GitHub에 보이는 값과 같은지 보세요.`:"";
      if(r.error==="report"&&r.data.console){             /* 권한 분리: 토큰은 웹으로 받지 않음 → 서버 PC 콘솔 */
        box.hidden=true;link.hidden=true;make.hidden=true;
        note("bad",`${failText(r)} 서버 PC에서 python -m syncnote admin-server --owner-token 을 실행해 이 작업을 승인하세요.${chk}`);
        go.textContent="서버 PC에서 승인했습니다. 계속";go.disabled=false;ok=true;go.focus();return}
      if(r.error==="report"&&r.data.totp){               /* GitHub 코드를 못 보냄 → 인증 앱으로(토큰은 마지막 수단이라 열지 않음) */
        useApp();note("warn",`${failText(r)} 인증 앱 코드로 승인하세요.`);return}
      if(r.error==="report"&&r.data.token){
        mode(true);note("bad",`${failText(r)} 인증 앱도 등록돼 있지 않아, 마지막 수단으로 ${r.data.owner}/${r.data.repo} 소유자의 토큰으로 확인할 수 있습니다. 넣은 토큰은 확인한 뒤 바로 폐기하며 되돌릴 수 없습니다. 다른 곳에서 쓰는 토큰 말고 새로 만들어 넣으세요.`);
        go.disabled=i.disabled=false;i.focus();return}
      if(!r.ok){note("bad",failText(r));return}
      note("ok",`코드를 올렸습니다. 저장소 관리자만 볼 수 있고 ${Math.ceil(r.data.expires_in/60)}분 안에 한 번 쓸 수 있습니다.${chk}`);
      link.href=r.data.url;link.hidden=false;go.disabled=i.disabled=false;i.focus();
    };
    const send=async()=>{
      if(go.disabled)return; if(ok){d.close();return}
      const code=i.value.trim();if(!code){say(byApp?"6자리 코드를 입력하세요.":byToken?"토큰을 붙여 넣으세요.":"승인 코드를 입력하세요.");i.focus();return}
      go.disabled=true;if(byToken){link.hidden=true;go.textContent="확인하고 폐기하는 중…"}
      const r=await (byApp?call("/api/approve/totp",{code}):byToken?call("/api/approve/token",{token:code}):call("/api/approve",{code}));go.disabled=false;i.value="";if(byToken)go.textContent="토큰 확인";
      if(r.ok&&byToken){revoke(r.data);return}
      if(r.ok){ok=true;showApproval(r.data.approved);d.close();return}
      say(r.error==="wrong"||r.error==="totp"?r.message:failText(r));
      if(r.data.alive){e.textContent+=" 방금 넣은 토큰은 폐기하지 않아 아직 쓸 수 있습니다. 새로 만든 것이면 토큰 목록에서 지우세요.";
        link.textContent="토큰 목록 열기";link.href="https://github.com/settings/tokens";link.hidden=false}
      i.focus();
    };
    again.addEventListener("click",ask);app.addEventListener("click",useApp);go.addEventListener("click",send);no.addEventListener("click",()=>d.close());
    i.addEventListener("keydown",ev=>{if(ev.key==="Enter"){ev.preventDefault();send()}});
    d.addEventListener("close",()=>{d.remove();done(ok)});
    d.showModal();if(by.totp)useApp();else ask();        /* 인증 앱이 있으면 그것이 기본 */
  });
}
/* 위험한 요청: 403 approve 면 승인 창을 띄우고 한 번 더 보냄. 취소하면 null */
async function guarded(path,body,what){
  let r=await call(path,body);
  if(r.error==="approve"){if(!await askApproval(what,r.data))return null;r=await call(path,body)}
  return r;
}
