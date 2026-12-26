/* GET /api/alfred?since=N[&poll] · POST /api/alfred/run {action,opts} · POST /api/alfred/stop */
"use strict";
let S=null,seq=0,timer=0,lost=false;
const WHAT={login:"서버 PC에서 로그인 창을 열고 세션을 새로 저장합니다.",secret:"카메라 세션을 GitHub 시크릿으로 보냅니다.",
  cloud:"클라우드에서 녹화하고 결과를 릴리스에 올립니다.",upload:"쌓인 녹화 조각을 릴리스에 올립니다."};
const btn=a=>$(`[data-act=${a}]`);
const WORD={todo:"대기",next:"다음 할 일",running:"실행 중",done:"완료",failed:"실패"},MARK={running:"…",done:"✓",failed:"!"};
let focus=null,open=new Set(),shownAt=0;
const clock=s=>`${Math.floor(s/60)}:${String(s%60).padStart(2,"0")}`;
const stateOf=n=>S.running&&S.running_step===n?"running":S.failed===n?"failed":S.done.includes(n)?"done":S.next===n?"next":"todo";
/* 버튼이 꺼진 이유. 없으면 빈 글자 */
function why(a){
  if(S.running)return `${S.running} 작업이 끝나면 실행할 수 있습니다.`;
  if(a==="verify"&&!S.session)return "1단계에서 세션을 먼저 저장하세요.";
  if(a==="verify"&&!S.expect_ready)return "기대 계정·기기가 비어 있습니다. 서버 PC의 설정 편집기에서 채우세요.";
  if(a==="secret"&&!S.verified)return "2단계 점검을 통과해야 올릴 수 있습니다.";
  return "";
}
function draw(){
  const s=S,run=!!s.running,dry=$("#dry").checked;
  $("#server").textContent=[s.server,s.repo].filter(Boolean).join(" · ");
  status(run?"실행 중":"대기 중",run?"warn":"ok");
  const e=$("#sess"),say=(tone,x)=>{e.dataset.tone=tone;e.firstElementChild.textContent=x};
  if(!s.session)say("bad","세션 없음. 1단계부터 시작하세요.");
  else if(s.failed===2)say("bad","세션이 있지만 점검에 실패했습니다. 아래 로그를 확인하세요.");
  else if(s.verified)say("ok","세션 있음. 점검을 통과했습니다.");
  else say("warn","세션 있음. 2단계에서 점검하세요.");
  // 지금 볼 단계만 펼침. 사용자가 펼친 것은 단계가 넘어갈 때까지 유지
  const now=run?s.running_step:s.failed||s.next;
  if(now!==focus){focus=now;open=new Set(now?[now]:[])}
  for(let n=1;n<5;n++){
    const st=stateOf(n),c=$("#s"+n),b=c.querySelector("[data-act]"),w=why(b.dataset.act);
    c.dataset.state=st;c.querySelector(".badge").textContent=MARK[st]||n;
    c.querySelector(".step-sum").textContent=WORD[st]+(st==="running"?` ${clock(s.elapsed+Math.round((Date.now()-shownAt)/1000))}`:"");
    c.querySelector(".step-head").setAttribute("aria-expanded",String(open.has(n)));$("#b"+n).hidden=!open.has(n);
    b.disabled=!!w;b.className="btn"+(st==="next"||st==="failed"?" btn-primary":"");
    $("#why"+n).textContent=w;$("#why"+n).hidden=!w||st==="running";
  }
  const up=btn("upload");btn("doctor").disabled=up.disabled=run;
  btn("cloud").textContent=dry?"시험 녹화 실행":"녹화하고 업로드";up.textContent=dry?"조각 업로드 (시험)":"조각 업로드 (실제)";
  up.className="btn"+(dry?"":" btn-warn");if(!dry)btn("cloud").className="btn btn-warn";
  $("#cloud-tag").hidden=dry;$("#cloud-desc").textContent=dry?"녹화만 해 보고 업로드하지 않습니다.":"녹화한 뒤 릴리스에 올립니다.";
  $("#stop").disabled=!run;
}
document.querySelectorAll(".step-head").forEach((h,i)=>h.addEventListener("click",()=>{if(!S)return;const n=i+1;if(!open.delete(n))open.add(n);draw()}));
setInterval(()=>{if(S&&S.running)draw()},1000);
async function load(poll){
  clearTimeout(timer);
  const r=await call(`/api/alfred?since=${seq}${poll?"&poll":""}`);
  if(r.ok){
    if(poll&&r.data.seq<seq){seq=0;$("#log").textContent="";return load(false)}   // 서버가 다시 켜짐
    S=r.data;shownAt=Date.now();showApproval(S.approved);if(lost){lost=false;msg("")}
    if(S.log.length){const L=$("#log"),end=L.scrollHeight-L.scrollTop-L.clientHeight<40;L.append(S.log.join("\n")+"\n");if(end)L.scrollTop=L.scrollHeight}
    seq=S.seq;draw();
  }else{lost=true;msg(failText(r),["다시 연결",()=>load(false)]);status("연결 끊김","bad")}
  timer=setTimeout(()=>load(true),S&&S.running?1500:8000);
}
const num=(id,lo,hi,name)=>{const v=Number($(id).value);if(!Number.isInteger(v)||v<lo||v>hi){msg(`${name}: ${lo}~${hi} 사이로 입력하세요.`);$(id).focus();return null}return v};
async function run(action){
  msg("");let opts={};
  if(action==="login"){const w=num("#wait",10,600,"로그인 대기");if(w===null)return;opts={profile:$("#profile").value.trim()||"Default",wait:w,copy_profile:$("#copy").checked}}
  if(action==="cloud"){const m=num("#minutes",1,350,"녹화 길이");if(m===null)return;opts={minutes:m,dry_run:$("#dry").checked}}
  if(action==="upload")opts={dry_run:$("#dry").checked};
  const r=await guarded("/api/alfred/run",{action,opts},WHAT[action]);
  await load(false);if(r&&!r.ok)msg(failText(r));
}
document.querySelectorAll("[data-act]").forEach(b=>b.addEventListener("click",()=>run(b.dataset.act)));
$("#dry").addEventListener("change",()=>S&&draw());
$("#stop").addEventListener("click",async()=>{$("#stop").disabled=true;const r=await call("/api/alfred/stop",{});await load(false);if(!r.ok)msg("중지하지 못했습니다. "+failText(r))});
$("#copylog").addEventListener("click",async()=>{const L=$("#log"),b=$("#copylog");
  try{await navigator.clipboard.writeText(L.textContent);b.textContent="복사됨"}
  catch{getSelection().selectAllChildren(L);b.textContent=document.execCommand("copy")?"복사됨":"선택됨"}      // http 에는 clipboard 가 없음
  setTimeout(()=>b.textContent="복사",1500)});
document.addEventListener("visibilitychange",()=>{if(!document.hidden)load(true)});
load(false);
