/* GET /api/alfred?since=N[&poll] · POST /api/alfred/run {action,opts} · POST /api/alfred/stop */
"use strict";
let S=null,seq=0,timer=0;
const WHAT={login:"서버 PC에서 로그인 창을 열고 세션을 새로 저장합니다.",secret:"카메라 세션을 GitHub 시크릿으로 보냅니다.",
  cloud:"클라우드에서 녹화하고 결과를 릴리스에 올립니다.",upload:"쌓인 녹화 조각을 릴리스에 올립니다."};
const btn=a=>$(`[data-act=${a}]`);
const msg=t=>{$("#msg").textContent=t||"";$("#msg").hidden=!t};
function draw(){
  const s=S,run=!!s.running,dry=$("#dry").checked;
  $("#server").textContent=[s.server,s.repo].filter(Boolean).join(" · ");
  $("#pill").textContent=run?`${s.running} 실행 중`:"대기 중";$("#pill").className="pill"+(run?" run":"");
  const e=$("#sess");
  if(!s.session){e.className="note bad";e.textContent="세션 없음. 1단계부터 시작하세요."}
  else if(s.failed===2){e.className="note bad";e.textContent="세션이 있지만 점검에 실패했습니다. 로그를 확인하세요."}
  else if(s.verified){e.className="note ok";e.textContent="세션 있음. 점검을 통과했습니다."}
  else{e.className="note warn";e.textContent="세션 있음. 2단계에서 점검하세요."}
  for(let n=1;n<5;n++){
    const st=run&&s.running_step===n?["run","…"]:s.failed===n?["fail","!"]:s.done.includes(n)?["done","✓"]:s.next===n?["now",n]:["",n];
    const c=$("#s"+n),b=c.querySelector(".btn");c.className="gate step "+st[0];c.querySelector(".badge").textContent=st[1];
    b.className="btn"+(st[0]==="now"?" main":"");
  }
  const off={login:run,verify:run||!s.session||!s.expect_ready,secret:run||!s.verified,cloud:run,doctor:run,upload:run};
  for(const a in off)btn(a).disabled=off[a];
  $("#expect").textContent=s.expect_ready?"기대값은 서버 PC에서만 바꿀 수 있습니다.":"기대 계정·기기가 비어 있습니다. 서버 PC의 설정 편집기에서 채우세요.";
  btn("cloud").textContent=dry?"시험 녹화 실행":"녹화하고 업로드";btn("upload").textContent=dry?"조각 업로드 (시험)":"조각 업로드 (실제)";
  if(!dry){btn("cloud").className="btn live";btn("upload").className="btn live"}else btn("upload").className="btn";
  $("#cloud-tag").hidden=dry;$("#cloud-desc").textContent=dry?"녹화만 해 보고 업로드하지 않습니다. 조각 업로드도 시험으로 돕니다.":"녹화한 뒤 릴리스에 올립니다. 조각 업로드도 실제로 올립니다.";
  $("#stop").disabled=!run;$("#stop").className="btn"+(run?" stop":"");
}
async function load(poll){
  clearTimeout(timer);
  const r=await call(`/api/alfred?since=${seq}${poll?"&poll":""}`);
  if(r.status===200){
    if(poll&&r.data.seq<seq){seq=0;$("#log").textContent="";return load(false)}   // 서버가 다시 켜짐
    S=r.data;if($("#msg").dataset.net){msg("");delete $("#msg").dataset.net}
    if(S.log.length){const L=$("#log"),end=L.scrollHeight-L.scrollTop-L.clientHeight<40;L.append(S.log.join("\n")+"\n");if(end)L.scrollTop=L.scrollHeight}
    seq=S.seq;draw();
  }else{msg(failText(r));$("#msg").dataset.net="1";$("#pill").textContent="연결 끊김";$("#pill").className="pill off"}
  timer=setTimeout(()=>load(true),S&&S.running?1500:8000);
}
const num=(id,lo,hi,name)=>{const v=Number($(id).value);if(!Number.isInteger(v)||v<lo||v>hi){msg(`${name}: ${lo}~${hi} 사이로 입력하세요.`);$(id).focus();return null}return v};
async function run(action){
  msg("");let opts={};
  if(action==="login"){const w=num("#wait",10,600,"로그인 대기");if(w===null)return;opts={profile:$("#profile").value.trim()||"Default",wait:w,copy_profile:$("#copy").checked}}
  if(action==="cloud"){const m=num("#minutes",1,350,"녹화 길이");if(m===null)return;opts={minutes:m,dry_run:$("#dry").checked}}
  if(action==="upload")opts={dry_run:$("#dry").checked};
  const r=await guarded("/api/alfred/run",{action,opts},WHAT[action]);
  if(r&&r.status!==202)msg(failText(r));
  load(false);
}
document.querySelectorAll("[data-act]").forEach(b=>b.addEventListener("click",()=>run(b.dataset.act)));
$("#dry").addEventListener("change",()=>S&&draw());
$("#stop").addEventListener("click",async()=>{$("#stop").disabled=true;await call("/api/alfred/stop",{});load(false)});
$("#copylog").addEventListener("click",async()=>{const L=$("#log"),b=$("#copylog");
  try{await navigator.clipboard.writeText(L.textContent);b.textContent="복사됨"}
  catch{getSelection().selectAllChildren(L);b.textContent=document.execCommand("copy")?"복사됨":"선택됨"}      // http 에는 clipboard 가 없음
  setTimeout(()=>b.textContent="복사",1500)});
document.addEventListener("visibilitychange",()=>{if(!document.hidden)load(true)});
load(false);
