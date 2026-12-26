"""중계 페이지(로그인 · 듣기/보기). 바깥 자원을 하나도 부르지 않음. 색은 관리 서버 화면과 같음."""

from __future__ import annotations

import base64
import hashlib
import html

CSS = """
*{box-sizing:border-box}
body{margin:0;background:#0e1524;color:#e6ebf5;font:16px/1.6 system-ui,"Malgun Gothic",sans-serif}
main{max-width:60rem;margin:0 auto;padding:24px 16px}
main.narrow{max-width:26rem}
h1{font-size:24px;line-height:1.3;margin:0 0 8px}
p{margin:0 0 16px;color:#9fb0ca;font-size:14px}
label{display:block;margin:0 0 4px;font-size:14px}
input{width:100%;min-height:44px;margin:0 0 16px;padding:0 12px;font:inherit;color:inherit;background:#0a101d;border:1px solid #5a6c8e;border-radius:8px}
button{min-height:44px;padding:0 16px;font:inherit;color:#d5deee;background:transparent;border:1px solid #5a6c8e;border-radius:8px;cursor:pointer}
button.go{width:100%;color:#fff;font-weight:bold;background:#2563eb;border-color:#2563eb}
:focus-visible{outline:2px solid #93c5fd;outline-offset:2px}
.bad{color:#fca5a5}
.top{display:flex;gap:16px;align-items:flex-start;justify-content:space-between}
audio{width:100%;margin:0 0 16px}
img{display:block;width:100%;min-height:8rem;background:#0a101d;border:1px solid #26324a;border-radius:12px}
"""

JS = """
const a=document.querySelector('audio'),v=document.querySelector('img'),s=document.getElementById('state');
let timer=0;
async function again(){
  clearTimeout(timer);
  try{
    const r=await fetch('/status',{cache:'no-store'});
    if(r.status===401){location.reload();return}
    const d=await r.json();
    s.textContent=d.screen_error?'화면을 잡지 못하고 있습니다. 다시 시도하는 중입니다.':'연결됨';
    if(a.dataset.off){delete a.dataset.off;a.src=a.dataset.src+'?'+Date.now();a.play().catch(()=>{})}
    if(v&&v.dataset.off){delete v.dataset.off;v.src=v.dataset.src+'?'+Date.now()}
  }catch(e){s.textContent='연결이 끊겼습니다. 다시 연결하는 중입니다.';a.dataset.off=1;if(v)v.dataset.off=1}
  timer=setTimeout(again,5000);
}
function lost(e){if(e.target)e.target.dataset.off=1;clearTimeout(timer);timer=setTimeout(again,3000)}
a.addEventListener('error',lost);a.addEventListener('ended',lost);if(v)v.addEventListener('error',lost);
again();
"""


def _sha(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


CSP = (f"default-src 'none'; style-src {_sha(CSS)}; script-src {_sha(JS)}; img-src 'self'; media-src 'self'; "
       "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")


def _page(title: str, body: str) -> bytes:
    return (f'<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" '
            f'content="width=device-width, initial-scale=1"><meta name="robots" content="noindex"><title>{html.escape(title)}</title>'
            f"<style>{CSS}</style></head><body>{body}</body></html>").encode()


def login(title: str, error: str = "") -> bytes:
    bad = f'<p class="bad" role="alert">{html.escape(error)}</p>' if error else ""
    return _page(title, f"""<main class="narrow"><h1>{html.escape(title)}</h1>
<p>송출하는 PC 에 저장된 학번과 비밀번호로만 들어갈 수 있습니다. 다른 사람은 자기 학교 비밀번호를 넣지 마세요.</p>
<form method="post" action="/login">
<label for="sid">학번</label><input id="sid" name="sid" autocomplete="username" autocapitalize="none" required maxlength="100">
<label for="pw">비밀번호</label><input id="pw" name="pw" type="password" autocomplete="current-password" required maxlength="200">
{bad}<button class="go">들어가기</button></form></main>""")


def watch(title: str, audio_path: str, *, screen: bool) -> bytes:
    path = html.escape(audio_path, quote=True)
    pic = '<img src="/screen" data-src="/screen" alt="송출하는 PC 의 화면">' if screen else ""
    return _page(title, f"""<main><div class="top"><h1>{html.escape(title)}</h1>
<form method="post" action="/logout"><button>나가기</button></form></div>
<p id="state" role="status">연결하는 중…</p>
<audio controls autoplay preload="none" src="{path}" data-src="{path}"></audio>
{pic}</main><script>{JS}</script>""")
