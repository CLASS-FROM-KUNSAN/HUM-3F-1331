"""중계 페이지(게이트 · 듣기/보기). 바깥 자원을 하나도 부르지 않음. 색은 관리 서버 화면과 같음."""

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
ol{list-style:none;margin:16px 0 0;padding:0}
li{margin:0 0 8px;padding:12px 16px;background:#151e30;border:1px solid #26324a;border-radius:12px}
li[aria-current]{border-color:#60a5fa}
li form,li>p{margin:12px 0 0}
.n{display:inline-block;min-width:1.2em}
.said{color:#9fb0ca;font-size:14px;overflow-wrap:anywhere}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.alarm{margin:0 0 16px;padding:12px 16px;border:1px solid #c2414b;border-radius:12px}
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


STEP_NAMES = (("device", "이 기기"), ("student", "학번"), ("pc", "PC 계정"), ("totp", "인증 앱"))


def _form(v) -> str:
    """지금 단계에서 넣을 것."""
    e = html.escape
    bad = f'<p class="bad" role="alert">{e(v.error)}</p>' if v.error else ""
    if v.step == "device":
        return f'<form method="get" action="/">{bad}<button class="go">다시 확인</button></form>'
    if v.step == "student":
        note = "송출하는 PC 에 저장된 학번과 비밀번호입니다. 다른 사람은 자기 학교 비밀번호를 넣지 마세요."
        rows = ('<label for="name">학번</label><input id="name" name="name" autocomplete="section-student username" '
                'autocapitalize="none" required maxlength="100" autofocus>'
                '<label for="secret">비밀번호</label><input id="secret" name="secret" type="password" '
                'autocomplete="section-student current-password" required maxlength="200">')
    elif v.step == "pc":
        note = "송출하는 PC 의 Windows 계정입니다. PIN 이 아닌 계정 비밀번호이고, 비밀번호가 없는 계정이면 비워 두세요."
        rows = ('<label for="name">Windows 사용자명</label><input id="name" name="name" autocomplete="section-pc username" '
                'autocapitalize="none" required maxlength="100" autofocus>'
                '<label for="secret">비밀번호</label><input id="secret" name="secret" type="password" '
                'autocomplete="section-pc current-password" maxlength="200">')
    elif not v.totp:
        return (f'<p>비정상 접속이 의심되어({e(v.alarm)}) 인증 앱 코드가 필요한데, 아직 등록되지 않았습니다. 송출하는 PC 에서 '
                'scripts\\doctor.bat 을 실행해 등록한 뒤 다시 여세요.</p>')
    else:
        note = f"비정상 접속이 의심되어 한 번 더 확인합니다. 이유: {v.alarm}"
        rows = ('<label for="secret">인증 앱 6자리 코드</label><input id="secret" name="secret" inputmode="numeric" '
                'autocomplete="one-time-code" required maxlength="7" autofocus>')
    return (f'<form method="post" action="/gate/{v.step}"><p>{e(note)}</p>{rows}{bad}'
            f'<button class="go">{"다음" if v.step == "student" else "들어가기"}</button></form>')


def gate(title: str, v) -> bytes:
    """단계 목록. 관리 서버 화면과 순서와 이름이 같음."""
    at, out = [k for k, _ in STEP_NAMES].index(v.step), []
    for n, (key, name) in enumerate(STEP_NAMES):
        if key == "totp" and v.step != "totp":
            continue
        done = n < at
        said = {"device": f"{v.device} {v.ip}", "student": v.student}.get(key, "") if done else ""
        now = ' aria-current="step"' if n == at else ""
        mark = "✓" if done else str(n + 1)
        seen = '<span class="sr"> 확인됨</span>' if done else ""
        out.append(f'<li{now}><b><span class="n">{mark}</span> {name}{seen}</b> '
                   f'<span class="said">{html.escape(said)}</span>{_form(v) if n == at else ""}</li>')
    return _page(title, f'<main class="narrow"><h1>{html.escape(title)}</h1><ol>{"".join(out)}</ol></main>')


def _bell(alarm: str, error: str) -> str:
    if not alarm:
        return ""
    bad = f'<p class="bad" role="alert">{html.escape(error)}</p>' if error else ""
    return (f'<form class="alarm" method="post" action="/alarm"><p>경보 중입니다. 이유: {html.escape(alarm)}. '
            '새로 들어오는 접속은 인증 앱 코드까지 넣어야 합니다.</p><label for="code">새 인증 앱 코드</label>'
            '<input id="code" name="secret" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required>'
            f'{bad}<button>경보 끄기</button></form>')


def watch(title: str, audio_path: str, *, screen: bool, alarm: str = "", error: str = "") -> bytes:
    path = html.escape(audio_path, quote=True)
    pic = '<img src="/screen" data-src="/screen" alt="송출하는 PC 의 화면">' if screen else ""
    return _page(title, f"""<main><div class="top"><h1>{html.escape(title)}</h1>
<form method="post" action="/logout"><button>나가기</button></form></div>
{_bell(alarm, error)}<p id="state" role="status">연결하는 중…</p>
<audio controls autoplay preload="none" src="{path}" data-src="{path}"></audio>
{pic}</main><script>{JS}</script>""")
