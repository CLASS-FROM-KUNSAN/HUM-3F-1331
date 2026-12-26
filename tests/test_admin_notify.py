"""민감한 상황의 이중 안내 — 비공개 보안 권고(자세히) + 워크플로 메일(짧게, 민감한 내용 없음)."""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

from syncnote.admin_server import checks, core, notify
from syncnote.admin_server.gate import Gatekeeper

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / ".github" / "workflows" / "admin-alert.yml"
ADV = "https://github.com/o/r/security/advisories/GHSA-abcd-1234-wxyz"


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


class FakeReport:
    def __init__(self, fail=False):
        self.fail, self.texts = fail, []

    def alert(self, text):
        if self.fail:
            raise RuntimeError("down")
        self.texts.append(text)
        return ADV


class FakeTransport:
    def __init__(self):
        self.posts = []

    def post(self, path, payload):
        self.posts.append((path, payload))


def test_sensitive_event_goes_to_private_advisory_and_mail_has_no_details():
    rep, tr, clock = FakeReport(), FakeTransport(), Clock()
    n = notify.Notifier(rep, "o", "r", transport=lambda: tr, now=clock)
    out = n("alarm", "경보 사유: 100.64.0.9 my-phone 에서 10번 틀림")
    assert out == {"advisory": ADV, "mailed": True} and "my-phone" in rep.texts[0]
    path, payload = tr.posts[0]
    assert path == "/repos/o/r/dispatches" and payload["event_type"] == notify.EVENT
    assert payload["client_payload"] == {"kind": "alarm", "at": 1000, "advisory": ADV}    # 사유·IP·기기 없음
    assert n("alarm", "또")["mailed"] is False                                            # 10분에 한 번
    assert n("lockdown", "잠금")["mailed"] is True                                        # 종류가 다르면 따로
    clock.t += notify.MIN_GAP_SEC
    assert n("alarm", "또")["mailed"] is True


def test_mail_still_goes_when_the_advisory_fails_and_junk_is_dropped():
    tr = FakeTransport()
    n = notify.Notifier(FakeReport(fail=True), "o", "r", transport=lambda: tr)
    assert n("weird-kind", "x") == {"advisory": "", "mailed": True}
    assert tr.posts[0][1]["client_payload"]["kind"] == "security"                         # 모르는 종류는 바꿈
    n2 = notify.Notifier(FakeReport(), "o", "r", transport=lambda: tr)
    n2.approval.alert = lambda t: "https://evil.example/x"
    n2("lockdown", "x")
    assert tr.posts[-1][1]["client_payload"]["advisory"] == ""                            # 권고 주소 모양만 넘김


def test_not_sensitive_or_no_way_to_github():
    rep, tr = FakeReport(), FakeTransport()
    assert notify.Notifier(rep, "o", "r", transport=lambda: tr)("alarm", "x", sensitive=False)["mailed"] is False
    assert rep.texts == [] and tr.posts == []
    assert notify.Notifier(rep, "o", "r", transport=lambda: None)("alarm", "x")["mailed"] is False
    assert notify.Notifier(rep, "", "", transport=lambda: tr)("alarm", "x")["mailed"] is False


def test_core_alarm_calls_the_notifier_once():
    got, done = [], threading.Event()
    c = core.Core(label="s", gatekeeper=Gatekeeper(),
                  device_check=lambda ip, f: checks.DeviceResult(True, ip, name="p"),
                  on_alarm=lambda why: (got.append(why), done.set()))
    c.ring("테스트 경보")
    assert done.wait(5)
    c.ring("두 번째")                                                                     # 이미 울리는 중 → 다시 안 부름
    threading.Event().wait(0.1)
    assert got == ["테스트 경보"]


# ---------------------------------------------------------------------------
# 워크플로
# ---------------------------------------------------------------------------
def _wf() -> str:
    """PyYAML 은 CI 에 없으므로 글로 봅니다."""
    return WF.read_text(encoding="utf-8").replace(chr(13) + chr(10), chr(10))   # Windows CI 는 CRLF 로 받음


def _script() -> str:
    text = _wf()
    body = text[text.index("python3 - <<'PY'"):].splitlines()[1:]
    return "\n".join(ln[10:] for ln in body[:body.index("          PY")])


def test_workflow_listens_for_the_event_with_no_permissions():
    text = _wf()
    nl2 = chr(10)
    assert "on:" + nl2 + "  repository_dispatch:" + nl2 + "    types: [" + notify.EVENT + "]" in text
    assert nl2 + "permissions:" + nl2 + "  contents: read" in text
    run = text[text.index("- name: owner 에게 메일"):]
    run = run[run.index("run: |"):]
    assert "${{" not in run, "값은 env 로만(스크립트에 끼워 넣지 않음 — 주입 방지)"
    kinds = re.search(r"kinds = (\{[^}]*\})", _script()).group(1)
    assert set(ast.literal_eval(kinds)) == set(notify.KINDS)


def test_workflow_script_fails_loudly_without_mail_settings_and_hides_values(tmp_path):
    script = tmp_path / "mail.py"
    script.write_text(_script(), encoding="utf-8")
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "REPO": "o/r", "KIND": "alarm", "AT": "1000", "ADVISORY": ADV,
           "MAIL_TO": "someone@example.com", "SMTP_HOST": "", "SMTP_USER": "", "SMTP_PASSWORD": "pw-should-not-print"}
    r = subprocess.run([sys.executable, str(script)], env=env, capture_output=True, text=True, encoding="utf-8",
                       timeout=60)
    assert r.returncode == 1 and "::error::" in r.stdout and "pw-should-not-print" not in r.stdout + r.stderr
