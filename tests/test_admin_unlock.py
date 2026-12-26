"""침해 잠금 풀기 — 서버 PC 에서 학번 · 비밀번호 · GitHub 토큰 · 인증 앱이 모두 맞아야."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from syncnote.admin_server import checks, control, guard, owner_token, totp, unlock
from syncnote.admin_server.audit import Audit
from syncnote.admin_server.gate import Gatekeeper

ROOT = Path(__file__).resolve().parents[1]
KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
TOKEN = "ghp_" + "a" * 36
SID, PW = "20231234", " p w! "


class PC:
    """서버 PC: 떠 있는 본체(Watcher)와 사람이 넣는 값."""

    def __init__(self, tmp_path, *, running=True, split=False, **answers):
        self.t, self.key, self.revoked, self.says, self.guards = 1_800_000_000.0, KEY, [], [], []
        self.dir = tmp_path
        self.a = {"id": SID, "pw": PW, "token": TOKEN, "code": None, **answers}
        self.token_error, self.guard_rc, self.on_sleep = None, {}, lambda: None
        self.notes = []
        self.c = control.Control(tmp_path)
        f = tmp_path / "web.py"
        f.write_text("v1", encoding="utf-8")
        self.pepper, self.wrong_answers = "", False
        self.w = guard.Watcher(control=self.c, gatekeeper=Gatekeeper(), audit=Audit(), lockdown=lambda r, d: None,
                               integrity=guard.Integrity(tmp_path, installed=f, repo=f), stop_web=lambda: True,
                               now=lambda: self.t, secret=lambda: self.key)
        self.u = unlock.Unlocker(
            tmp_path, "o", "r", tmp_path, ask=self.ask, hidden=self.hidden, say=self.says.append,
            student=lambda i, p: checks.check_student(i, p, stored=lambda: (SID, PW)), token_check=self.check_token,
            token_revoke=lambda t: self.revoked.append(t) or owner_token.REVOKED, secret=lambda: self.key,
            save_secret=lambda s: setattr(self, "key", s), split=lambda: split,
            guard=lambda act, d: self.guards.append(act) or self.guard_rc.get(act, 0), now=lambda: self.t,
            sleep=lambda s: self.w.tick() if running else None, pepper=lambda: self.pepper,
            save_pepper=lambda v: setattr(self, "pepper", v), talk=self.talk,
            notify=lambda k, t: self.notes.append((k, t)))

    def talk(self, req):
        raise ConnectionError("꺼짐")

    def code(self):
        return totp.code_at(self.key, int(self.t // totp.STEP))

    def ask(self, q):
        if "학번" in q:
            return self.a["id"]
        if "앱에 나온" in q:                         # 새로 등록하는 중: 화면에 나온 키로
            key = next(s for s in self.says if "설정 키" in s).splitlines()[-1].replace(" ", "")
            return totp.code_at(key, int(self.t // totp.STEP))
        if "위의 번호나" in q:
            return q.split("질문 ")[1].split(" ")[0]
        if "하나 더 정할까요" in q or "먼저 볼까요" in q:
            return "n"
        assert "인증 앱" in q
        return self.a["code"] if self.a["code"] is not None else self.code()

    def hidden(self, q):
        if "답" in q or "한 번 더" in q:                # 질문마다 다른 답. "한 번 더" 는 바로 앞 질문
            if "?" in q:
                self.q = q.split("?")[0].split("  ")[-1].split(". ")[-1]
            return "틀린 답" if self.wrong_answers else f"답변 {self.q}!"
        return self.a["pw"] if "비밀번호" in q else self.a["token"]

    def check_token(self, tok, owner, repo):
        if self.token_error:
            raise self.token_error
        if tok != TOKEN:
            raise owner_token.TokenError("다른 토큰", alive=True)
        return owner_token.Owner("owner", True)

    def lock(self, reason="web_tampered"):
        self.c.engage(reason)
        return self

    @property
    def text(self):
        return "\n".join(self.says)


def test_all_four_release_the_lock_and_the_token_is_revoked(tmp_path):
    pc = PC(tmp_path).lock()
    assert pc.u.run() == 0
    assert pc.c.active() is None and pc.revoked == [TOKEN]
    log = (tmp_path / "admin_server" / "audit.jsonl").read_text(encoding="utf-8")
    for secret in (TOKEN, PW.strip(), KEY, SID):
        assert secret not in log and secret not in pc.text


@pytest.mark.parametrize("wrong", [{"id": "20230000"}, {"pw": "p w!"}, {"token": "ghp_" + "b" * 36}, {"code": "000000"}])
def test_any_one_wrong_keeps_it_locked(tmp_path, wrong):
    pc = PC(tmp_path, **wrong).lock()
    assert pc.u.run() == 1
    for _ in range(3):
        pc.w.tick()
    assert pc.c.active() is not None and not pc.c.has("unlock.request")
    assert pc.revoked == ([TOKEN] if "code" in wrong else [])      # 확인된 토큰만 폐기(마지막에 틀려도)


def test_pasted_noise_is_normalized_but_the_password_is_exact(tmp_path):
    pc = PC(tmp_path, id=" ２０２３ 1234\u200b\n", pw=PW + "\r\n", token=f' "Bearer {TOKEN}"\ufeff\n').lock()
    pc.a["code"] = f" {pc.code()[:3]}-{pc.code()[3:]} "
    assert pc.u.run() == 0
    assert unlock.norm_code("１２３ ４５６") == "123456"
    assert unlock.norm_password("ｐ w ") == "ｐ w "                  # 비밀번호는 고치지 않음


def test_five_misses_block_even_after_reopening_the_window(tmp_path):
    for k in range(unlock.MAX_TRIES):
        pc = PC(tmp_path, pw="no")
        pc.c.engage("x")
        assert pc.u.run() == 1, k
        assert [n[0] for n in pc.notes] == (["unlock_blocked"] if k == unlock.MAX_TRIES - 1 else [])   # 막을 때 이중 안내
    assert "no" not in pc.notes[0][1]                                                     # 넣은 값은 알림에 없음
    pc = PC(tmp_path)
    assert pc.u.run() == 1 and "막혀 있습니다" in pc.text and pc.revoked == []
    pc = PC(tmp_path)
    pc.t += unlock.WAIT_SEC
    assert pc.u.run() == 0


def test_github_being_down_does_not_count_as_a_miss(tmp_path):
    pc = PC(tmp_path).lock()
    pc.token_error = owner_token.TokenError("연결 안 됨", counts=False)
    for _ in range(unlock.MAX_TRIES + 1):
        assert pc.u.run() == 1
    assert pc.u.tries.wait() == 0 and pc.c.active() is not None


# -- 증명 ----------------------------------------------------------------------
def test_requests_without_a_valid_proof_are_refused(tmp_path):
    pc = PC(tmp_path).lock()
    lock, now = pc.c.active(), pc.t
    good = unlock.make_proof(KEY, lock, now)
    for bad in ({}, {"by": "guard"}, {"at": int(now), "proof": "0" * 64}, {**good, "at": int(now) + 1},
                unlock.make_proof("MFRGGZDFMZTWQ2LK", lock, now), unlock.make_proof(KEY, {**lock, "reason": "y"}, now),
                unlock.make_proof(KEY, lock, now - unlock.PROOF_SEC - 1), {"at": True, "proof": "é"}):
        pc.c._write("unlock.request", bad)
        pc.w.tick()
        assert pc.c.active() is not None and not pc.c.has("unlock.request"), bad
    pc.c._write("unlock.request", good)
    pc.w.tick()
    assert pc.c.active() is None


def test_a_proof_does_not_open_a_later_lock(tmp_path):
    pc = PC(tmp_path).lock()
    proof = unlock.make_proof(KEY, pc.c.active(), pc.t)
    pc.c.release()
    pc.c.engage("another")
    pc.c._write("unlock.request", proof)
    pc.w.tick()
    assert pc.c.active()["reason"] == "another"


def test_no_app_registered_means_no_proof_can_pass():
    lock = {"at": 1, "reason": "x"}
    assert not unlock.proof_ok("", lock, unlock.make_proof("", lock, 1000), 1000)


# -- 인증 앱이 없거나 잃어버림 ----------------------------------------------------------
@pytest.mark.parametrize(("have", "flag"), [(False, False), (True, True)])
def test_a_new_app_can_be_registered_only_after_the_other_three(tmp_path, have, flag):
    bad = PC(tmp_path, pw="no").lock()
    bad.key = KEY if have else ""
    assert bad.u.run(new_app=flag) == 1 and "QR" not in bad.text and bad.key == (KEY if have else "")
    pc = PC(tmp_path)
    pc.key = KEY if have else ""
    assert pc.u.run(new_app=flag) == 0
    assert pc.key not in ("", KEY) and pc.c.active() is None and pc.revoked == [TOKEN]


# -- 권한 분리 · 본체가 꺼져 있을 때 ----------------------------------------------------
def test_split_mode_checks_the_web_half_before_asking_for_secrets(tmp_path):
    pc = PC(tmp_path, split=True).lock()
    pc.guard_rc = {"-Check": 1}
    pc.u.ask = pc.u.hidden = lambda q: "n" if "먼저 볼까요" in q else pytest.fail("비밀을 묻기 전에 멈춰야 함")
    assert pc.u.run() == 1 and "-Reinstall" in pc.text
    pc = PC(tmp_path, split=True)
    pc.guard_rc = {"-Unlock": 1}
    assert pc.u.run() == 1 and pc.c.active() is not None and pc.revoked == [TOKEN]
    pc = PC(tmp_path, split=True)
    pc.t += 60
    assert pc.u.run() == 0 and pc.guards == ["-Check", "-Unlock"]


def test_a_requested_reinstall_comes_first(tmp_path):
    pc = PC(tmp_path)
    control.apply_op("admin.reinstall_web", tmp_path)
    assert pc.u.run() == 1 and "-Reinstall" in pc.text and pc.revoked == []


def test_when_the_server_is_off_it_opens_on_the_next_start(tmp_path):
    pc = PC(tmp_path, running=False).lock()
    assert pc.u.run() == 0 and "꺼져 있어" in pc.text and pc.c.active() is not None
    pc.w.tick()
    assert pc.c.active() is None


def test_new_app_also_needs_the_security_questions_once_they_exist(tmp_path):
    from syncnote.admin_server.questions import THEMES
    pc = PC(tmp_path).lock()
    pc.u.rec.save([(qs[0], f"답변 {qs[0].rstrip('?')}", t) for t, qs in list(THEMES.items())[:5]])
    pc.wrong_answers = True
    assert pc.u.run(new_app=True) == 1 and pc.key == KEY and pc.c.active() and pc.revoked == [TOKEN]
    pc.wrong_answers = False
    assert pc.u.run(new_app=True) == 0
    assert pc.key not in ("", KEY) and pc.c.active() is None and len(pc.u.rec.questions()) == 5


def test_unlocked_server_asks_for_no_secret(tmp_path):
    pc = PC(tmp_path)
    pc.u.ask = lambda q: "" if "볼 항목" in q else pytest.fail(q)
    pc.u.hidden = lambda q: pytest.fail(q)
    assert pc.u.run() == 0


def test_bat_takes_no_secret_on_the_command_line():
    t = (ROOT / "scripts" / "admin_unlock.bat").read_bytes().decode("ascii")
    assert '"%PY%" -m syncnote admin-unlock %*' in t and "exit /b %SN_UNLOCK_RC%" in t
    src = (ROOT / "src" / "syncnote" / "cli.py").read_text(encoding="utf-8")
    i = src.index('sub.add_parser("admin-unlock"')
    assert src[i:src.index("set_defaults", i)].count("add_argument") == 1          # --new-app 하나뿐
    assert json.dumps({})
