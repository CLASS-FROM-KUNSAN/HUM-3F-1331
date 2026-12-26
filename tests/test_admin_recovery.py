"""보안 질문 · 인증 앱 등록 지우기(admin_totp_reset.bat) · 틀린 횟수 되돌리기(admin_unlock.bat, 잠겨 있지 않을 때)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from syncnote import secrets as store
from syncnote.admin_server import alarm as AL
from syncnote.admin_server import (
    checks,
    console,
    control,
    core,
    enroll,
    guard,
    leftover,
    limits,
    local,
    questions,
    recovery,
    totp,
    totp_reset,
    unlock,
)
from syncnote.admin_server.audit import Audit
from syncnote.admin_server.gate import MAX_FAILS, Gatekeeper

ROOT = Path(__file__).resolve().parents[1]
KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
SID, PW = "20231234", "school pw"
PAIRS = [(qs[0], f"나만아는답{n}", t) for n, (t, qs) in enumerate(list(questions.THEMES.items())[:5])]


class PC:
    def __init__(self, tmp_path, *, key=KEY, questions=True):
        self.t, self.key, self.pepper = 1_800_000_000.0, key, ""
        self.says, self.alerts, self.asked = [], [], []
        self.dir = tmp_path
        now = lambda: self.t  # noqa: E731
        self.alarm = AL.Alarm(AL.path_of(tmp_path), secret=lambda: self.key, now=now)
        self.c = control.Control(tmp_path)
        self.rec = recovery.Recovery(tmp_path, pepper=lambda: self.pepper, now=now,
                                     save_pepper=lambda v: setattr(self, "pepper", v))
        self.audit = Audit(tmp_path / "admin_server" / "audit.jsonl", now=now)
        self.tries = local.Tries(tmp_path / "admin_server" / "unlock_tries.json", now)
        if questions:
            self.rec.save(PAIRS)
        self.answers = {q: a for q, a, _ in PAIRS}
        self.yes = {"계속할까요": "y", "지금 등록할까요": "n"}

    def ask(self, q):
        self.asked.append(q)
        if "앱에 나온" in q:
            key = next(s for s in reversed(self.says) if "설정 키" in s).splitlines()[-1].replace(" ", "")
            return totp.code_at(key, int(self.t // totp.STEP))
        if "위의 번호나" in q:
            return q.split("질문 ")[1].split(" ")[0]
        if "하나 더 정할까요" in q:
            return "n"
        return next(v for k, v in self.yes.items() if k in q)

    def hidden(self, q):
        self.asked.append(q)
        if "한 번 더" not in q:
            self.q = next((k for k in self.answers if k in q), q)
        return self.answers.get(self.q, f"새 답 {self.q}")

    def reset(self, **kw):
        def wipe():
            self.key = ""
            return True
        return totp_reset.Resetter(**{**{
            "alarm": self.alarm, "control": self.c, "rec": self.rec, "audit": self.audit, "alert": self.alerts.append, "ask": self.ask,
            "hidden": self.hidden, "say": self.says.append, "wipe": wipe, "save": lambda s: setattr(self, "key", s),
            "tty": lambda: True}, **kw}).run()

    def code(self):
        self.t += totp.STEP
        return totp.code_at(self.key, int(self.t // totp.STEP))

    @property
    def text(self):
        return "\n".join(self.says)


# -- 보안 질문 -------------------------------------------------------------------
def test_answers_are_compared_by_meaning_not_by_spacing():
    for a, b in (("군산 초등학교.", "군산초등학교"), ("ＡＢＣ 12", "abc12"), ("\u1100\u1161\u1102\u1161", "가나"), ("Straße", "STRASSE")):
        assert recovery.norm_answer(a) == recovery.norm_answer(b)
        assert recovery.norm_answer(recovery.norm_answer(a)) == recovery.norm_answer(a)
    assert recovery.norm_answer("김밥") != recovery.norm_answer("김빱")


@pytest.mark.parametrize(("q", "a", "ok"), [
    ("좋아한 음식?", "김밥", True), ("좋아한 음식?", "cats", True), ("좋아한 음식?", "cat", False), ("좋아한 음식?", "김", False),
    ("좋아한 음식?", " .!? ", False), ("좋아한 음식?", "aaaa", False), ("좋아한 음식?", "음식", False),
    ("좋아한 음식?", "이미쓴답", False), ("좋아한 음식?", "2023 1234", False)])
def test_weak_answers_are_refused(q, a, ok):
    assert (recovery.why_weak(q, recovery.norm_answer(a), ["이미쓴답"], known=(SID,)) == "") is ok


def test_answers_are_never_stored_and_all_must_match(tmp_path):
    pc = PC(tmp_path)
    blob = pc.rec.path.read_text(encoding="utf-8") + pc.pepper
    assert not any(a in blob or recovery.norm_answer(a) in blob for _, a, _ in PAIRS)
    good = [a for _, a, _ in PAIRS]
    assert pc.rec.check(good) and pc.rec.check([f" {a[:3]} {a[3:]}." for a in good])
    for k in range(5):
        assert not pc.rec.check([*good[:k], "아님", *good[k + 1:]])
    assert not pc.rec.check(good[:4]) and not pc.rec.check(good[::-1]) and not pc.rec.check([])
    with pytest.raises(ValueError):
        pc.rec.save(PAIRS[:4])


def test_swapping_the_question_file_or_the_key_is_noticed(tmp_path):
    pc, other = PC(tmp_path / "a"), PC(tmp_path / "b")
    pc.rec.path.write_bytes(other.rec.path.read_bytes())               # 자기 질문으로 바꿔치기
    assert pc.rec.state() == "broken" and not pc.rec.check([a for _, a, _ in PAIRS])
    pc.rec.path.unlink()
    assert pc.rec.state() == "broken"                                  # 없앤 것도 '정한 적 없음' 이 아님
    other.pepper = ""
    assert other.rec.state() == "broken"
    assert PC(tmp_path / "c", questions=False).rec.state() == "none"


def test_choosing_needs_five_different_questions_and_a_repeat(tmp_path):
    replies = iter(["1", "1", "아", "2", "3", "0", "내가 직접 쓴 질문은 무엇일까?", "99", "내가 직접 쓴 질문은 무엇일까?", "1"])
    hid = iter(["첫번째 답", "첫번째답",                      # 1
                "둘째 답", "둘째 답이 다름",                  # 2: 다시 넣은 것이 다름 → 버림
                "첫번째 답",                                 # 3: 겹치는 답 → 버림
                "넷째 답", "넷째 답", "다섯째", "다섯째"])
    says, book = [], questions.Book(tmp_path)
    with pytest.raises(StopIteration):                       # 아직 세 개뿐이라 끝나지 않고 계속 물음
        recovery.choose(ask=lambda q: next(replies), hidden=lambda q: next(hid), say=says.append, book=book)
    out = "\n".join(says)
    assert all(w in out for w in ("이미 고른 질문", "문장으로", "두 답이 다릅니다", "답이 같습니다", "주제를 고르세요")) and "더 정할까요" not in out
    lists = [x for x in says if x.startswith("\n  1. [")]
    assert len(lists) == 2 and lists[0] != lists[1]          # 0 을 넣으면 다시 뽑음
    assert book.own() == ["내가 직접 쓴 질문은 무엇일까?"]


def test_console_lists_one_question_per_theme_and_refuses_a_used_theme(tmp_path):
    name = "음식"
    replies = iter([questions.THEMES[name][0], questions.THEMES[name][1], "0"])
    says = []
    with pytest.raises(StopIteration):
        recovery.choose(ask=lambda q: next(replies), hidden=lambda q: "나만 아는 답", say=says.append, book=questions.Book(tmp_path))
    assert any("'음식' 주제는 이미 골랐습니다" in s for s in says)
    first, second = ([x.split("[")[1].split("]")[0] for x in s.splitlines() if "[" in x] for s in says if s.startswith("\n  1. ["))
    assert len(first) == len(set(first)) == recovery.SHOW and name not in second


def test_saving_refuses_two_questions_from_one_theme_or_a_wrong_theme(tmp_path):
    pc = PC(tmp_path, questions=False)
    (t, qs), other = next(iter(questions.THEMES.items())), PAIRS[1][2]
    for bad in ((qs[1], "다른답", t), (qs[1], "다른답", other), ("처음 보는 질문은?", "다른답", ""), ("처음 보는 질문은?", "다른답", "없는 주제")):
        with pytest.raises(ValueError, match="주제"):
            pc.rec.save([PAIRS[0], bad, *PAIRS[2:]])
        assert pc.rec.state() == "none" and not pc.pepper
    pc.rec.save([("처음 보는 질문은?", "다른답", t), *PAIRS[1:]])
    assert pc.rec.apart()


def _as_old(pc, qs):
    """주제 규칙이 생기기 전의 파일: theme 이 없고 한 주제에서 여럿."""
    import json
    pc.rec.save(PAIRS)
    d = json.loads(pc.rec.path.read_text(encoding="utf-8"))
    for i, q in zip(d["items"], qs, strict=True):
        i.pop("theme")
        i["q"] = q
    d["mac"] = pc.rec._mac(pc.pepper, d["items"])
    pc.rec.path.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")


def test_questions_chosen_before_the_rule_still_work_and_can_be_redone(tmp_path):
    pc = PC(tmp_path, questions=False)
    _as_old(pc, [p[0] for p in PAIRS])
    assert pc.rec.state() == "ok" and pc.rec.apart()         # 주제가 다르면 그대로
    _as_old(pc, questions.THEMES[PAIRS[0][2]][:5])
    assert pc.rec.state() == "ok" and not pc.rec.apart() and pc.rec.check([p[1] for p in PAIRS])
    kw = {"offer": True, "ask": pc.ask, "hidden": pc.hidden, "say": pc.says.append, "interactive": True}
    pc.yes["다시 정하려면"] = ""
    assert enroll.run(pc.alarm, pc.c, pc.rec, pc.tries, **kw) == 0 and not pc.rec.apart() and "그대로 씁니다" in pc.text
    pc.yes["다시 정하려면"] = pc.code()
    assert enroll.run(pc.alarm, pc.c, pc.rec, pc.tries, **kw) == 0 and pc.rec.apart() and pc.key == KEY


# -- 등록할 때 강제 ----------------------------------------------------------------
def test_an_app_cannot_be_registered_without_five_questions(tmp_path):
    pc = PC(tmp_path, key="", questions=False)
    pc.yes["지금 등록할까요"] = "y"
    kw = {"offer": True, "ask": pc.ask, "hidden": pc.hidden, "say": pc.says.append, "interactive": True}

    def quits(q):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        enroll.run(pc.alarm, pc.c, pc.rec, pc.tries, **{**kw, "hidden": quits}, save=lambda s: pytest.fail("저장하면 안 됨"))
    assert pc.rec.state() == "none"
    assert enroll.run(pc.alarm, pc.c, pc.rec, pc.tries, **kw, save=lambda s: setattr(pc, "key", s)) == 0
    assert pc.key and pc.rec.state() == "ok" and len(pc.rec.questions()) == 5


def test_an_app_registered_before_this_version_is_asked_for_questions(tmp_path):
    pc = PC(tmp_path, questions=False)
    pc.yes["질문을 정하려면"] = "000000"
    kw = {"offer": True, "ask": pc.ask, "hidden": pc.hidden, "say": pc.says.append, "interactive": True}
    assert enroll.run(pc.alarm, pc.c, pc.rec, pc.tries, **kw) == 1 and pc.rec.state() == "none"
    pc.yes["질문을 정하려면"] = pc.code()
    assert enroll.run(pc.alarm, pc.c, pc.rec, pc.tries, **kw) == 0 and pc.rec.state() == "ok"


def test_reset_flag_no_longer_replaces_the_app_on_a_yes(tmp_path):
    pc = PC(tmp_path)
    kw = {"reset": True, "hidden": pc.hidden, "say": pc.says.append, "interactive": True}
    assert enroll.run(pc.alarm, pc.c, pc.rec, pc.tries, ask=lambda q: "y" if "Y/N" in q else "", **kw,
                      save=lambda s: pytest.fail("저장하면 안 됨")) == 1
    assert "admin_totp_reset.bat" in pc.text
    pc.yes["지금 인증 앱의"] = pc.code()
    assert enroll.run(pc.alarm, pc.c, pc.rec, pc.tries, ask=pc.ask, **kw, save=lambda s: setattr(pc, "key", s)) == 0
    assert pc.key != KEY


@pytest.mark.parametrize("name", ["admin_totp", "admin_recovery"])
def test_the_secrets_command_cannot_touch_them(name, monkeypatch):
    monkeypatch.setattr(store, "_keyring", lambda: pytest.fail("키링에 닿으면 안 됨"))
    for f in (store.delete, store.set_interactive):
        with pytest.raises(store.SecretsError, match="admin_totp_reset"):
            f(name)


# -- 지우기 스크립트 ----------------------------------------------------------------
def test_reset_erases_the_app_and_the_questions_after_all_answers(tmp_path):
    pc = PC(tmp_path)
    pc.alarm.ring("x")
    assert pc.reset() == 0
    assert pc.key == "" and pc.rec.state() == "none" and pc.pepper == ""
    assert pc.c.has("revoke_sessions") and pc.alarm.on and len(pc.alerts) == 1
    r = pc.audit.chain.verify()
    log = pc.audit.path.read_text(encoding="utf-8")
    assert r.ok and not r.open and "시도 · 보안 질문" in log
    everything = log + pc.text + "".join(pc.alerts)
    assert not any(a in everything for _, a, _ in PAIRS)


def test_reset_can_register_the_new_phone_right_away(tmp_path):
    pc = PC(tmp_path)
    pc.yes["지금 등록할까요"] = "y"
    assert pc.reset() == 0 and pc.key not in ("", KEY) and pc.rec.state() == "ok"


def test_one_wrong_answer_changes_nothing_and_misses_block_longer_each_time(tmp_path):
    pc = PC(tmp_path)
    good, q = dict(pc.answers), PAIRS[2][0]
    pc.answers[q] = "틀린답"
    for wait in (3600, 7200):
        for _ in range(recovery.MAX_MISS):
            assert pc.reset() == 1
        assert abs(pc.rec.tries.wait() - wait) <= 1
        pc.answers = good
        n = len(pc.asked)
        assert pc.reset() == 1 and len(pc.asked) == n                  # 막힌 동안에는 맞는 답도 묻지 않음
        pc.answers = {**good, q: "틀린답"}
        pc.t += wait
    assert pc.key == KEY and pc.rec.state() == "ok" and len(pc.alerts) == 2 and "틀렸는지는" in pc.text
    pc.answers = good
    assert pc.reset() == 0


def test_reset_refuses_when_it_should(tmp_path):
    cases = {"locked": lambda p: p.c.engage("x"), "tty": lambda p: None, "none": lambda p: p.rec.clear(),
             "broken": lambda p: p.rec.path.write_text("{}", encoding="utf-8")}
    for name, change in cases.items():
        pc = PC(tmp_path / name)
        change(pc)
        assert pc.reset(**({"tty": lambda: False} if name == "tty" else {})) == 1, name
        assert pc.key == KEY and pc.asked == []
        assert name == "tty" or "--new-app" in pc.text


def test_a_failed_erase_keeps_the_questions(tmp_path):
    pc = PC(tmp_path)
    assert pc.reset(wipe=lambda: False) == 1 and pc.rec.state() == "ok" and pc.alerts == []


def test_the_web_side_knows_nothing_about_the_questions():
    d = ROOT / "src" / "syncnote" / "admin_server"
    for f in ("web.py", "channel.py", "core.py", "report.py"):
        assert "recovery" not in (d / f).read_text(encoding="utf-8")


# -- 평소의 admin_unlock.bat ---------------------------------------------------------
class Server(PC):
    """떠 있는 본체와 진짜 콘솔 통로."""

    def __init__(self, tmp_path, **kw):
        super().__init__(tmp_path, **kw)
        self.gk = Gatekeeper(now=lambda: self.t)
        self.core = core.Core(label="srv", gatekeeper=self.gk, alarm=self.alarm, control=self.c, audit=self.audit,
                              device_check=lambda ip, f: checks.DeviceResult(True, ip, name="phone"),
                              student_check=lambda i, p: (i, p) == (SID, PW))
        self.con = console.Console(self.core.console, tmp_path)
        self.con.start()

    def fail(self, n, gate="student", ip="100.64.0.2"):
        for _ in range(n):
            self.gk.fail(ip, gate)

    def run(self, pick="1", code=None, pw=PW):
        def ask(q):
            return pick if "번호(" in q else SID if "학번" in q else self.code() if code is None else code
        return unlock.Unlocker(self.dir, "o", "r", self.dir, ask=ask, hidden=lambda q: pw, say=self.says.append,
                               secret=lambda: self.key, pepper=lambda: "", now=lambda: self.t,
                               notify=lambda k, t: self.alerts.append(k)).maintain()


@pytest.fixture
def srv(tmp_path):
    made = []

    def make(**kw):
        made.append(Server(tmp_path, **kw))
        return made[-1]
    yield make
    for s in made:
        s.con.close()


def test_counters_and_waits_are_cleared_with_one_app_code(srv):
    s = srv()
    s.fail(MAX_FAILS)
    s.fail(MAX_FAILS, "totp", "*")
    s.fail(20, "pc", "100.64.0.9")
    s.alarm.note("fail")
    assert all(s.gk.locked(ip, g) for ip, g in (("100.64.0.2", "student"), ("*", "totp"), ("100.64.0.7", "pc")))
    assert s.run() == 0, s.text
    assert s.gk.limits() == [] and s.alarm.seen("fail") == 0 and s.gk.locked("100.64.0.7", "pc") == 0
    assert "학번 · 100.64.0.2 · 5번 틀림 · 5분" in s.text or "학번 · 100.64.0.2 · 5번 틀림 · 6분" in s.text
    assert "Windows 가 계정을" in s.text
    assert s.audit.recent(1)[0]["event"] == "제한 초기화"
    s.says.clear()
    assert s.run() == 0 and "되돌릴 것이 없습니다" in s.text


def test_without_an_app_counters_take_the_student_password_but_an_alarm_does_not(srv):
    s = srv(key="", questions=False)
    s.fail(2)
    s.alarm.ring("x")
    assert s.run(pw="no") == 1 and s.gk.limits()
    assert s.run(pick="1,2") == 1 and s.alarm.on and s.gk.limits()
    assert s.run() == 0 and s.alarm.on
    assert limits.todo(limits.view(s.alarm, s.gk)) == ["alarm"]


def test_alarm_and_blocked_devices_are_picked_separately(srv):
    s = srv()
    s.fail(1)
    s.alarm.ring("x")
    s.alarm.block("100.64.0.3", "laptop")
    assert s.run(pick="") == 0 and s.run(pick="9") == 1 and s.run(pick="1,x") == 1
    assert s.alarm.on and s.gk.limits()
    assert s.run(pick="２, 3") == 0
    assert not s.alarm.on and s.alarm.public()["blocked"] == [] and s.gk.limits()


def test_this_window_cannot_reset_its_own_misses(srv):
    s = srv()
    s.fail(1)
    for _ in range(local.MAX_TRIES):
        assert s.run(code="000000") == 1
    assert s.run() == 1 and "막혀 있습니다" in s.text and s.gk.limits(skip=limits.CONSOLE)
    (s.dir / "admin_server" / "unlock_tries.json").unlink()            # 파일을 지워도 본체가 따로 셈
    s.says.clear()
    assert s.run() == 1 and "막혀 있습니다" in s.text
    s.gk.reset_fails(keep=limits.CONSOLE)
    assert s.gk.locked(*limits.CONSOLE)


def test_the_core_checks_for_itself(srv):
    s = srv()
    s.fail(1)
    talk = lambda **r: console.ask(s.dir, {"op": "maintain", **r})  # noqa: E731
    assert not talk(what=["fails"])["ok"] and not talk(what=["rm"], code=s.code())["ok"]
    assert not talk(what="fails", code=s.code())["ok"] and not talk(what=[["fails"]], code=s.code())["ok"]
    s.c.engage("x")
    assert not talk(what=["fails"], code=s.code())["ok"] and s.gk.limits()


def test_with_the_server_off_only_the_alarm_and_blocks_remain(tmp_path):
    pc = PC(tmp_path)
    pc.alarm.ring("x")

    def run(code):
        return unlock.Unlocker(tmp_path, "o", "r", tmp_path, ask=lambda q: "1" if "번호(" in q else code,
                               say=pc.says.append, secret=lambda: KEY, pepper=lambda: "", now=lambda: pc.t).maintain()
    assert run("000000") == 1 and pc.alarm.on
    assert run(pc.code()) == 0 and not pc.alarm.on and "꺼져 있습니다" in pc.text


def test_new_app_flag_is_only_for_a_locked_server(tmp_path):
    says = []
    u = unlock.Unlocker(tmp_path, "o", "r", tmp_path, ask=lambda q: pytest.fail(q), say=says.append, secret=lambda: KEY,
                        pepper=lambda: "", talk=lambda r: pytest.fail("묻지 않음"), now=time.time)
    assert u.run(new_app=True) == 1 and "admin_totp_reset.bat" in says[-1]


def test_bat_takes_no_secret():
    t = (ROOT / "scripts" / "admin_totp_reset.bat").read_bytes().decode("ascii")
    assert '"%PY%" -m syncnote admin-totp-reset\r\n' in t and "exit /b %SN_TOTP_RC%" in t


# -- 자격 증명 관리자에서 직접 지워졌을 때 -------------------------------------------------
def _sweeper(pc, *, times=1, user="me", down=False):
    def probe(slot):
        return None if down else bool({"admin_totp": pc.key, "admin_recovery": pc.pepper}[slot])
    pc.rang = getattr(pc, "rang", [])
    return leftover.Sweeper(pc.dir, pc.alarm, pc.rec, pc.c, pc.audit, times=times, probe=probe, user=lambda: user,
                            ring=lambda w: (pc.rang.append(w), pc.alarm.ring(w)), tell=pc.alerts.append)


@pytest.mark.parametrize("both", [True, False])
def test_an_erased_app_takes_its_leftovers_with_it(tmp_path, both):
    pc = PC(tmp_path)
    assert _sweeper(pc).run() == "" and leftover.mark_path(tmp_path).exists()       # 멀쩡하면 계정만 적음
    assert pc.alarm.verify(pc.code())
    pc.rec.tries.miss()
    pc.c.raise_flag("unlock.request", "x")
    pc.key = ""
    if both:
        pc.pepper = ""
    assert "치웠습니다" in _sweeper(pc).run()
    assert pc.pepper == "" and pc.rec.state() == "none" and not pc.c.has("unlock.request")
    left = {p.name for p in (tmp_path / "admin_server").iterdir()}
    assert not left & {"recovery.json", "recovery_tries.json", "registered.json"} and "audit.jsonl" in left
    assert pc.alarm.on and pc.rang == [leftover.APP_GONE] and pc.c.has("revoke_sessions")
    assert pc.audit.chain.verify().ok and pc.audit.recent(1)[0]["event"] == "자격 증명 지워짐"
    assert _sweeper(pc).run() == "" and len(pc.rang) == 1                          # 한 번만


def test_only_the_question_value_erased_keeps_the_app(tmp_path):
    pc = PC(tmp_path)
    _sweeper(pc).run()
    pc.pepper = ""
    assert _sweeper(pc).run() and pc.key == KEY and pc.rec.state() == "none"
    assert not pc.alarm.on and len(pc.alerts) == 1 and leftover.mark_path(tmp_path).exists()


def test_unreadable_store_or_another_account_is_not_erased(tmp_path):
    pc = PC(tmp_path)
    _sweeper(pc).run()
    pc.key = ""
    assert _sweeper(pc, down=True).run() == "" and _sweeper(pc, user="other").run() == ""
    assert pc.rec.path.exists() and pc.pepper and not pc.alarm.on


def test_a_store_error_is_unknown_not_missing(monkeypatch):
    class Ring:
        def get_password(self, s, k):
            raise OSError("잠김")
    monkeypatch.delenv("SYNCNOTE_ADMIN_TOTP", raising=False)
    monkeypatch.setattr(store, "_keyring", Ring)
    assert store.probe("admin_totp") is None and not store.get("admin_totp", required=False)
    Ring.get_password = lambda self, s, k: None
    assert store.probe("admin_totp") is False
    monkeypatch.setenv("SYNCNOTE_ADMIN_TOTP", "x")
    assert store.probe("admin_totp") is True


def test_the_server_waits_for_two_looks_and_leaves_a_registration_in_progress(tmp_path):
    pc = PC(tmp_path)
    s = _sweeper(pc, times=2)
    s.run()
    pc.key = ""
    assert s.run() == ""
    pc.key = KEY                                                                    # 잠깐 안 보였을 뿐
    assert s.run() == "" and pc.rec.path.exists()
    pc.key = ""
    assert s.run() == "" and s.run() != "" and pc.rang

    new = PC(tmp_path / "b", key="")                                               # 질문은 저장했고 앱은 아직
    s = _sweeper(new, times=2)
    assert not any(s.run() for _ in range(4)) and new.rec.state() == "ok"
    assert _sweeper(new).run() and not new.alarm.on                                 # 창에서 다시 시작하면 치우되 경보는 아님


def test_a_lock_and_its_evidence_survive(tmp_path):
    pc = PC(tmp_path)
    _sweeper(pc).run()
    pc.c.engage("web_tampered")
    pc.key = pc.pepper = ""
    assert _sweeper(pc).run() and pc.c.active()["reason"] == "web_tampered"


def test_the_reset_script_does_not_look_like_a_secret_deletion(tmp_path):
    pc = PC(tmp_path)
    running = _sweeper(pc, times=2)
    running.run()

    def wipe():
        running.run()                                                               # 지우는 도중에 본체가 봄
        pc.key = ""
        running.run()
        return True
    assert pc.reset(wipe=wipe) == 0
    assert not any(running.run() for _ in range(3)) and pc.rang == [] and not pc.alarm.on


def test_the_watcher_keeps_running_when_a_side_job_fails(tmp_path):
    pc, ran = PC(tmp_path), []
    f = tmp_path / "web.py"
    f.write_text("v1", encoding="utf-8")
    w = guard.Watcher(control=pc.c, gatekeeper=Gatekeeper(), audit=pc.audit, now=lambda: pc.t, lockdown=lambda r, d: None,
                      integrity=guard.Integrity(tmp_path, installed=f, repo=f), secret=lambda: KEY)
    w.every(60, lambda: (ran.append(pc.t), 1 / 0))
    w.tick()
    w.tick()
    pc.t += 60
    w.tick()
    assert len(ran) == 2
