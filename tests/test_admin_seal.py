"""활동 기록의 봉인 사슬(seal) · GitHub 앵커(anchor) · 서버 PC 점검(audit_check)."""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import random
import time
from pathlib import Path

import pytest

from syncnote.admin_server import audit_check, seal, totp
from syncnote.admin_server.alarm import Alarm, path_of
from syncnote.admin_server.anchor import ANCHOR_SEC, Anchors, Keeper, Unreachable, branch_of
from syncnote.admin_server.audit import Audit

ROOT = Path(__file__).resolve().parents[1]
KEY = "JBSWY3DPEHPK3PXP"


def _log(tmp_path, n=5) -> Audit:
    a = Audit(tmp_path / "admin_server" / "audit.jsonl")
    for i in range(n):
        a.add("접속", device=f"폰{i}", ip="100.64.0.2")
    return a


def _codes(a: Audit, *want) -> set[str]:
    return {p["code"] for p in a.chain.verify(want).problems}


def _lines(a: Audit) -> list[bytes]:
    return a.path.read_bytes().splitlines(keepends=True)


def _forge(entries: list[dict], start_prev: str = seal.ZERO) -> bytes:
    """침입자가 지문까지 다시 계산해 만든 사슬."""
    out, prev = b"", start_prev
    for e in entries:
        e = {**e, "prev": prev}
        e["digest"] = prev = seal.digest_of(e)
        out += seal.canonical(e) + b"\n"
    return out


# -- 정규형 --------------------------------------------------------------------
def test_norm_text_is_idempotent_and_every_entry_survives_its_own_check():
    rnd = random.Random(7)
    pool = "가각ㄱa\u1100\u1161\u0301e\n\r\t\x00\x7f\u2028\ud800 \u3000\"\\😀"
    for _ in range(3000):
        s = "".join(rnd.choice(pool) for _ in range(rnd.randint(0, 12))) * rnd.choice((1, 1, 90))
        assert seal.norm_text(seal.norm_text(s)) == seal.norm_text(s)
        e = seal.make(1, seal.ZERO, {"at": 1.9, "event": s, "detail": s})
        raw = seal.canonical(e)
        assert b"\n" not in raw and len(raw) <= seal.MAX_LINE and seal.parse(raw) == e


@pytest.mark.parametrize("change, code", [
    (lambda b: b.replace(b'"ok":true', b'"ok":false'), "digest"),
    (lambda b: b.replace(b'"ok":true', b'"ok":1'), "not_canonical"),
    (lambda b: b[:-1] + b',"note":"x"}', "not_canonical"),                          # 봉인 밖의 필드
    (lambda b: b.replace(b'"ok":true', b'"ok":false,"ok":true'), "not_canonical"),  # 겹친 키
    (lambda b: b.replace(b'"seq":1', b'"seq":1.0'), "not_canonical"),
    (lambda b: b.replace(b'"seq":1', b'"seq":true'), "not_canonical"),
    (lambda b: b + b" ", "not_canonical"),
    (lambda b: b"[1]", "malformed"), (lambda b: b"\xff", "malformed"), (lambda b: b"[" * 9000, "malformed"),
])
def test_only_one_byte_form_is_accepted(change, code):
    raw = change(seal.canonical(seal.make(1, seal.ZERO, {"at": 1, "event": "접속"})))
    with pytest.raises(seal.BadLine) as e:
        seal.parse(raw)
    assert e.value.code == code


# -- 사슬 ----------------------------------------------------------------------
def test_chain_starts_with_a_random_line_and_verifies(tmp_path):
    a = _log(tmp_path)
    r = a.chain.verify()
    assert r.ok and r.count == r.seq == 6 and not r.notes
    assert seal.parse(_lines(a)[0][:-1])["event"] == seal.START
    assert r.genesis != _log(tmp_path / "other").chain.verify().genesis
    assert Audit(a.path).recent(1)[0]["device"] == "폰4"


def test_every_kind_of_edit_is_found(tmp_path):
    a = _log(tmp_path)
    good, L = a.path.read_bytes(), _lines(a)

    def after(data: bytes) -> set[str]:
        a.path.write_bytes(data)
        return _codes(a)

    assert after(good) == set()
    assert after(good.replace("폰2".encode(), "폰9".encode())) == {"digest"}
    assert after(b"".join(L[:2] + L[3:])) == {"gap"}                                 # 가운데 삭제
    assert after(b"".join(L[1:])) == {"first"}                                       # 앞부분 삭제
    assert after(b"".join(L[:-1])) == {"cut"}                                        # 끝 삭제
    assert "order" in after(b"".join([L[0], L[2], L[1], *L[3:]]))                    # 순서 바꿈
    assert "order" in after(b"".join([*L[:3], L[2], *L[3:]]))                        # 되풀이
    assert after(b"") == {"empty"}
    es = [json.loads(x) for x in L]
    assert after(_forge(es[:2] + es[3:])) == {"gap", "head"}                             # 다시 이었지만 번호가 빔
    renum = [{**e, "seq": i + 1} for i, e in enumerate(es[:2] + es[3:])]
    assert after(_forge(renum)) == {"cut"}                                           # 번호까지 고침 → 머리
    es[3]["device"] = "다른 폰"
    assert after(_forge(es)) == {"head"}                                             # 전부 다시 만듦 → 머리
    a.chain.head_path.unlink()
    assert after(good) == {"head_missing"}


def test_server_never_papers_over_a_break(tmp_path):
    """끝을 지운 뒤 서버가 이어 쓰면 머리가 새로 맞춰짐 — 그래도 흔적이 봉인돼 남아야 함."""
    a = _log(tmp_path)
    a.path.write_bytes(b"".join(_lines(a)[:-2]))
    a.add("접속", device="새 폰")
    a.add("접속", device="새 폰")
    r = a.chain.verify()
    assert {p["code"] for p in r.problems} == {"break"} and r.seq == 7
    a.path.unlink()
    a.add("접속")
    assert "first" in _codes(a) and "break" in _codes(a)


def test_tampered_last_line_then_append(tmp_path):
    a = _log(tmp_path)
    a.path.write_bytes(a.path.read_bytes().replace("폰4".encode(), "폰5".encode()))
    a.add("접속")
    assert {"digest", "break"} <= _codes(a)


def test_power_cut_is_repaired_and_noted_not_alarmed(tmp_path):
    a = _log(tmp_path)
    with a.path.open("ab") as f:
        f.write(b'{"at":1,"det')
    assert _codes(a) == {"torn"}
    a.add("접속")
    r = a.chain.verify()
    assert r.ok and len(r.notes) == 1 and r.count == 8                                # 복구 줄 + 새 줄
    head = a.chain.head_path.read_bytes()
    a.add("접속")
    a.chain.head_path.write_bytes(head)                                               # 줄은 썼고 머리는 못 씀
    r = a.chain.verify()
    assert r.ok and "늦음" in r.notes[-1]
    with a.path.open("ab") as f:
        f.write(b"x" * (seal.MAX_LINE * 5))
    a.add("접속")
    assert {"malformed", "break"} <= _codes(a) and a.path.read_bytes().endswith(b"\n")


def test_rotation_keeps_everything_in_one_chain(tmp_path, monkeypatch):
    monkeypatch.setattr(seal, "MAX_BYTES", 2000)
    a = _log(tmp_path, 40)
    segs = a.chain.segments()
    assert len(segs) > 4 and a.chain.verify().ok and a.chain.verify().count == 41
    assert len(Audit(a.path).recent(100)) == 41
    data = segs[1].read_bytes()
    segs[1].unlink()
    assert _codes(a) == {"gap"}
    segs[1].write_bytes(data)
    a.path.replace(a.path.with_name("audit.99999999.jsonl"))   # 넘긴 직후 꺼짐
    a.add("접속")
    assert a.chain.verify().count == 42


def test_old_plain_log_is_kept_and_sealed_by_digest(tmp_path):
    d = tmp_path / "admin_server"
    d.mkdir()
    old = {"at": 1, "event": "예전", "device": "", "ip": "", "ok": True, "detail": ""}
    (d / "audit.old.jsonl").write_text(json.dumps(old) + "\n", encoding="utf-8")
    (d / "audit.jsonl").write_text(json.dumps({**old, "event": "예전2"}) + "\n", encoding="utf-8")
    a = Audit(d / "audit.jsonl")
    assert [x["event"] for x in a.recent()] == ["예전2", "예전"]
    assert a.chain.verify().ok and a.chain.verify().count == 0                        # 점검은 옮기지 않음
    assert (d / "audit.old.jsonl").exists()
    a.add("접속")
    assert a.chain.verify().ok and a.chain.verify().count == 2
    assert [x["event"] for x in Audit(a.path).recent()] == ["접속", seal.START, "예전2", "예전"]
    p = d / "audit.unsealed.1.jsonl"
    p.write_bytes(p.read_bytes().replace(b"1", b"2"))
    assert _codes(a) == {"legacy"}


def _many(path: str, who: str) -> None:
    a = Audit(Path(path))
    for i in range(40):
        a.add("접속", device=who, detail=str(i))
    assert not a._waiting


def test_two_processes_share_one_chain(tmp_path):
    """본체와 admin-unlock 은 다른 프로세스."""
    p = tmp_path / "admin_server" / "audit.jsonl"
    ctx = multiprocessing.get_context("spawn")
    ps = [ctx.Process(target=_many, args=(str(p), w)) for w in "abc"]
    [x.start() for x in ps]
    [x.join(60) for x in ps]
    assert all(x.exitcode == 0 for x in ps)
    r = Audit(p).chain.verify()
    assert r.ok and r.count == 121


def test_write_failure_never_reaches_the_server_and_is_caught_up(tmp_path, monkeypatch):
    a = _log(tmp_path)
    monkeypatch.setattr(a.chain, "append", lambda _i: (_ for _ in ()).throw(OSError("꽉 참")))
    a.add("하나")
    a.add("둘")
    monkeypatch.undo()
    a.add("셋")
    assert a.chain.verify().ok and a.chain.verify().count == 9
    assert [x["event"] for x in Audit(a.path).recent(3)] == ["셋", "둘", "하나"]


def test_attempt_without_outcome_is_listed(tmp_path):
    a = _log(tmp_path)
    a.add("승인된 작업", detail="시도 · 로그인", ref="aa")
    a.add("로그인", detail="완료", ref="aa")
    a.add("승인된 작업", detail="시도 · 업로드", ref="bb")
    r = a.chain.verify()
    assert r.ok and [o["detail"] for o in r.open] == ["시도 · 업로드"]


# -- 앵커 ----------------------------------------------------------------------
class Git:
    """GitHub 의 git API 흉내. 부모가 지금 끝이 아니면 거절."""

    def __init__(self):
        self.commits, self.refs, self.down, self.private = {}, {}, False, False

    def _up(self):
        if self.down:
            raise RuntimeError("연결 안 됨")

    def get_json(self, path):
        self._up()
        if "/git/ref/heads/" in path:
            sha = self.refs.get("refs/heads/" + path.split("/git/ref/heads/")[1])
            return {"object": {"sha": sha}} if sha else None
        if "/git/commits/" in path:
            return self.commits.get(path.rsplit("/", 1)[1])
        return None if self.private else {"id": 1}

    def post(self, path, body):
        self._up()
        if path.endswith("/git/trees"):
            return {"sha": "t" * 40}
        if path.endswith("/git/commits"):
            sha = hashlib.sha1(json.dumps([body, len(self.commits)]).encode()).hexdigest()
            self.commits[sha] = {"message": body["message"], "parents": body["parents"]}
            return {"sha": sha}
        assert path.endswith("/git/refs") and body["ref"] not in self.refs
        self.refs[body["ref"]] = body["sha"]
        return {}

    def patch(self, path, body):
        self._up()
        ref = "refs/heads/" + path.split("/git/refs/heads/")[1]
        assert body["force"] is False
        if self.commits[body["sha"]]["parents"] != [self.refs[ref]]:
            raise RuntimeError("422 not a fast forward")
        self.refs[ref] = body["sha"]
        return {}


@pytest.fixture
def kept(tmp_path):
    a, git, clock, broke = _log(tmp_path), Git(), [time.time()], []
    k = Keeper(a, Anchors("o", "r", transport=lambda: git), on_break=broke.append, now=lambda: clock[0])
    k.round()
    assert len(git.commits) == 1 and not broke
    return a, git, k, clock, broke


def test_anchors_form_a_parent_chain_and_say_nothing_private(kept):
    a, git, k, clock, broke = kept
    a.add("잠금", device="성빈의 폰", ip="100.64.0.9", detail="user_lock")
    k.round()
    assert len(git.commits) == 1                                                     # 6시간이 안 됨
    clock[0] += ANCHOR_SEC
    k.round()
    assert len(git.commits) == 2 and [len(c["parents"]) for c in git.commits.values()] == [0, 1]
    clock[0] += ANCHOR_SEC
    k.round()
    assert len(git.commits) == 2                                                     # 새 기록이 없으면 쓰지 않음
    text = json.dumps(list(git.commits.values()), ensure_ascii=False)
    assert not any(w in text for w in ("폰", "100.64", "user_lock", "잠금")) and not broke
    s = a.public()
    assert s["state"] == "ok" and s["anchored_seq"] == 7 and "digest" not in json.dumps(s)
    assert list(git.refs) == ["refs/heads/" + branch_of()]


def test_rebuilt_chain_is_caught_only_by_the_anchor(kept):
    a, git, k, clock, broke = kept
    es = [json.loads(x) for x in _lines(a)]
    es[3]["device"] = "없던 폰"
    data = _forge(es)
    a.path.write_bytes(data)
    last = json.loads(data.splitlines()[-1])
    a.chain._write_head(last["seq"], last["digest"])
    assert a.chain.verify().ok                                                       # PC 안에서는 알 수 없음
    clock[0] += ANCHOR_SEC
    k.round()
    assert len(broke) == 1 and "앵커한 뒤" in broke[0] and len(git.commits) == 1       # 덮어쓰지 않음
    git.down = True
    k.round()
    assert a.public()["state"] == "broken" and len(broke) == 1                       # 못 물어봤다고 풀리지 않음


@pytest.mark.parametrize("wipe, code", [("dir", "anchor_other"), ("branch", "anchor_gone"), ("back", "anchor_back"),
                                        ("text", "anchor_bad")])
def test_wiped_log_or_changed_branch_is_found(kept, wipe, code):
    a, git, k, clock, broke = kept
    ref = "refs/heads/" + branch_of()
    if wipe == "dir":
        for p in a.chain.dir.iterdir():
            p.unlink()
    elif wipe == "branch":
        git.refs.clear()
    elif wipe == "back":
        first = git.refs[ref]
        a.add("접속")
        clock[0] += ANCHOR_SEC
        k.round()
        git.refs[ref] = first
    else:
        git.commits[git.refs[ref]]["message"] += "x"
    a.add("접속")
    n = len(git.commits)
    r, _ = Keeper(a, k.anchors, now=k.now).check()
    assert code in {p["code"] for p in r.problems} and len(git.commits) == n


def test_unreachable_github_is_not_tampering(kept):
    a, git, k, clock, broke = kept
    a.add("접속")
    for change in ({"down": True}, {"down": False, "private": True, "refs": {}}):
        vars(git).update(change)
        clock[0] += ANCHOR_SEC
        k.round()
        assert not broke and a.public()["state"] == "ok" and len(git.commits) == 1
    with pytest.raises(Unreachable):
        Anchors("", "").latest()


def test_racing_writer_is_refused(kept):
    a, git, k, clock, _ = kept
    old = k.anchors.latest()[0]
    a.add("접속")
    clock[0] += ANCHOR_SEC
    k.round()
    with pytest.raises(Unreachable):
        k.anchors.write({"x": 1}, old)


# -- 서버 PC 점검 · 새 사슬 ----------------------------------------------------------
def _cli(tmp_path, git, *, codes=(), **kw):
    says, codes = [], list(codes)
    rc = audit_check.run(tmp_path, "o", "r", anchors=Anchors("o", "r", transport=lambda: git), say=says.append,
                         ask=lambda _q: codes.pop(0), **{"secret": lambda: KEY, "tty": lambda: True, **kw})
    return rc, "\n".join(says)


def test_check_reads_only_and_new_chain_needs_the_app(kept, tmp_path):
    a, git, k, clock, _ = kept
    before = {p.name: p.read_bytes() for p in a.chain.dir.iterdir()}
    rc, out = _cli(tmp_path, git)
    assert rc == 0 and "이어져" in out and len(git.commits) == 1
    assert {p.name: p.read_bytes() for p in a.chain.dir.iterdir()} == before
    assert _cli(tmp_path, git, new_chain=True)[0] == 0 and len(a.chain.segments()) == 1   # 멀쩡하면 시작하지 않음

    a.path.write_bytes(b"".join(_lines(a)[:-1]))
    broken = a.path.read_bytes()
    assert _cli(tmp_path, git)[0] == 1
    for kw in ({"codes": ["000000"]}, {"secret": lambda: ""}, {"tty": lambda: False}):
        assert _cli(tmp_path, git, new_chain=True, **kw)[0] == 1 and a.path.read_bytes() == broken
    git.down = True
    assert _cli(tmp_path, git, new_chain=True)[0] == 1 and a.path.read_bytes() == broken
    git.down = False

    code = totp.code_at(KEY, int(time.time()) // 30)
    rc, out = _cli(tmp_path, git, new_chain=True, codes=[code])
    assert rc == 0, out
    kept_dir = next(a.chain.dir.glob("audit-kept-*"))
    assert (kept_dir / "audit.jsonl").read_bytes() == broken
    last = git.commits[git.refs["refs/heads/" + branch_of()]]
    assert len(last["parents"]) == 1 and json.loads(last["message"])["n"] == 2         # 예전 앵커 위에 이어짐
    assert _cli(tmp_path, git)[0] == 0
    k.round(now_please=True)
    assert a.public()["state"] == "ok"
    assert not Alarm(path_of(tmp_path), secret=lambda: KEY).verify(code)              # 쓴 코드


def test_offline_check_says_what_it_cannot_know(kept, tmp_path):
    rc, out = _cli(tmp_path, kept[1], offline=True)
    assert rc == 0 and "알 수 없습니다" in out


def test_bat_runs_the_check():
    t = (ROOT / "scripts" / "admin_audit.bat").read_bytes().decode("ascii")
    assert '"%PY%" -m syncnote admin-audit %*' in t and "exit /b %SN_AUDIT_RC%" in t
    assert t.count("\r\n") == t.count("\n")
