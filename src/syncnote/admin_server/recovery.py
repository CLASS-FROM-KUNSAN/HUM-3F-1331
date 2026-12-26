"""보안 질문 — 인증 앱을 잃어버렸을 때 서버 PC 에서 등록을 지우는 데만 씀(totp_reset.py · admin_unlock.bat --new-app).

- 인증 앱을 등록하려면 질문을 5개 이상 먼저 정해야 합니다(enroll.register). 지울 때는 **모두** 맞아야 합니다.
- 답은 저장하지 않습니다. 키링의 무작위 값(pepper)으로 HMAC 한 뒤 질문마다 다른 salt 로 scrypt 한 것만 남깁니다.
  파일(recovery.json)만 새면 답을 대입해 볼 수 없고, 파일을 자기 질문으로 바꿔치기하면 mac 이 틀립니다.
- 웹·GitHub 로는 보내지 않고, 웹에서 물어보는 길도 없습니다.
- 한계: 질문의 답은 가까운 사람이 알거나 찾아낼 수 있어 비밀번호보다 약합니다. 그래서 서버 PC 에서만, 3번 틀리면
  1시간(다음부터 두 배) 막고, 쓰이면 소유자에게 GitHub 로 알립니다.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import secrets
import socket
import unicodedata
from collections.abc import Callable
from pathlib import Path

from . import seal
from .local import Tries
from .questions import THEMES, Book, draw

LEAST, MOST = 5, 10
SHOW = 10                              # 검은 창에서 한 번에 보여 주는 질문 수
MAX_MISS, WAIT = 3, 3600
_N, _R, _P = 2 ** 15, 8, 1
# 창으로 묻기(recovery_window). cli 가 켬. None 이면 검은 창에서만(시험·화면 없는 PC)
WINDOW = None


def norm_answer(text: str) -> str:
    """띄어쓰기·문장부호·대소문자·전각을 무시하고 글자와 숫자만. '군산 초등학교.' = '군산초등학교'."""
    t = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())
    return "".join(c for c in t if unicodedata.category(c)[0] in "LNM")


def norm_question(text: str) -> str:
    return " ".join(seal.norm_text(text).split())[:120]


def why_bad_question(q: str) -> str:
    return "" if len(norm_answer(q)) >= 4 else "질문을 고르거나 문장으로 쓰세요."


def why_same_question(q: str, others: list[str]) -> str:
    return "이미 고른 질문입니다." if norm_answer(q) in {norm_answer(o) for o in others} else ""


def why_other_theme(q: str, theme: str, book: Book) -> str:
    """질문 하나는 주제 하나에만. 다른 주제의 질문을 이 주제로 넣지 못하게."""
    if theme not in THEMES:
        return "주제를 고르세요."
    real = book.theme_of(q)
    return f"이 질문은 '{real}' 주제에 있습니다." if real and real != theme else ""


def why_same_theme(theme: str, others: list[str]) -> str:
    """한 사람이 한 주제의 답을 다 알아도 질문 하나만 맞히게."""
    return f"'{theme}' 주제는 이미 골랐습니다. 주제마다 질문 하나만 고를 수 있습니다." if theme in others else ""


def why_weak(question: str, answer: str, others: list[str], *, known: tuple[str, ...] = ()) -> str:
    """쓸 수 없는 답이면 이유. answer·others 는 정규화한 값."""
    weight = sum(2 if ord(c) > 0x2E7F else 1 for c in answer)          # 한글 2자 = 영문 4자
    if weight < 4:
        return "답이 너무 짧습니다(한글 2자 또는 영문·숫자 4자 이상)."
    if len(set(answer)) < 2:
        return "같은 글자만으로는 안 됩니다."
    if answer in norm_answer(question):
        return "질문에 답이 들어 있습니다."
    if answer in others:
        return "다른 질문과 답이 같습니다."
    if answer in {norm_answer(k) for k in known if k}:
        return "학번·사용자명·PC 이름은 쓸 수 없습니다."
    return ""


def _pepper() -> str:
    from .. import secrets as store
    return store.get("admin_recovery", required=False) or ""


def _save_pepper(v: str) -> None:
    from .. import secrets as store
    if v:
        store.put("admin_recovery", v)
    else:
        store.remove("admin_recovery")


Pick = tuple[str, str, str]                            # (질문, 답, 주제)


class Recovery:
    def __init__(self, state: Path, *, pepper: Callable[[], str] = _pepper,
                 save_pepper: Callable[[str], None] = _save_pepper, now: Callable[[], float]) -> None:
        d = Path(state) / "admin_server"
        self.book = Book(d)
        self.path, self.pepper, self.save_pepper = d / "recovery.json", pepper, save_pepper
        self.tries = Tries(d / "recovery_tries.json", now, most=MAX_MISS, wait=WAIT, grow=True)

    def _mac(self, pepper: str, items: list) -> str:
        return hmac.new(pepper.encode(), b"sync-note/recovery/v1\0" + seal.canonical({"items": items}),
                        hashlib.sha256).hexdigest()

    def _hash(self, pepper: str, salt: str, answer: str) -> str:
        pre = hmac.new(pepper.encode(), b"answer\0" + norm_answer(answer).encode(), hashlib.sha256).digest()
        return hashlib.scrypt(pre, salt=bytes.fromhex(salt), n=_N, r=_R, p=_P, maxmem=64 * 1024 * 1024).hex()

    def _items(self) -> list[dict] | None:
        """저장된 질문. 없으면 [], 바뀌었거나 읽을 수 없으면 None."""
        pepper = self.pepper()
        try:
            d = json.loads(self.path.read_text(encoding="utf-8"))
            items, mac = d["items"], d["mac"]
            good = (bool(pepper) and isinstance(items, list) and LEAST <= len(items) <= MOST
                    and all(set(i) - {"theme"} == {"q", "salt", "hash"} and all(isinstance(v, str) for v in i.values()) for i in items)
                    and hmac.compare_digest(str(mac).encode(), self._mac(pepper, items).encode()))
            return items if good else None
        except FileNotFoundError:
            return None if pepper else []
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def state(self) -> str:
        """ok · none(정한 적 없음) · broken(파일이나 키링 한쪽이 없거나 바뀜)."""
        items = self._items()
        return "broken" if items is None else "ok" if items else "none"

    def questions(self) -> list[str]:
        return [i["q"] for i in self._items() or []]

    def apart(self) -> bool:
        """질문마다 주제가 다른지. 주제 규칙이 생기기 전에 정한 질문은 지금 목록에서 주제를 찾아봄."""
        themes = [i.get("theme") or self.book.theme_of(i["q"]) for i in self._items() or []]
        return bool(themes) and all(themes) and len(set(themes)) == len(themes)

    def save(self, picks: list[Pick]) -> None:
        """[(질문, 답, 주제)]. 창과 검은 창이 먼저 막지만, 규칙은 여기서 한 번 더 지킴."""
        if not LEAST <= len(picks) <= MOST:
            raise ValueError("보안 질문 수")
        seen: list[str] = []
        for q, _, theme in picks:
            why = why_other_theme(q, theme, self.book) or why_same_theme(theme, seen)
            if why:
                raise ValueError(why)
            seen.append(theme)
        pepper = secrets.token_hex(32)
        items = []
        for q, a, theme in picks:
            salt = secrets.token_hex(16)
            items.append({"q": q, "theme": theme, "salt": salt, "hash": self._hash(pepper, salt, a)})
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".new")
        tmp.write_text(json.dumps({"items": items, "mac": self._mac(pepper, items)}, ensure_ascii=False), encoding="utf-8")
        self.save_pepper(pepper)
        tmp.replace(self.path)
        self.tries.reset()

    def check(self, answers: list[str]) -> bool:
        """모두 맞아야 True. 하나가 틀려도 끝까지 계산하고, 어느 것이 틀렸는지는 알려 주지 않음."""
        items, pepper = self._items(), self.pepper()
        if not items or len(answers) != len(items):
            return False
        ok = True
        for i, a in zip(items, answers, strict=True):
            ok &= hmac.compare_digest(self._hash(pepper, i["salt"], a), i["hash"])
        return ok

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)
        self.save_pepper("")
        self.tries.reset()


# -- 창에서 묻기 ----------------------------------------------------------------
def use_window() -> None:
    """질문을 창(펼침 목록)으로 묻게 함. 열 수 없으면 검은 창으로."""
    global WINDOW
    from . import recovery_window
    WINDOW = recovery_window


def _in_window(what: str, *args, say: Callable[[str], None]):
    """(창에서 했는지, 결과). 사람이 창을 닫으면 KeyboardInterrupt(그만둠)."""
    if WINDOW is None:
        return False, None
    say("새로 뜬 창에서 계속하세요.")
    try:
        got = getattr(WINDOW, what)(*args)
    except Exception as exc:  # noqa: BLE001 — 창이 안 되면 검은 창에서라도(답은 예외에 없음)
        say(f"창을 열지 못해 여기서 묻습니다({type(exc).__name__}).")
        return False, None
    if got is None:
        raise KeyboardInterrupt
    return True, got


def choose(*, ask: Callable[[str], str], hidden: Callable[[str], str], say: Callable[[str], None],
           known: tuple[str, ...] = (), book: Book) -> list[Pick]:
    """질문 5개 이상을 정하게 함. 그만두는 길은 창 닫기·Ctrl+C 뿐(그러면 인증 앱도 등록되지 않음)."""
    known = (*known, getpass.getuser(), socket.gethostname())
    done, got = _in_window("choose", book, known, say=say)
    if done:
        return got
    say(f"\n폰을 잃어버렸을 때를 위해 보안 질문을 {LEAST}개 이상 정합니다. 정하지 않으면 인증 앱을 등록할 수 없습니다."
        "\n질문마다 주제가 달라야 합니다. 한 사람이 한 주제의 답을 다 알아도 하나만 맞히게 하기 위해서입니다."
        "\n나만 아는 것으로 고르세요. 학교·생일·고향처럼 다른 사람이 찾을 수 있는 답은 피하세요."
        "\n띄어쓰기와 문장부호는 나중에 달라도 됩니다. 답은 화면에 보이지 않고, 저장도 알아볼 수 없게 합니다.")
    shown: list[tuple[str, str]] = []                  # (질문, 주제) — 주제마다 하나
    pairs: list[Pick] = []
    while len(pairs) < MOST:
        left = [t for t in THEMES if t not in {p[2] for p in pairs}]
        if len(pairs) >= LEAST and ask(f"{len(pairs)}개를 정했습니다. 하나 더 정할까요? (Y/N) ").strip().lower() not in ("y", "yes", "ㅛ"):
            break
        if not shown:
            shown = [(draw(1, book.all(t))[0], t) for t in draw(SHOW, left)]
            say("\n" + "\n".join(f"  {n}. [{t}] {q}" for n, (q, t) in enumerate(shown, 1)))
        raw = ask(f"\n질문 {len(pairs) + 1} — 위의 번호나 직접 쓴 질문(다시 뽑으려면 0): ").strip()
        num = int(raw) if raw.isascii() and raw.isdecimal() else -1
        if num == 0:
            shown = []
            continue
        q, theme = shown[num - 1] if 1 <= num <= len(shown) else (norm_question(raw), "")
        why = why_bad_question(q) or why_same_question(q, [p[0] for p in pairs])
        theme = theme or book.theme_of(q)
        if not why and not theme:
            say("\n" + "\n".join(f"  {n}. {t}" for n, t in enumerate(left, 1)))
            n = ask("  이 질문은 어느 주제인가요? 번호: ").strip()
            theme = left[int(n) - 1] if n.isascii() and n.isdecimal() and 1 <= int(n) <= len(left) else ""
        why = why or why_other_theme(q, theme, book) or why_same_theme(theme, [p[2] for p in pairs])
        if why:
            say(why)
            continue
        a = norm_answer(hidden(f"  {q}\n  답(보이지 않음): "))
        weak = why_weak(q, a, [p[1] for p in pairs], known=known)
        if weak:
            say(weak)
            continue
        if norm_answer(hidden("  한 번 더: ")) != a:
            say("두 답이 다릅니다. 이 질문을 다시 정하세요.")
            continue
        book.add(q, theme)                             # 직접 쓴 질문은 다음에도 고를 수 있게
        pairs.append((q, a, theme))
    return pairs


def challenge(rec: Recovery, *, hidden: Callable[[str], str], say: Callable[[str], None]) -> bool:
    """저장된 질문을 모두 물어봄. 막혀 있거나 틀리면 이유를 말하고 False."""
    stop = rec.tries.blocked()
    if stop:
        say(stop)
        return False
    qs = rec.questions()
    done, answers = _in_window("answer", qs, say=say)
    if not done:
        say(f"\n보안 질문 {len(qs)}개에 모두 답하세요. 답은 화면에 보이지 않습니다.")
        answers = [hidden(f"  {n}. {q}\n  답: ") for n, q in enumerate(qs, 1)]
    if rec.check(answers):
        rec.tries.reset()
        return True
    say(rec.tries.missed("보안 질문") + " 어느 답이 틀렸는지는 알려 드리지 않습니다.")
    return False
