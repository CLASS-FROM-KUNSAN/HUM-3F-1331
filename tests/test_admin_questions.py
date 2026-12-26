"""보안 질문 목록(예시 256 + 내가 더한 것)과 고르는 창."""

from __future__ import annotations

import json

import pytest

from syncnote.admin_server import questions as Q
from syncnote.admin_server import recovery as R


def test_there_are_256_different_usable_examples():
    assert len(Q.THEMES) > R.MOST and min(len(v) for v in Q.THEMES.values()) >= 5   # 10개를 다 정해도 주제가 남음
    assert len(Q.EXAMPLES) == 256 == len({R.norm_answer(q) for q in Q.EXAMPLES})
    for q in Q.EXAMPLES:
        assert R.norm_question(q) == q and q.endswith("?") and not R.why_bad_question(q)


def test_drawing_has_no_repeats_and_changes_each_time():
    a, b = Q.draw(10), Q.draw(10)
    assert len(set(a)) == 10 and a != b and set(a) <= set(Q.EXAMPLES)
    assert Q.draw(5, ["가", "나"]) in (["가", "나"], ["나", "가"])


def test_questions_about_people_are_all_in_one_theme():
    """한 사람이 답을 아는 질문이 두 주제에 있으면 주제를 나눈 뜻이 없음."""
    people = "헤어진 사람 · 인간관계"
    for t, qs in Q.THEMES.items():
        if t != people:
            assert not [q for q in qs if any(w in q for w in ("친구 ", "친구가", "친구의", "사람의 별명", "짝꿍", "단짝", "헤어진", "고백"))], t


def test_own_questions_are_kept_listed_first_and_checked(tmp_path):
    b = Q.Book(tmp_path / "x")
    home, food = "집 · 동네", "음식"
    size = len(Q.THEMES[home])
    assert b.own() == [] and len(b.all(home)) == size
    assert b.add("  첫  자취방에서 본\n벌레는? ", home) == "" == b.add("첫 자취방에서 본 벌레는?", home)
    assert b.add("?!", home) and b.add("", home) and b.add(Q.THEMES[food][0], food) == ""
    assert home in b.add("첫 자취방에서 본 벌레는", food) and food in b.add(Q.THEMES[food][0], home)   # 질문 하나는 주제 하나
    assert "주제" in b.add("주제 없는 질문은?", "") and b.theme_of("첫 자취방에서 본 벌레는") == home
    assert Q.Book(tmp_path / "x").own() == ["첫 자취방에서 본 벌레는?"]
    assert b.all(home)[0] == "첫 자취방에서 본 벌레는?" and len(b.all(home)) == size + 1
    assert "첫 자취방에서 본 벌레는?" not in b.all(food)
    for bad in ("{", '{"a":1}', '[1, null, "", "  "]'):
        b.path.write_text(bad, encoding="utf-8")
        assert b.own() == [] and len(b.all(home)) == size
    b.path.write_text(json.dumps([f"직접 쓴 질문 {n}" for n in range(Q.MOST_OWN)]), encoding="utf-8")
    assert "까지" in b.add("하나 더 넣는 질문", home) and len(b.own()) == Q.MOST_OWN
    assert "직접 쓴 질문 0" in b.all(home) and "직접 쓴 질문 0" in b.all(food)      # 예전 파일: 주제가 없으면 어디서나
    assert b.add("직접 쓴 질문 0", home) == "" and "직접 쓴 질문 0" not in b.all(food) and len(b.own()) == Q.MOST_OWN


def test_without_a_window_it_asks_in_the_console(monkeypatch, tmp_path):
    class Broken:
        @staticmethod
        def choose(*a):
            raise RuntimeError("화면 없음")

        @staticmethod
        def answer(qs):
            return None
    monkeypatch.setattr(R, "WINDOW", Broken)
    says = []

    def ask(q):
        raise EOFError
    with pytest.raises(EOFError):
        R.choose(ask=ask, hidden=ask, say=says.append, book=Q.Book(tmp_path))
    assert any("여기서 묻습니다" in s for s in says)
    rec = R.Recovery(tmp_path, pepper=lambda: "", save_pepper=lambda v: None, now=lambda: 0.0)
    with pytest.raises(KeyboardInterrupt):                    # 창을 닫음 = 그만둠. 틀린 횟수에 넣지 않음
        R.challenge(rec, hidden=ask, say=says.append)
    assert not rec.tries.path.exists()


# -- 창 -------------------------------------------------------------------------
@pytest.fixture
def win(monkeypatch):
    pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    from syncnote.admin_server import recovery_window
    return recovery_window


def _on(d, theme):
    """그 주제를 고른 칸(없으면 첫 칸을 그 주제로)."""
    r = next((r for r in d.rows if r.theme.currentText() == theme), d.rows[0])
    r.theme.setCurrentText(theme)
    return r


def test_window_opens_with_five_random_questions_from_five_themes(win, tmp_path):
    d = win.make_choose(Q.Book(tmp_path))
    ts = [r.theme.currentText() for r in d.rows]
    assert len(set(ts)) == 5
    for r, t in zip(d.rows, ts, strict=True):
        assert r.question() in Q.THEMES[t] and r.combo.count() == len(Q.THEMES[t]) and r.combo.isEditable()


def test_a_theme_used_by_another_row_cannot_be_picked(win, tmp_path):
    d = win.make_choose(Q.Book(tmp_path))
    on = lambda r: {r.theme.itemText(i) for i in range(r.theme.count()) if r.theme.model().item(i).isEnabled()}  # noqa: E731
    for r in d.rows:
        assert on(r) == set(Q.THEMES) - {o.theme.currentText() for o in d.rows if o is not r}
    a, b = d.rows[0], d.rows[1]
    old, new = a.theme.currentText(), next(t for t in Q.THEMES if t not in d.themes())
    a.answer.setText("쓰던 답")
    b.answer.setText("남는 답")
    a.theme.setCurrentText(new)
    assert a.question() in Q.THEMES[new] and not a.answer.text() and b.answer.text() == "남는 답"
    assert old in on(b) and new not in on(b)                      # 놓은 주제는 다시 고를 수 있음


def test_adding_to_a_theme_already_in_use_warns_but_is_allowed(win, tmp_path):
    book = Q.Book(tmp_path)
    d = win.make_choose(book)
    assert d.mine_theme.currentText() not in d.themes() and d.warn.isHidden()
    used = d.themes()[2]
    d.mine_theme.setCurrentText(used)
    assert not d.warn.isHidden() and used in d.warn.text() and "3번 칸" in d.warn.text()
    d.mine.setText("이미 쓰는 주제에 넣는 질문은?")
    d.add_btn.click()
    assert book.theme_of("이미 쓰는 주제에 넣는 질문은?") == used and "아직 고른 것은 아님" in d.note.text()
    d.rows[2].theme.setCurrentText(next(t for t in Q.THEMES if t not in d.themes()))
    assert d.warn.isHidden()                                      # 그 칸이 주제를 놓으면 경고도 사라짐
    d.rows[0].theme.setCurrentText(used)
    assert "1번 칸" in d.warn.text() and not d.warn.isHidden()


def test_adding_my_sentence_puts_it_in_its_theme_and_keeps_answers(win, tmp_path):
    book = Q.Book(tmp_path)
    d = win.make_choose(book)
    r = _on(d, "음식")
    before = [x.question() for x in d.rows]
    r.answer.setText("쓰던 답")
    d.mine_theme.setCurrentText("음식")
    d.mine.setText("처음 태워 먹은 냄비의 색은?")
    d.add_btn.click()
    assert r.combo.itemText(0) == "처음 태워 먹은 냄비의 색은?"
    assert all(x.combo.findText("처음 태워 먹은 냄비의 색은?") < 0 for x in d.rows if x is not r)
    assert [x.question() for x in d.rows] == before and r.answer.text() == "쓰던 답" and not d.mine.text()
    d.mine.setText("?")
    d.add_btn.click()
    assert "문장" in d.note.text() and len(book.own()) == 1


def test_saving_checks_every_row_and_keeps_typed_questions(win, tmp_path):
    book = Q.Book(tmp_path)
    d = win.make_choose(book, ("20231234",))
    d.ok.click()
    assert d.pairs is None and all(r.error.text() for r in d.rows)
    for n, r in enumerate(d.rows):
        r.answer.setText(f"나만 아는 답 {n}")
    d.rows[1].set_question(d.rows[0].question())
    d.rows[2].answer.setText("2023 1234")
    d.rows[3].answer.setText("나만아는답0")
    away = next(t for t in Q.THEMES if t not in d.themes())
    d.rows[4].set_question(Q.THEMES[away][0])                     # 다른 주제의 질문을 이 주제인 척 넣기
    d.ok.click()
    assert d.pairs is None and [bool(r.error.text()) for r in d.rows] == [False, True, True, True, True]
    assert away in d.rows[4].error.text()
    d.rows[1].set_question("내가 바로 쓴 질문은?")
    d.rows[2].answer.setText("이제 괜찮은 답")
    d.rows[3].answer.setText("다른 답이야")
    d.rows[4].set_question("이것도 바로 쓴 질문은?")
    d.ok.click()
    assert d.pairs[1][0] == "내가 바로 쓴 질문은?" and d.pairs[0][1] == "나만아는답0"
    assert [p[2] for p in d.pairs] == d.themes() and len(set(d.themes())) == 5
    assert book.own() == ["내가 바로 쓴 질문은?", "이것도 바로 쓴 질문은?"] and book.theme_of(d.pairs[1][0]) == d.pairs[1][2]
    d.rows[1].theme.model().item(d.rows[1].theme.findText(d.themes()[0])).setEnabled(True)
    d.rows[1].theme.setCurrentText(d.themes()[0])                 # 화면에서 막은 것을 지나쳐도 저장에서 걸림
    d.rows[1].answer.setText("또 다른 답")
    d.pairs = None
    d.ok.click()
    assert d.pairs is None and "이미 골랐습니다" in d.rows[1].error.text()


def test_rows_go_from_five_to_ten(win, tmp_path):
    d = win.make_choose(Q.Book(tmp_path))
    for _ in range(8):
        d.more.click()
    assert len(d.rows) == R.MOST and not d.more.isEnabled() and len(set(d.themes())) == R.MOST
    for _ in range(8):
        d.rows[-1].drop.click()
    assert len(d.rows) == R.LEAST
    q, t = d.rows[0].question(), d.rows[0].theme.currentText()
    d.rows[0].again.click()
    assert d.rows[0].question() != q and d.rows[0].question() in Q.THEMES[t]


def test_answers_are_hidden_unless_being_typed_and_accept_korean_input(win, tmp_path):
    """비밀번호 칸이면 한글 입력기가 꺼짐 — 쓰는 동안은 보통 칸이어야 함."""
    from PySide6.QtCore import QEvent, Qt
    from PySide6.QtGui import QFocusEvent
    from PySide6.QtWidgets import QApplication, QLineEdit
    a = win.make_choose(Q.Book(tmp_path)).rows[0].answer
    assert a.echoMode() == QLineEdit.EchoMode.Password
    QApplication.sendEvent(a, QFocusEvent(QEvent.Type.FocusIn))
    assert a.echoMode() == QLineEdit.EchoMode.Normal and a.testAttribute(Qt.WidgetAttribute.WA_InputMethodEnabled)
    QApplication.sendEvent(a, QFocusEvent(QEvent.Type.FocusOut))
    assert a.echoMode() == QLineEdit.EchoMode.Password


def test_answer_window_does_not_send_blanks(win):
    d = win.make_answer(["하나는?", "둘은 무엇?"])
    d.fields[0].setText("답 하나")
    d.ok.click()
    assert d.answers is None and "빈 답" in d.error.text()
    d.fields[1].setText("답 둘")
    d.ok.click()
    assert d.answers == ["답 하나", "답 둘"]
