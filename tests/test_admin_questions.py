"""보안 질문 목록(예시 600 + 내가 더한 것)과 고르는 창."""

from __future__ import annotations

import json

import pytest

from syncnote.admin_server import questions as Q
from syncnote.admin_server import recovery as R


def test_there_are_600_different_usable_examples():
    assert [len(v) for v in Q.THEMES.values()] == [300, 100, 100, 100]
    assert len(Q.EXAMPLES) == 600 == len({R.norm_answer(q) for q in Q.EXAMPLES})
    for q in Q.EXAMPLES:
        assert R.norm_question(q) == q and q.endswith("?") and not R.why_bad_question(q)


def test_drawing_has_no_repeats_and_changes_each_time():
    a, b = Q.draw(10), Q.draw(10)
    assert len(set(a)) == 10 and a != b and set(a) <= set(Q.EXAMPLES)
    assert Q.draw(5, ["가", "나"]) in (["가", "나"], ["나", "가"])


def test_own_questions_are_kept_listed_first_and_checked(tmp_path):
    b = Q.Book(tmp_path / "x")
    assert b.own() == [] and len(b.all()) == 600
    assert b.add("  첫  자취방에서 본\n벌레는? ") == "" == b.add("첫 자취방에서 본 벌레는?")
    assert b.add("?!") and b.add("") and b.add(Q.EXAMPLES[0]) == ""
    assert Q.Book(tmp_path / "x").own() == ["첫 자취방에서 본 벌레는?"]
    assert b.all()[0] == "첫 자취방에서 본 벌레는?" and len(b.all()) == 601
    for bad in ("{", '{"a":1}', '[1, null, "", "  "]'):
        b.path.write_text(bad, encoding="utf-8")
        assert b.own() == [] and len(b.all()) == 600
    b.path.write_text(json.dumps([f"직접 쓴 질문 {n}" for n in range(Q.MOST_OWN)]), encoding="utf-8")
    assert "까지" in b.add("하나 더 넣는 질문") and len(b.own()) == Q.MOST_OWN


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


def test_window_opens_with_five_random_questions_and_600_to_pick_from(win, tmp_path):
    d = win.make_choose(Q.Book(tmp_path))
    qs = [r.question() for r in d.rows]
    assert len(set(qs)) == 5 and set(qs) <= set(Q.EXAMPLES)
    c = d.rows[0].combo
    assert c.count() == 600 and c.isEditable()
    assert win.make_choose(Q.Book(tmp_path)).rows[0].combo.itemText(0) != c.itemText(0) or c.count() == 1


def test_adding_my_sentence_puts_it_in_every_list_and_keeps_answers(win, tmp_path):
    book = Q.Book(tmp_path)
    d = win.make_choose(book)
    before = [r.question() for r in d.rows]
    d.rows[1].answer.setText("쓰던 답")
    d.mine.setText("첫 자취방에서 본 벌레는?")
    d.add_btn.click()
    assert all(r.combo.itemText(0) == "첫 자취방에서 본 벌레는?" and r.combo.count() == 601 for r in d.rows)
    assert [r.question() for r in d.rows] == before and d.rows[1].answer.text() == "쓰던 답" and not d.mine.text()
    d.mine.setText("?")
    d.add_btn.click()
    assert "문장" in d.note.text() and len(book.own()) == 1


def test_a_theme_narrows_the_list_but_keeps_choices(win, tmp_path):
    book = Q.Book(tmp_path)
    book.add("첫 자취방에서 본 벌레는?")
    d = win.make_choose(book)
    before = [r.question() for r in d.rows]
    d.rows[0].answer.setText("쓰던 답")
    d.theme.setCurrentIndex(d.theme.findData("학업"))
    c = d.rows[0].combo
    items = {c.itemText(i) for i in range(c.count())}
    assert items == {"첫 자취방에서 본 벌레는?", *Q.THEMES["학업"]}
    assert [r.question() for r in d.rows] == before and d.rows[0].answer.text() == "쓰던 답"
    d.rows[1].again.click()
    assert d.rows[1].question() in items
    d.theme.setCurrentIndex(0)
    assert d.rows[0].combo.count() == 601


def test_saving_checks_every_row_and_keeps_typed_questions(win, tmp_path):
    book = Q.Book(tmp_path)
    d = win.make_choose(book, ("20231234",))
    d.ok.click()
    assert d.pairs is None and all(r.error.text() for r in d.rows)
    for n, r in enumerate(d.rows):
        r.set_question(Q.EXAMPLES[n])
        r.answer.setText(f"나만 아는 답 {n}")
    d.rows[1].set_question(Q.EXAMPLES[0])
    d.rows[2].answer.setText("2023 1234")
    d.rows[3].answer.setText("나만아는답0")
    d.ok.click()
    assert d.pairs is None and [bool(r.error.text()) for r in d.rows] == [False, True, True, True, False]
    d.rows[1].set_question("내가 바로 쓴 질문은?")
    d.rows[2].answer.setText("이제 괜찮은 답")
    d.rows[3].answer.setText("다른 답이야")
    d.ok.click()
    assert [q for q, _ in d.pairs][1] == "내가 바로 쓴 질문은?" and d.pairs[0][1] == "나만아는답0"
    assert book.own() == ["내가 바로 쓴 질문은?"]


def test_rows_go_from_five_to_ten(win, tmp_path):
    d = win.make_choose(Q.Book(tmp_path))
    for _ in range(8):
        d.more.click()
    assert len(d.rows) == R.MOST and not d.more.isEnabled() and len({r.question() for r in d.rows}) == R.MOST
    for _ in range(8):
        d.rows[-1].drop.click()
    assert len(d.rows) == R.LEAST
    q = d.rows[0].question()
    d.rows[0].again.click()
    assert d.rows[0].question() != q and len({r.question() for r in d.rows}) == 5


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
