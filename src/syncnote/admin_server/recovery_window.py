"""보안 질문 창(서버 PC). 질문은 펼쳐 고르거나 직접 쓰고, 답을 넣음. PySide6 는 함수 안에서만 import.

- 답 칸은 쓰는 동안만 글자가 보이고, 다른 칸으로 가면 가려집니다. Qt 의 비밀번호 칸은 한글 입력기를 꺼서
  한글 답을 칠 수 없기 때문입니다. 그래서 답을 두 번 묻지 않습니다.
- 열 수 없으면(PySide6 없음, 화면 없음) Unavailable — recovery.py 가 검은 창에서 묻습니다.
"""

from __future__ import annotations

import os
import sys

from . import recovery
from .questions import EXAMPLES, THEMES, Book, draw


class Unavailable(RuntimeError):
    """창을 열 수 없음."""


STYLE = """
QWidget { font-family:"Malgun Gothic","Noto Sans CJK KR","Apple SD Gothic Neo"; font-size:14px; color:#e6ebf5; }
QDialog, QScrollArea, QWidget#rows { background:#0e1524; border:0; }
QLabel { background:transparent; }
QLabel#title { font-size:22px; font-weight:bold; }
QLabel[role="hint"] { color:#9fb0ca; font-size:13px; }
QLabel[role="error"] { color:#fca5a5; font-size:13px; }
QLabel[role="warn"] { color:#fcd34d; font-size:13px; }
QFrame[role="card"] { background:#151e30; border:1px solid #26324a; border-radius:10px; }
QFrame[role="card"][bad="true"] { border-color:#c2414b; }
QLineEdit, QComboBox { background:#0a101d; border:1px solid #5a6c8e; border-radius:6px; padding:0 8px; min-height:34px; selection-background-color:#2563eb; }
QLineEdit:focus, QComboBox:focus { border-color:#60a5fa; }
QComboBox QLineEdit { border:0; min-height:0; padding:0; }
QComboBox::drop-down { width:30px; border:0; }
QComboBox::down-arrow { image:url(alfred:down.svg); width:12px; height:12px; }
QAbstractItemView { background:#151e30; border:1px solid #5a6c8e; outline:0; selection-background-color:#2563eb; selection-color:#ffffff; }
QAbstractItemView::item { min-height:30px; padding:0 8px; }
QAbstractItemView::item:disabled { color:#74849f; }
QScrollBar:vertical { background:#0e1524; width:12px; margin:0; }
QScrollBar::handle:vertical { background:#4a5b7a; border-radius:4px; min-height:32px; margin:2px; }
QScrollBar::add-line, QScrollBar::sub-line { height:0; }
QScrollBar::add-page, QScrollBar::sub-page { background:transparent; }
QPushButton { background:transparent; color:#d5deee; border:1px solid #5a6c8e; border-radius:6px; padding:0 14px; min-height:34px; }
QPushButton:hover { background:#22304b; }
QPushButton:focus { border-color:#93c5fd; }
QPushButton#save { background:#2563eb; border-color:#2563eb; color:#ffffff; font-weight:bold; }
QPushButton#save:hover { background:#1d4ed8; }
QPushButton:disabled { color:#74849f; border-color:#26324a; }
"""


def _app():
    if sys.platform != "win32" and sys.platform != "darwin" and not (
            os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or os.environ.get("QT_QPA_PLATFORM")):
        raise Unavailable("화면이 없음")
    try:
        from PySide6.QtCore import QDir
        from PySide6.QtWidgets import QApplication
    except ImportError as exc:
        raise Unavailable(str(exc)) from exc
    from ..alfred.admin_gui import ICON_DIR
    app = QApplication.instance() or QApplication(sys.argv[:1])
    QDir.setSearchPaths("alfred", [str(ICON_DIR)])
    return app


def _answer_box(name: str):
    """쓰는 동안만 보이는 답 칸."""
    from PySide6.QtWidgets import QLineEdit

    class Answer(QLineEdit):
        def focusInEvent(self, e):  # noqa: N802
            self.setEchoMode(QLineEdit.EchoMode.Normal)
            super().focusInEvent(e)

        def focusOutEvent(self, e):  # noqa: N802
            super().focusOutEvent(e)                      # 조합 중인 한글을 먼저 넣은 뒤 가림
            self.setEchoMode(QLineEdit.EchoMode.Password)

    a = Answer()
    a.setEchoMode(QLineEdit.EchoMode.Password)
    a.setMaxLength(100)
    a.setAccessibleName(name)
    return a


def _frame(dialog, title: str, hint: str):
    """제목 · 안내 · 스크롤되는 줄들. (전체 배치, 줄 배치)."""
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QLabel, QScrollArea, QVBoxLayout, QWidget
    dialog.setStyleSheet(STYLE)
    dialog.setWindowTitle("관리 서버 보안 질문")
    dialog.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint)     # 검은 창 뒤에 숨지 않게
    outer = QVBoxLayout(dialog)
    outer.setContentsMargins(24, 20, 24, 20)
    outer.setSpacing(12)
    t, h = QLabel(title), QLabel(hint)
    t.setObjectName("title")
    h.setProperty("role", "hint")
    h.setWordWrap(True)
    outer.addWidget(t)
    outer.addWidget(h)
    area, box = QScrollArea(), QWidget()
    box.setObjectName("rows")
    area.setWidgetResizable(True)
    area.setWidget(box)
    rows = QVBoxLayout(box)
    rows.setContentsMargins(0, 0, 8, 0)
    rows.setSpacing(10)
    rows.addStretch(1)
    outer.addWidget(area, 1)
    return outer, rows


def _role(widget, role: str):
    widget.setProperty("role", role)
    return widget


def make_choose(book: Book, known: tuple[str, ...] = ()):
    """질문을 정하는 창(아직 안 띄움). 저장하면 dialog.pairs 에 [(질문, 정규화한 답, 주제)]."""
    _app()
    from PySide6.QtCore import QEvent, QObject, Qt
    from PySide6.QtWidgets import (
        QComboBox,
        QCompleter,
        QDialog,
        QFrame,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QListView,
        QPushButton,
        QVBoxLayout,
    )

    class NoWheel(QObject):
        """창을 굴리다가 질문이 바뀌지 않게."""

        def eventFilter(self, obj, e):  # noqa: N802
            if e.type() == QEvent.Type.Wheel:
                e.ignore()
                return True
            return False

    def theme_box(name: str, no_wheel) -> QComboBox:
        t = QComboBox()
        t.setView(QListView())                                      # 기본 목록은 못 고르는 줄을 흐리게 그리지 않음
        t.addItems(list(THEMES))
        t.setMaxVisibleItems(len(THEMES))
        t.setAccessibleName(name)
        t.installEventFilter(no_wheel)
        return t

    class Row(QFrame):
        def __init__(self, dialog) -> None:
            super().__init__()
            _role(self, "card")
            self.combo, self.answer = QComboBox(), _answer_box("답")
            self.theme = theme_box("이 질문의 주제", dialog.no_wheel)
            c = self.combo
            c.setEditable(True)
            c.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
            c.setMaxVisibleItems(12)
            c.setMinimumContentsLength(20)
            c.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
            c.lineEdit().setMaxLength(120)
            c.lineEdit().setPlaceholderText("펼쳐서 고르거나 직접 쓰세요")
            c.setAccessibleName("질문")
            c.installEventFilter(dialog.no_wheel)
            done = c.completer()
            done.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
            done.setFilterMode(Qt.MatchFlag.MatchContains)          # 가운데 글자로도 찾기
            self.answer.setPlaceholderText("답 (한글 2자 또는 영문·숫자 4자 이상)")
            self.num, self.error = QLabel(), _role(QLabel(), "error")
            self.error.setWordWrap(True)
            self.error.hide()
            self.again, self.drop = QPushButton("다시 뽑기"), QPushButton("빼기")
            for b in (self.again, self.drop):
                b.setAutoDefault(False)
            self.again.clicked.connect(lambda: self.set_question(dialog.fresh(self)))
            self.drop.clicked.connect(lambda: dialog.remove(self))
            top, low = QHBoxLayout(), QHBoxLayout()
            top.addWidget(self.num)
            top.addWidget(self.theme)
            top.addWidget(c, 1)
            top.addWidget(self.again)
            low.addWidget(self.answer, 1)
            low.addWidget(self.drop)
            v = QVBoxLayout(self)
            v.setContentsMargins(14, 12, 14, 12)
            v.addLayout(top)
            v.addLayout(low)
            v.addWidget(self.error)

        def fill(self, items: list[str]) -> None:
            now = self.combo.currentText()
            self.combo.clear()
            self.combo.addItems(items)
            self.combo.setCurrentIndex(-1)
            self.combo.setEditText(now)

        def question(self) -> str:
            return recovery.norm_question(self.combo.currentText())

        def set_question(self, q: str) -> None:
            self.combo.setEditText(q)
            self.combo.lineEdit().setCursorPosition(0)

        def complain(self, text: str) -> None:
            self.error.setText(text)
            self.error.setVisible(bool(text))
            if self.property("bad") != bool(text):
                self.setProperty("bad", bool(text))
                self.style().unpolish(self)
                self.style().polish(self)

    class Choose(QDialog):
        def __init__(self) -> None:
            super().__init__()
            self.pairs: list[recovery.Pick] | None = None
            self.no_wheel, self.rows = NoWheel(self), []
            outer, self.box = _frame(self, "보안 질문 정하기", (
                f"폰을 잃어버렸을 때 인증 앱을 지우는 데 씁니다. {recovery.LEAST}개 이상 정해야 등록할 수 있고, 지울 때는 모두 맞아야 합니다.\n"
                "질문마다 주제가 달라야 합니다. 한 사람이 한 주제의 답을 다 알아도 하나만 맞히게 하기 위해서입니다.\n"
                "남에게 말한 적 없는 답을 짧은 단어로 넣으세요. 띄어쓰기와 문장부호는 나중에 달라도 됩니다."))
            self.mine, self.add_btn = QLineEdit(), QPushButton("목록에 추가")
            self.mine.setMaxLength(120)
            self.mine.setPlaceholderText("내 질문 쓰기 (예: 첫 자취방에서 본 벌레는?)")
            self.mine.setAccessibleName("목록에 추가할 내 질문")
            self.mine.returnPressed.connect(self.add_mine)
            self.add_btn.setAutoDefault(False)
            self.add_btn.clicked.connect(self.add_mine)
            self.note = _role(QLabel(), "hint")
            self.note.setWordWrap(True)
            self.mine_theme = theme_box("내 질문의 주제", self.no_wheel)
            line = QHBoxLayout()
            line.addWidget(self.mine_theme)
            line.addWidget(self.mine, 1)
            line.addWidget(self.add_btn)
            outer.insertLayout(2, line)
            self.warn = _role(QLabel(), "warn")
            self.warn.setWordWrap(True)
            outer.insertWidget(3, self.warn)
            outer.insertWidget(4, self.note)
            self.more, no, self.ok = QPushButton("질문 하나 더"), QPushButton("그만두기"), QPushButton("저장")
            self.ok.setObjectName("save")
            for b in (self.more, no, self.ok):
                b.setAutoDefault(False)
            self.more.clicked.connect(self.add_row)
            no.clicked.connect(self.reject)
            self.ok.clicked.connect(self.submit)
            acts = QHBoxLayout()
            acts.addWidget(self.more)
            acts.addStretch(1)
            acts.addWidget(no)
            acts.addWidget(self.ok)
            outer.addLayout(acts)
            self.count()
            for _ in range(recovery.LEAST):                         # 처음부터 주제도 질문도 무작위로 뽑아 둠
                self.add_row()
            self.mine_theme.setCurrentText(next(t for t in THEMES if t not in self.themes()))
            self.mine_theme.currentIndexChanged.connect(self.warn_used)
            self.warn_used()
            self.resize(860, 780)

        def count(self) -> None:
            own = len(book.own())
            self.note.setText(f"주제 {len(THEMES)}개 · 예시 {len(EXAMPLES)}개" + (f" · 내 질문 {own}개" if own else ""))

        def fresh(self, r) -> str:
            pool = book.all(r.theme.currentText())
            return draw(1, [q for q in pool if q != r.question()] or pool)[0]

        def add_row(self, _checked: bool = False) -> None:
            if len(self.rows) >= recovery.MOST:
                return
            r = Row(self)
            r.theme.setCurrentText(draw(1, [t for t in THEMES if t not in self.themes()])[0])
            r.fill(book.all(r.theme.currentText()))
            r.set_question(self.fresh(r))
            r.theme.currentIndexChanged.connect(lambda _=0: self.change(r))
            self.rows.append(r)
            self.box.insertWidget(self.box.count() - 1, r)
            self.renumber()

        def warn_used(self, _index: int = 0) -> None:
            """목록에 넣는 것은 고르는 것이 아니라 막지 않음. 다만 이미 쓰는 주제면 같이 쓸 수 없다고 알림."""
            theme = self.mine_theme.currentText()
            n = self.themes().index(theme) + 1 if theme in self.themes() else 0
            self.warn.setText(f"⚠ '{theme}' 주제는 {n}번 칸에서 쓰고 있습니다. 추가는 되지만, 쓰려면 {n}번 칸의 질문을 바꿔야 합니다." if n else "")
            self.warn.setVisible(bool(n))

        def themes(self) -> list[str]:
            return [r.theme.currentText() for r in self.rows]

        def change(self, r) -> None:
            """주제를 바꾸면 질문도 새로 뽑고, 예전 질문에 쓴 답은 지움."""
            r.fill(book.all(r.theme.currentText()))
            r.set_question(self.fresh(r))
            r.answer.clear()
            r.complain("")
            self.renumber()

        def remove(self, r) -> None:
            if len(self.rows) > recovery.LEAST:
                self.rows.remove(r)
                self.box.removeWidget(r)
                r.deleteLater()
                self.renumber()

        def renumber(self) -> None:
            for n, r in enumerate(self.rows, 1):
                r.num.setText(str(n))
                r.drop.setVisible(len(self.rows) > recovery.LEAST)
                for i in range(r.theme.count()):                    # 다른 칸이 쓰는 주제는 고를 수 없게
                    name = r.theme.itemText(i)
                    r.theme.model().item(i).setEnabled(name == r.theme.currentText() or name not in self.themes())
            self.more.setEnabled(len(self.rows) < recovery.MOST)
            self.warn_used()

        def add_mine(self) -> None:
            theme = self.mine_theme.currentText()
            why = book.add(self.mine.text(), theme)
            if why:
                self.note.setText(why)
                return
            self.mine.clear()
            for r in self.rows:
                r.fill(book.all(r.theme.currentText()))
            self.count()
            self.note.setText(f"목록에 추가했습니다(아직 고른 것은 아님). '{theme}' 주제를 고른 칸에서 고를 수 있습니다. {self.note.text()}")

        def submit(self) -> None:
            pairs, first = [], None
            for r in self.rows:
                q, a, theme = r.question(), recovery.norm_answer(r.answer.text()), r.theme.currentText()
                why = (recovery.why_bad_question(q) or recovery.why_same_question(q, [p[0] for p in pairs])
                       or recovery.why_other_theme(q, theme, book) or recovery.why_same_theme(theme, [p[2] for p in pairs])
                       or recovery.why_weak(q, a, [p[1] for p in pairs], known=known))
                r.complain(why)
                pairs.append((q, a, theme))
                if why and first is None:
                    first = r
            if first is not None:
                first.answer.setFocus()
                return
            for q, _, theme in pairs:                               # 칸에 바로 쓴 질문도 다음에 고를 수 있게
                book.add(q, theme)
            self.pairs = pairs
            self.accept()

    return Choose()


def make_answer(questions: list[str]):
    """저장된 질문에 답하는 창(아직 안 띄움). 확인을 누르면 dialog.answers."""
    _app()
    from PySide6.QtWidgets import QDialog, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

    class Ask(QDialog):
        def __init__(self) -> None:
            super().__init__()
            self.answers: list[str] | None = None
            outer, box = _frame(self, "보안 질문에 답하기", f"{len(questions)}개 모두 맞아야 합니다. 어느 답이 틀렸는지는 알려 드리지 않습니다.")
            self.fields = []
            for n, q in enumerate(questions, 1):
                card, label, a = _role(QFrame(), "card"), QLabel(f"{n}. {q}"), _answer_box(q)
                label.setWordWrap(True)
                v = QVBoxLayout(card)
                v.setContentsMargins(14, 12, 14, 12)
                v.addWidget(label)
                v.addWidget(a)
                self.fields.append(a)
                box.insertWidget(box.count() - 1, card)
            self.error = _role(QLabel(), "error")
            self.error.hide()
            no, self.ok = QPushButton("그만두기"), QPushButton("확인")
            self.ok.setObjectName("save")
            no.clicked.connect(self.reject)
            self.ok.clicked.connect(self.submit)
            for b in (no, self.ok):
                b.setAutoDefault(False)
            acts = QHBoxLayout()
            acts.addWidget(self.error, 1)
            acts.addWidget(no)
            acts.addWidget(self.ok)
            outer.addLayout(acts)
            self.resize(620, 680)

        def submit(self) -> None:
            empty = next((f for f in self.fields if not recovery.norm_answer(f.text())), None)
            if empty is not None:                                   # 빈 칸으로 횟수를 쓰지 않게
                self.error.setText("빈 답이 있습니다.")
                self.error.show()
                empty.setFocus()
                return
            self.answers = [f.text() for f in self.fields]
            self.accept()

    return Ask()


def _show(dialog) -> None:
    from ..qt_screen import ScreenKeeper
    ScreenKeeper.attach(dialog, dialog.size())
    dialog.show()
    dialog.raise_()
    dialog.activateWindow()
    dialog.exec()


def choose(book: Book, known: tuple[str, ...] = ()) -> list[recovery.Pick] | None:
    d = make_choose(book, known)
    _show(d)
    return d.pairs


def answer(questions: list[str]) -> list[str] | None:
    d = make_answer(questions)
    _show(d)
    return d.answers
