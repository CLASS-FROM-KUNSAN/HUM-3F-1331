"""관리 서버 화면의 디자인 규칙(docs/DESIGN.md)을 코드로 지킴."""

import re

import pytest

from syncnote import alfred
from syncnote.admin_server.server import APPS, STATIC

TOKENS = dict(re.findall(r"--([\w-]+):\s*([^;]+);", (STATIC / "tokens.css").read_text(encoding="utf-8")))
UI = re.sub(r"/\*.*?\*/", "", (STATIC / "ui.css").read_text(encoding="utf-8"), flags=re.S)
HTML = {n: (STATIC / n).read_text(encoding="utf-8") for n in ["gate.html", *APPS.values()]}
JS = {p.name: p.read_text(encoding="utf-8") for p in STATIC.glob("*.js")}


def _lum(hex_: str) -> float:
    v = [int(hex_[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in v)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    x, y = sorted((_lum(TOKENS[a]), _lum(TOKENS[b])), reverse=True)
    return (x + 0.05) / (y + 0.05)


def test_ui_css_uses_only_tokens():
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", UI), "색은 tokens.css 에만"
    rules = re.sub(r"@media[^{]+", "", UI)
    assert set(re.findall(r"[\d.]+px", rules)) <= {"1px", "2px"}, "선 두께 말고는 토큰으로"
    used = set(re.findall(r"var\(--([\w-]+)\)", UI + "".join(JS.values())))
    local = {"tb", "tl", "tt"}                                  # 톤에 따라 바뀌는 지역 이름
    assert used - local <= set(TOKENS), used - local - set(TOKENS)
    assert set(TOKENS) <= used, f"안 쓰는 토큰: {set(TOKENS) - used}"


def test_scripts_do_not_hardcode_colors():
    for name, text in JS.items():
        assert not re.search(r"[\"'`:]#[0-9a-fA-F]{6}\b", text), name


def test_every_class_in_markup_is_defined():
    defined = set(re.findall(r"\.([a-z][\w-]*)", UI))
    for name, text in HTML.items():
        used = {c for m in re.findall(r'class="([^"]+)"', text) for c in m.split()}
        assert used <= defined, (name, used - defined)
    for name, text in JS.items():
        used = {c for m in re.findall(r'\bel\("\w+","([^"]+)"', text) for c in m.split()}
        assert used <= defined, (name, used - defined)


@pytest.mark.parametrize(("fg", "bg"), [
    ("text", "bg"), ("text", "surface"), ("text", "raised"), ("text", "inset"), ("text", "info-bg"), ("text", "bad-bg"),
    ("text-2", "bg"), ("text-2", "surface"), ("text-2", "raised"), ("text-2", "info-bg"), ("text-2", "bad-bg"),
    ("text-2", "inset"), ("info-text", "bg"), ("info-text", "info-bg"), ("ok-text", "ok-bg"), ("ok-text", "ok-fill"),
    ("ok-text", "surface"), ("warn-text", "warn-bg"), ("warn-text", "surface"), ("warn-text", "info-bg"),
    ("bad-text", "bad-bg"), ("bad-text", "bad-fill"), ("bad-text", "surface"), ("on-fill", "info-fill"),
    ("on-fill", "info-fill-2"), ("on-fill", "warn-fill"), ("on-fill", "warn-fill-2"), ("text", "info-fill-2")])
def test_text_contrast(fg, bg):
    assert contrast(fg, bg) >= 4.5


@pytest.mark.parametrize(("line", "bg"), [("line-strong", "bg"), ("line-strong", "surface"), ("line-strong", "inset"),
                                          ("info-line", "bg"), ("bad-line", "bg"), ("text-off", "surface")])
def test_control_boundary_contrast(line, bg):
    assert contrast(line, bg) >= 3


def test_colors_match_the_qt_window():
    """웹과 Qt 관리 창이 따로 놀지 않게. line-strong 만 대비 때문에 다름."""
    from pathlib import Path
    qt = (Path(alfred.__file__).parent / "admin_window.ui").read_text(encoding="utf-8").lower()
    colors = {k: v.lower() for k, v in TOKENS.items() if v.startswith("#") and k != "line-strong"}
    assert not {k: v for k, v in colors.items() if v not in qt}
