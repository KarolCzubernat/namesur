"""Pomocnik do kolorowego, ramkowanego renderowania w terminalu (100% stdlib, zero ANSI w plikach/pipe)."""

from __future__ import annotations

import os
import re
import shutil
import sys
import textwrap
from typing import TextIO

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# Kody ANSI
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
CYAN = "\x1b[36m"
BLUE = "\x1b[34m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
RED = "\x1b[31m"
MAGENTA = "\x1b[35m"
WHITE = "\x1b[97m"


def supports_color(stream: TextIO | None = None) -> bool:
    """Włącza kolory tylko na prawdziwym terminalu (nigdy gdy przekierowane lub NO_COLOR)."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    target = stream if stream is not None else sys.stderr
    try:
        return bool(target.isatty())
    except Exception:
        return False


def strip_ansi(text: str) -> str:
    """Usuwa kody ANSI do dokładnego pomiaru szerokości wizualnej."""
    return _ANSI_RE.sub("", text)


def style(text: str, *codes: str, stream: TextIO | None = None) -> str:
    """Oplata tekst kodami ANSI wyłącznie gdy terminal obsługuje kolory."""
    if not codes or not supports_color(stream):
        return text
    return f"{''.join(codes)}{text}{RESET}"


def terminal_width(default: int = 86, maximum: int = 104) -> int:
    try:
        cols = shutil.get_terminal_size((default, 24)).columns
        return max(64, min(maximum, cols))
    except Exception:
        return default


def _tokenize_ansi(text: str) -> list[tuple[bool, str]]:
    """Dzieli tekst na segmenty (czy_ansi, wartość)."""
    tokens: list[tuple[bool, str]] = []
    pos = 0
    for match in _ANSI_RE.finditer(text):
        if match.start() > pos:
            tokens.append((False, text[pos : match.start()]))
        tokens.append((True, match.group(0)))
        pos = match.end()
    if pos < len(text):
        tokens.append((False, text[pos:]))
    return tokens


def _wrap_ansi(text: str, width: int) -> list[str]:
    """Zawija tekst zachowując sekwencje ANSI i domykając resetem na końcach wierszy."""
    if width <= 0:
        return [text]
    if len(strip_ansi(text)) <= width:
        return [text]

    # Tokenizacja na atomy: (czy_spacja, widoczna_treść, segmenty_z_ansi)
    # Prostsze i bezpieczniejsze: zawijanie znak/słowo śledzące aktywne kody SGR.
    tokens = _tokenize_ansi(text)
    lines: list[str] = []
    cur: list[str] = []
    cur_len = 0
    active_sgr: list[str] = []

    def _flush() -> None:
        nonlocal cur, cur_len
        line = "".join(cur).rstrip(" ")
        if active_sgr and line:
            line += RESET
        lines.append(line)
        cur = list(active_sgr) if active_sgr else []
        cur_len = 0

    for is_ansi, val in tokens:
        if is_ansi:
            cur.append(val)
            if val == RESET:
                active_sgr.clear()
            else:
                active_sgr.append(val)
            continue
        # Dziel tekst widoczny na słowa i białe znaki
        parts = re.split(r"( +)", val)
        for part in parts:
            if not part:
                continue
            if part.startswith(" "):
                if cur_len == 0:
                    continue
                if cur_len + len(part) <= width:
                    cur.append(part)
                    cur_len += len(part)
                else:
                    _flush()
            else:
                remaining = part
                while remaining:
                    space_left = width - cur_len
                    if len(remaining) <= space_left:
                        cur.append(remaining)
                        cur_len += len(remaining)
                        remaining = ""
                    elif cur_len == 0 or len(remaining) > width:
                        if cur_len > 0 and len(remaining) <= width:
                            _flush()
                            continue
                        take = max(1, space_left) if cur_len > 0 else width
                        cur.append(remaining[:take])
                        cur_len += take
                        remaining = remaining[take:]
                        if remaining:
                            _flush()
                    else:
                        _flush()

    if cur_len > 0 or not lines:
        line = "".join(cur)
        if active_sgr and line:
            line += RESET
        lines.append(line)
    return lines


def box(
    title: str,
    lines: list[str],
    *,
    border_code: str = CYAN,
    title_code: str = BOLD + CYAN,
    width: int | None = None,
    stream: TextIO | None = None,
) -> str:
    """Rysuje czystą zaokrągloną ramkę Unicode (`╭─ Title ─╮`) dopasowaną do szerokości terminala."""
    total_w = width or terminal_width()
    inner_w = max(20, total_w - 4)

    use_color = supports_color(stream)
    b_open = border_code if use_color else ""
    b_close = RESET if use_color else ""
    t_open = title_code if use_color else ""

    clean_title = f" {title} " if title else ""
    top_fill = max(1, total_w - 3 - len(strip_ansi(clean_title)))
    out: list[str] = [
        f"{b_open}╭─{b_close}{t_open}{clean_title}{b_close}{b_open}{'─' * top_fill}╮{b_close}"
    ]

    for raw in lines:
        plain_raw = strip_ansi(raw)
        if not plain_raw:
            out.append(f"{b_open}│{b_close}{' ' * (total_w - 2)}{b_open}│{b_close}")
            continue
        if len(plain_raw) <= inner_w:
            pad = max(0, inner_w - len(plain_raw))
            out.append(f"{b_open}│{b_close} {raw}{' ' * pad} {b_open}│{b_close}")
        elif plain_raw == raw:
            for chunk in textwrap.wrap(raw, width=inner_w, break_long_words=True, break_on_hyphens=False):
                pad = max(0, inner_w - len(chunk))
                out.append(f"{b_open}│{b_close} {chunk}{' ' * pad} {b_open}│{b_close}")
        else:
            for chunk in _wrap_ansi(raw, inner_w):
                pad = max(0, inner_w - len(strip_ansi(chunk)))
                out.append(f"{b_open}│{b_close} {chunk}{' ' * pad} {b_open}│{b_close}")

    out.append(f"{b_open}╰{'─' * (total_w - 2)}╯{b_close}")
    return "\n".join(out)


def section_rule(title: str, *, width: int | None = None, stream: TextIO | None = None) -> str:
    total_w = width or terminal_width()
    fill = max(4, total_w - 4 - len(title))
    return style(f"── {title} {'─' * fill}", BOLD, CYAN, stream=stream)


def progress_line(pct: int, stage: str, message: str, *, stream: TextIO | None = None) -> str:
    """Renderuje kompaktowy kolorowy pasek postępu dla jednego etapu skanu."""
    clamped = max(0, min(100, int(pct)))
    bar_w = 14
    filled = round((clamped / 100.0) * bar_w)
    bar_raw = "█" * filled + "░" * (bar_w - filled)
    bar_col = GREEN if clamped >= 100 else CYAN
    bar = style(f"[{bar_raw}]", bar_col, stream=stream)
    pct_s = style(f"{clamped:3d}%", BOLD, bar_col, stream=stream)
    stage_s = style(f"{stage:<22}", BOLD, BLUE, stream=stream)
    msg_s = style(message, DIM if clamped < 100 else GREEN, stream=stream)
    return f"  {bar} {pct_s}  {stage_s}  {msg_s}"


def color_badge(value: str, *, stream: TextIO | None = None) -> str:
    """Koloruje etykiety statusów i poziomów ryzyka (bez zmiany wartości tekstowej)."""
    low = value.strip().lower()
    if low in {"confirmed_high", "potwierdzone_wysoko", "exists", "ok", "hit"}:
        return style(value, BOLD, GREEN, stream=stream)
    if low in {"high", "wysokie", "yes", "tak", "error", "auth_error", "undeliverable", "niedostarczalny"}:
        return style(value, BOLD, RED, stream=stream)
    if low in {"medium", "średnie", "likely", "prawdopodobne", "rate_limited", "warning", "low", "niskie"}:
        return style(value, BOLD, YELLOW, stream=stream)
    return style(value, DIM, stream=stream)
