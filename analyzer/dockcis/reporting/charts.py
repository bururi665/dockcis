"""Простые SVG-диаграммы для отчёта и дашборда (без JavaScript и внешних библиотек)."""

from __future__ import annotations

import math
from html import escape

from markupsafe import Markup

from dockcis.models import SectionScore, Status

STATUS_ORDER = [s.value for s in Status]
_PALETTE = ["#2e7d32", "#c62828", "#ef6c00", "#1565c0", "#9e9e9e", "#6a1b9a", "#37474f"]
STATUS_COLORS = dict(zip(STATUS_ORDER, _PALETTE, strict=True))


def donut(by_status: dict[str, int], size: int = 180) -> Markup:
    total = sum(by_status.values())
    r, stroke = size / 2 - 14, 26
    cx = cy = size / 2
    circumference = 2 * math.pi * r
    parts = [
        f'<svg viewBox="0 0 {size} {size}" width="{size}" height="{size}" role="img" '
        f'aria-label="Распределение результатов">'
    ]
    offset = 0.0
    for status in STATUS_ORDER:
        n = by_status.get(status, 0)
        if not n or not total:
            continue
        length = circumference * n / total
        parts.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r:.1f}" fill="none" stroke="{STATUS_COLORS[status]}" '
            f'stroke-width="{stroke}" stroke-dasharray="{length:.2f} {circumference - length:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" transform="rotate(-90 {cx} {cy})">'
            f"<title>{status}: {n}</title></circle>"
        )
        offset += length
    parts.append(
        f'<text x="{cx}" y="{cy - 2}" text-anchor="middle" font-size="26" '
        f'font-weight="700">{total}</text>'
    )
    parts.append(
        f'<text x="{cx}" y="{cy + 18}" text-anchor="middle" font-size="12" '
        f'fill="#555">проверок</text></svg>'
    )
    return Markup("".join(parts))  # noqa: S704 — значения числовые  # nosec B704


def section_bars(sections: list[SectionScore], width: int = 600) -> Markup:
    row, label_w = 34, 270
    height = row * len(sections) + 10
    bar_w = width - label_w - 60
    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
        f'aria-label="Соответствие по разделам">'
    ]
    for i, s in enumerate(sections):
        y = 6 + i * row
        color = _score_color(s.compliance)
        w = bar_w * s.compliance / 100
        parts.append(f'<text x="0" y="{y + 18}" font-size="13">{escape(s.section[:36])}</text>')
        parts.append(
            f'<rect x="{label_w}" y="{y + 4}" width="{bar_w}" height="18" rx="3" fill="#eceff1"/>'
        )
        parts.append(
            f'<rect x="{label_w}" y="{y + 4}" width="{w:.1f}" height="18" rx="3" fill="{color}"/>'
        )
        parts.append(
            f'<text x="{label_w + bar_w + 8}" y="{y + 18}" font-size="13" '
            f'font-weight="600">{s.compliance:.0f}%</text>'
        )
    parts.append("</svg>")
    return Markup("".join(parts))  # noqa: S704 — подписи экранированы  # nosec B704


def trend(points: list[tuple[str, float]], width: int = 1100, height: int = 200) -> Markup:
    """Линейный график соответствия по истории сканирований."""
    if not points:
        return Markup("")
    pad_l, pad_b, pad_t = 36, 26, 10
    plot_w, plot_h = width - pad_l - 10, height - pad_b - pad_t
    n = len(points)
    xs = [pad_l + (plot_w * i / (n - 1) if n > 1 else plot_w / 2) for i in range(n)]
    ys = [pad_t + plot_h * (1 - v / 100) for _, v in points]
    parts = [
        f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
        f'aria-label="Динамика соответствия">'
    ]
    for level in (0, 50, 100):
        y = pad_t + plot_h * (1 - level / 100)
        parts.append(
            f'<line x1="{pad_l}" y1="{y:.1f}" x2="{width - 10}" y2="{y:.1f}" stroke="#e0e0e0"/>'
        )
        parts.append(
            f'<text x="{pad_l - 6}" y="{y + 4:.1f}" font-size="11" text-anchor="end" '
            f'fill="#666">{level}</text>'
        )
    coords = zip(xs, ys, strict=True)
    path = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(coords))
    parts.append(f'<path d="{path}" fill="none" stroke="#1565c0" stroke-width="2.5"/>')
    for (label, value), x, y in zip(points, xs, ys, strict=True):
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="#1565c0">'
            f"<title>{escape(label)}: {value:.1f}%</title></circle>"
        )
        parts.append(
            f'<text x="{x:.1f}" y="{height - 8}" font-size="11" text-anchor="middle" '
            f'fill="#666">{escape(label)}</text>'
        )
    parts.append("</svg>")
    return Markup("".join(parts))  # noqa: S704 — подписи экранированы  # nosec B704


def _score_color(value: float) -> str:
    if value >= 80:
        return "#2e7d32"
    if value >= 60:
        return "#f9a825"
    return "#c62828"
