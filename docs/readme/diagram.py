"""Write the README's "how it works" drawing in both themes: docs/readme/how-it-works-{light,dark}.svg.

    python docs/readme/diagram.py

One source for both files, so the two themes never drift apart. Colours are the brand palette (brand/BRAND.md).
"""
from __future__ import annotations

import os
from pathlib import Path

HERE = Path(__file__).resolve().parent

THEMES = {
    "light": {"ink": "#16211D", "muted": "#4A5751", "green": "#1F5C46", "teal": "#246B6E", "line": "#1F5C46",
              "fill": "#FFFFFF", "node_fill": "#EDEFEA"},
    "dark": {"ink": "#E6EBE7", "muted": "#A9B5AE", "green": "#6FBF9A", "teal": "#6DBBB5", "line": "#6FBF9A",
             "fill": "#0D1117", "node_fill": "#16211D"},
}
YELLOW = "#E2B33C"
FONT = "ui-sans-serif, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"

# The mark (brand/mark.svg), 64 x 64.
MARK_A = ("M6.00 34.00 A26 26 0 0 1 10.57 19.27 L20.87 26.35 A13.5 13.5 0 0 0 18.50 34.00 Z M11.37 18.17 A26 26 0 0 1 "
          "23.54 9.42 L27.60 21.24 A13.5 13.5 0 0 0 21.29 25.78 Z M6 37.0 H18.5 V60 H6 Z")
MARK_B = ("M40.46 9.42 A26 26 0 0 1 52.63 18.17 L42.71 25.78 A13.5 13.5 0 0 0 36.40 21.24 Z M53.43 19.27 A26 26 0 0 1 "
          "58.00 34.00 L45.50 34.00 A13.5 13.5 0 0 0 43.13 26.35 Z M45.5 37.0 H58 V60 H45.5 Z")
KEYSTONE = "M21.91 4.69 L42.09 4.69 L35.91 22.65 L28.09 22.65 Z"

W, H = 960, 460


def box(t, x, y, w, h, title, sub, accent):
    lines = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{t["fill"]}" stroke="{accent}" '
             f'stroke-width="2"/>',
             f'<text x="{x + w / 2}" y="{y + 34}" text-anchor="middle" font-size="18" font-weight="700" '
             f'fill="{t["ink"]}">{title}</text>']
    for i, s in enumerate(sub):
        lines.append(f'<text x="{x + w / 2}" y="{y + 58 + 19 * i}" text-anchor="middle" font-size="14" '
                     f'fill="{t["muted"]}">{s}</text>')
    return "\n  ".join(lines)


def arrow(t, x1, y1, x2, y2):
    return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{t["line"]}" stroke-width="2.5" '
            f'marker-end="url(#head)"/>')


def badge(t, x, y, n, label, anchor="start", dx=20):
    out = (f'<circle cx="{x}" cy="{y}" r="13" fill="{YELLOW}" stroke="{t["green"]}" stroke-width="2"/>'
           f'<text x="{x}" y="{y + 5}" text-anchor="middle" font-size="14" font-weight="700" fill="#16211D">{n}</text>')
    if label:
        out += (f'<text x="{x + (dx if anchor == "start" else -dx)}" y="{y + 5}" text-anchor="{anchor}" '
                f'font-size="14" fill="{t["ink"]}">{label}</text>')
    return out


def svg(name: str) -> str:
    t = THEMES[name]
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
        f'aria-label="How Jumpcheck works: the asset owner signs an approval, the vendor engineer connects with a '
        f'ticket bound to their own key, the jump node forwards only to the host and port a signed rule names, '
        f'every connection goes into a witnessed log, and an auditor verifies the evidence offline.">',
        f'<defs><marker id="head" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse"><path d="M0 0 L10 5 L0 10 Z" fill="{t["line"]}"/></marker></defs>',
        f'<g font-family="{FONT}">',
        # Row 1: the asset owner.
        box(t, 360, 16, 240, 82, "Asset owner", ["the customer: signs the approval"], t["teal"]),
        # Row 2: vendor, node, asset.
        box(t, 24, 178, 240, 102, "Vendor engineer", ["own key or passkey;", "no shared accounts"], t["green"]),
        f'<rect x="360" y="160" width="240" height="138" rx="12" fill="{t["node_fill"]}" stroke="{t["green"]}" '
        f'stroke-width="3"/>',
        f'<g transform="translate(450 168) scale(0.95)"><path fill="{t["green"]}" d="{MARK_A}"/>'
        f'<path fill="{t["teal"]}" d="{MARK_B}"/><path fill="{YELLOW}" stroke="{t["green"]}" stroke-width="2.5" '
        f'stroke-linejoin="round" d="{KEYSTONE}"/></g>',
        f'<text x="480" y="254" text-anchor="middle" font-size="18" font-weight="700" fill="{t["ink"]}">Jump node</text>',
        f'<text x="480" y="276" text-anchor="middle" font-size="14" fill="{t["muted"]}">checks ticket, approval, rule</text>',
        box(t, 696, 178, 240, 102, "Plant asset", ["PLC, SSH, RDP, VNC;", "one host:port per rule"], t["teal"]),
        # Row 3: the log and the auditor.
        box(t, 360, 360, 240, 82, "Witnessed log", ["per node, cosigned by witnesses"], t["green"]),
        box(t, 696, 360, 240, 82, "Auditor", ["verifies offline"], t["teal"]),
        # Arrows, then numbers on top.
        arrow(t, 480, 100, 480, 156),
        arrow(t, 266, 229, 356, 229),
        arrow(t, 602, 229, 692, 229),
        arrow(t, 480, 300, 480, 356),
        arrow(t, 602, 401, 692, 401),
        badge(t, 480, 128, 1, "approval", dx=22),
        badge(t, 311, 205, 2, "", dx=0),
        badge(t, 647, 205, 3, "", dx=0),
        badge(t, 480, 328, 4, "every connection", dx=22),
        badge(t, 647, 377, 5, "", dx=0),
        f'<text x="311" y="258" text-anchor="middle" font-size="14" fill="{t["ink"]}">ticket</text>',
        f'<text x="647" y="258" text-anchor="middle" font-size="14" fill="{t["ink"]}">TCP only</text>',
        f'<text x="647" y="430" text-anchor="middle" font-size="14" fill="{t["ink"]}">bundle</text>',
        "</g>",
        "</svg>",
    ]
    return "\n  ".join(p for p in parts if p) + "\n"


def main() -> None:
    for name in THEMES:
        out = HERE / f"how-it-works-{name}.svg"
        tmp = out.with_suffix(".svg.tmp")
        tmp.write_text(svg(name), encoding="utf-8", newline="\n")
        os.replace(tmp, out)
        print(f"wrote {out.name}")


if __name__ == "__main__":
    main()
