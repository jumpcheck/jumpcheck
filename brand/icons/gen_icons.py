"""Derive app icons, favicons and the social card from the master mark (run from brand/)."""
import re, io, pathlib
import cairosvg
from PIL import Image
B = pathlib.Path(".")
PAPER, DPAPER = "#EDEFEA", "#16211D"
def paths(svgfile):
    return "\n".join(re.findall(r"  <path[^>]*/>", (B/svgfile).read_text()))
def wrap(view, body, bg=None):
    rect = f'<rect width="100%" height="100%" fill="{bg}"/>' if bg else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view}" role="img" aria-label="Jumpcheck">{rect}{body}</svg>'
def place(src, canvas, size, cx=None, cy=None):
    s = size/64.0; cx = canvas/2 if cx is None else cx; cy = canvas/2 if cy is None else cy
    return f'<g transform="translate({cx-32*s:.2f} {cy-32*s:.2f}) scale({s:.4f})">{paths(src)}</g>'
def png(svg, out, w): cairosvg.svg2png(bytestring=svg.encode(), write_to=str(out), output_width=w, output_height=w)
I = B/"icons"
# Android adaptive (108 dp canvas, mark inside the central 66 dp safe zone)
fg = wrap("0 0 108 108", place("mark-small.svg", 108, 56))
(I/"android-foreground.svg").write_text(fg)
(I/"android-background.svg").write_text(wrap("0 0 108 108", "", PAPER))
# Monochrome: one colour, the keystone separated from the halves by a knocked-out gap (a mask), not by a ring.
small = paths("mark-small.svg").splitlines()
halves, keystone = "".join(small[:2]), small[2]
kpath = re.search(r' d="([^"]+)"', keystone).group(1)
black_halves = re.sub(r'fill="#[0-9A-Fa-f]{6}"', 'fill="#000000"', halves)
s = 56 / 64.0
off = 54 - 32 * s
tf = f'transform="translate({off:.2f} {off:.2f}) scale({s:.4f})"'
# The gap is a filled, enlarged copy of the keystone (cairosvg ignores strokes inside masks): each corner pushed
# 2.6 units outward from the keystone's centre, which gives a gap of about 2 units at the joints.
pts = [tuple(map(float, xy.split())) for xy in re.findall(r"[ML]\s*([-\d.]+ [-\d.]+)", kpath)]
mx = sum(p[0] for p in pts) / len(pts); my = sum(p[1] for p in pts) / len(pts)
def push(p, d=2.6):
    dx, dy = p[0] - mx, p[1] - my; n = (dx * dx + dy * dy) ** 0.5
    return (p[0] + d * dx / n, p[1] + d * dy / n)
gap = "M" + " L".join("%.2f %.2f" % push(p) for p in pts) + " Z"
# cairosvg does not apply the mask reliably, so the gap comes from a keystone shrunk 2.2 units toward its centre:
# the halves end exactly on the keystone's sides, so shrinking it opens an even gap without any mask.
small_key = "M" + " L".join("%.2f %.2f" % push(p, -2.2) for p in pts) + " Z"
mono_body = (f'<g {tf}>{black_halves}</g>'
             f'<path d="{small_key}" fill="#000000" {tf}/>')
(I/"android-monochrome.svg").write_text(wrap("0 0 108 108", mono_body))
for name in ("android-foreground", "android-background", "android-monochrome"):
    png((I/f"{name}.svg").read_text(), I/f"{name}-432.png", 432)
# iOS 1024, no transparency, no rounded corners
png(wrap("0 0 1024 1024", place("mark.svg", 1024, 640, cy=530), PAPER), I/"ios-1024.png", 1024)
Image.open(I/"ios-1024.png").convert("RGB").save(I/"ios-1024.png")
# Web: favicon.svg with a dark variant, 32 px ico (16 and 32), apple-touch-icon 180
light, dark = paths("mark-small.svg"), paths("mark-small-dark.svg")
fav = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Jumpcheck">'
       '<style>.d{display:none}@media (prefers-color-scheme: dark){.l{display:none}.d{display:inline}}</style>'
       f'<g class="l">{light}</g><g class="d">{dark}</g></svg>')
(I/"favicon.svg").write_text(fav)
buf = io.BytesIO(); cairosvg.svg2png(bytestring=wrap("0 0 64 64", paths("mark-small.svg")).encode(), write_to=buf, output_width=256, output_height=256)
Image.open(buf).save(I/"favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
png(wrap("0 0 180 180", place("mark-small.svg", 180, 128), PAPER), I/"apple-touch-icon.png", 180)
Image.open(I/"apple-touch-icon.png").convert("RGB").save(I/"apple-touch-icon.png")
print("icons written")
