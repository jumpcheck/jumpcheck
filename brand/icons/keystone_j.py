"""Wordmark 'jumpcheck' in B612 Bold with the j's dot replaced by the keystone (run from brand/)."""
import sys
from fontTools.ttLib import TTFont
from fontTools.pens.recordingPen import RecordingPen
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.boundsPen import BoundsPen
font = TTFont("fonts/b612-latin-700.ttf"); gs = font.getGlyphSet(); cmap = font.getBestCmap(); hmtx = font["hmtx"]
upm = font["head"].unitsPerEm
def contours(name):
    rec = RecordingPen(); gs[name].draw(rec); out, cur = [], []
    for op, args in rec.value:
        cur.append((op, args))
        if op in ("closePath", "endPath"): out.append(cur); cur = []
    return out
def svgpath(ops, sc, x0, base):
    pen = SVGPathPen(None)
    for op, args in ops: getattr(pen, op)(*args)
    return pen.getCommands(), sc, x0, base
def run(text, size, x, base, fill, key_fill, ring, ring_w):
    sc = size / upm; parts = []; key = None
    for ch in text:
        g = cmap[ord(ch)]; cs = contours(g)
        if ch == "j":
            def top(c):
                bp = BoundsPen(gs); 
                for op, a in c: getattr(bp, op)(*a)
                return bp.bounds
            bs = [top(c) for c in cs]; i = max(range(len(cs)), key=lambda k: bs[k][1])   # the dot: highest yMin
            dx0, dy0, dx1, dy1 = bs[i]; cs = cs[:i] + cs[i+1:]
            cxk = x + (dx0 + dx1) / 2 * sc; w = (dx1 - dx0) * sc * 1.55; h = (dy1 - dy0) * sc * 1.35
            ybot = base - dy0 * sc; ytop = ybot - h
            key = (f'<path fill="{key_fill}" stroke="{ring}" stroke-width="{ring_w}" stroke-linejoin="round" '
                   f'd="M{cxk-w/2:.2f} {ytop:.2f} H{cxk+w/2:.2f} L{cxk+w*0.3:.2f} {ybot:.2f} H{cxk-w*0.3:.2f} Z"/>')
        for c in cs:
            pen = SVGPathPen(None)
            for op, a in c: getattr(pen, op)(*a)
            parts.append(pen.getCommands())
        d = " ".join(parts)
        parts = []
        yield f'<path fill="{fill}" transform="translate({x:.2f} {base:.2f}) scale({sc:.5f} {-sc:.5f})" d="{d}"/>'
        x += hmtx[g][0] * sc
    if key: yield key
if __name__ == "__main__":
    out, bg, fill, keyfill, ring, mode = sys.argv[1:7]
    body = "\n".join(run("jumpcheck", 84, 30, 120, fill, keyfill, ring, 2.2))
    motto = ""
    W, H = 470, 150
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" role="img" aria-label="Jumpcheck">'
           + (f'<rect width="{W}" height="{H}" fill="{bg}"/>' if bg != "none" else "") + body + "</svg>")
    open(out, "w").write(svg)
