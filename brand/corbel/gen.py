"""Generate corbel-arch variants (stones step inward to a yellow capstone), two-party colours, light and dark."""
A,B,Y="#1F5C46","#2A7F78","#E2B33C"; DA,DB,DP="#5FAE8C","#7FCBC3","#16211D"
def svg(body): return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Jumpcheck">\n'+body+'</svg>\n'
def stones(rows, rx, a, b):
    out=""
    for x,y,w,h in rows:                      # left stones; mirror for right
        out+=f'  <rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{a}"/>\n'
        out+=f'  <rect x="{64-x-w}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{b}"/>\n'
    return out
def cap(x,y,w,h,rx,ring,trap=False):
    if trap:
        return f'  <path fill="{Y}" stroke="{ring}" stroke-width="2.5" stroke-linejoin="round" d="M{x} {y} H{x+w} L{x+w-3} {y+h} H{x+3} Z"/>\n'
    return f'  <rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{Y}" stroke="{ring}" stroke-width="2.5"/>\n'
V={
 # c1: three steps, solid pier, rectangular capstone
 "c1-three":   ([(5,44,14,15),(10,33,13,9),(15,22,12,9)], 1.5, (21,9,22,11,1.5,False)),
 # c2: four shallow steps, tighter joints
 "c2-four":    ([(4,47,13,12),(8,38,13,7.5),(12,29,13,7.5),(16,20,12,7.5)], 1.2, (22,8,20,10,1.2,False)),
 # c3: three steps, keystone-shaped capstone (trapezoid) that drops into the gap
 "c3-keycap":  ([(5,44,14,15),(10,33,13,9),(15,22,12,9)], 1.5, (20,8,24,14,0,True)),
 # c4: three steps, stones taller toward the top (stacked courses), sharp corners
 "c4-courses": ([(5,46,15,13),(9,34,14,10),(13,22,13,10)], 0, (19,10,26,10,0,False)),
}
for name,(rows,rx,c) in V.items():
    x,y,w,h,crx,trap=c
    open(f"{name}.svg","w").write(svg(stones(rows,rx,A,B)+cap(x,y,w,h,crx,A,trap)))
    open(f"{name}-dark.svg","w").write(svg(stones(rows,rx,DA,DB)+cap(x,y,w,h,crx,DP,trap)))
