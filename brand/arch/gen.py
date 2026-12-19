"""Generate the two-party stone arch (master geometry) in light and dark variants."""
import math, sys
def P(cx,cy,r,a): a=math.radians(a); return (cx+r*math.cos(a), cy-r*math.sin(a))
f=lambda p:"%.2f %.2f"%p
def sector(cx,cy,r1,r2,a1,a2):
    p1=P(cx,cy,r2,a1); p2=P(cx,cy,r2,a2); p3=P(cx,cy,r1,a2); p4=P(cx,cy,r1,a1)
    return f"M{f(p1)} A{r2} {r2} 0 0 1 {f(p2)} L{f(p3)} A{r1} {r1} 0 0 0 {f(p4)} Z"
def arch(left, right, key, ring, gap=3.0):
    cx,cy,r1,r2=32,33,13.5,26          # springing line at y=33, opening 27 wide
    g=gap/2
    L=f"{sector(cx,cy,r1,r2,180,144+g)} {sector(cx,cy,r1,r2,144-g,109)} M6 {cy+gap} H{cx-r1:.1f} V59 H6 Z"
    R=f"{sector(cx,cy,r1,r2,71,36+g)} {sector(cx,cy,r1,r2,36-g,0)} M{cx+r1:.1f} {cy+gap} H58 V59 H{cx+r1:.1f} Z"
    k=[P(cx,cy,r2+4,107.5),P(cx,cy,r2+4,72.5),P(cx,cy,r1-1.5,72.5),P(cx,cy,r1-1.5,107.5)]
    K="M"+" L".join(f(p) for p in k)+" Z"
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Jumpcheck">\n'
            f'  <path fill="{left}" d="{L}"/>\n  <path fill="{right}" d="{R}"/>\n'
            f'  <path fill="{key}" stroke="{ring}" stroke-width="2.5" stroke-linejoin="round" d="{K}"/>\n</svg>\n')
Y="#E2B33C"
sets={"moss":("#1F5C46","#2E7D5E","#5FAE8C","#8ED0B0"),
      "teal":("#1F5C46","#2A7F78","#5FAE8C","#7FCBC3"),
      "sage":("#1F5C46","#3F8C5A","#5FAE8C","#9CD3A6")}
for name,(l,r,dl,dr) in sets.items():
    open(f"arch-{name}.svg","w").write(arch(l,r,Y,l))
    open(f"arch-{name}-dark.svg","w").write(arch(dl,dr,Y,"#16211D"))
