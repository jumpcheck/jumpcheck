"""Jumpcheck master mark: the two-party stone arch. Large cut (with joints) and small cut (<= 32 px, solid halves)."""
import math
def P(cx,cy,r,a): a=math.radians(a); return (cx+r*math.cos(a), cy-r*math.sin(a))
f=lambda p:"%.2f %.2f"%p
def sector(cx,cy,r1,r2,a1,a2):
    p1=P(cx,cy,r2,a1); p2=P(cx,cy,r2,a2); p3=P(cx,cy,r1,a2); p4=P(cx,cy,r1,a1)
    return f"M{f(p1)} A{r2} {r2} 0 0 1 {f(p2)} L{f(p3)} A{r1} {r1} 0 0 0 {f(p4)} Z"
CX,CY,R1,R2=32,34,13.5,26
KA,KB=109,71                      # keystone wedge angles (slightly wider than before)
def key(ring):
    k=[P(CX,CY,R2+5,KA),P(CX,CY,R2+5,KB),P(CX,CY,R1-1.5,KB),P(CX,CY,R1-1.5,KA)]
    return f'  <path fill="#E2B33C" stroke="{ring}" stroke-width="2.5" stroke-linejoin="round" d="M'+" L".join(f(p) for p in k)+' Z"/>\n'
def large(a,b,ring,gap=3.0):
    g=gap/2
    L=f"{sector(CX,CY,R1,R2,180,144+g)} {sector(CX,CY,R1,R2,144-g,KA)} M6 {CY+gap} H{CX-R1:.1f} V60 H6 Z"
    R=f"{sector(CX,CY,R1,R2,KB,36+g)} {sector(CX,CY,R1,R2,36-g,0)} M{CX+R1:.1f} {CY+gap} H58 V60 H{CX+R1:.1f} Z"
    return head()+f'  <path fill="{a}" d="{L}"/>\n  <path fill="{b}" d="{R}"/>\n'+key(ring)+"</svg>\n"
def small(a,b,ring):
    # solid halves: arch quarter and pier in one piece each, no joints
    L=f"M6 60 V{CY} A{R2} {R2} 0 0 1 {f(P(CX,CY,R2,KA))} L{f(P(CX,CY,R1,KA))} A{R1} {R1} 0 0 0 {CX-R1:.1f} {CY} V60 Z"
    R=f"M58 60 V{CY} A{R2} {R2} 0 0 0 {f(P(CX,CY,R2,KB))} L{f(P(CX,CY,R1,KB))} A{R1} {R1} 0 0 1 {CX+R1:.1f} {CY} V60 Z"
    return head()+f'  <path fill="{a}" d="{L}"/>\n  <path fill="{b}" d="{R}"/>\n'+key(ring)+"</svg>\n"
head=lambda:'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="Jumpcheck">\n'
LIGHT=("#1F5C46","#246B6E","#1F5C46"); DARK=("#5FAE8C","#6DBBB5","#16211D")
open("../mark.svg","w").write(large(*LIGHT)); open("../mark-dark.svg","w").write(large(*DARK))
open("../mark-small.svg","w").write(small(*LIGHT)); open("../mark-small-dark.svg","w").write(small(*DARK))
