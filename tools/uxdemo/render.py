import json, html, os, sys
T = json.load(open(sys.argv[1], encoding='utf-8'))
out = sys.argv[2]; os.makedirs(out, exist_ok=True)
BS = chr(92)
def prompt_for(scene, p):
    if p != '$':
        return p
    w = scene['who']
    if w.startswith('Mark'): return 'PS C:' + BS + 'Users' + BS + 'mark' + BS + 'Ceremony>'
    return 'PS C:' + BS + 'fleets>'
CSS = '''
body{margin:0;background:#d9dde1;font:15px/1.45 "Segoe UI",system-ui,sans-serif;color:#1d2329}
.wrap{width:1180px;padding:28px 32px 32px}
.cap{display:flex;gap:18px;align-items:baseline;margin:0 0 14px}
.cap h1{font-size:21px;font-weight:600;margin:0}
.cap .who{color:#4a5560}
.where{font-size:13.5px;color:#5c6670;margin:-8px 0 16px}
.term{background:#0f1419;border-radius:8px;box-shadow:0 6px 24px rgba(0,0,0,.25);overflow:hidden}
.bar{background:#262d34;color:#aeb7bf;font-size:12.5px;padding:7px 12px;display:flex;gap:7px;align-items:center}
.dot{width:11px;height:11px;border-radius:50%;background:#56606a;display:inline-block}
.bar span.t{margin-left:10px}
pre{margin:0;padding:14px 18px 18px;font:13px/1.5 Consolas,"Cascadia Mono",monospace;color:#d6dde3;white-space:pre-wrap;word-break:break-word}
.p{color:#7fd18b}.c{color:#ffffff;font-weight:600}.e{color:#ff9d8a}
.sim{display:block;color:#e8c46a;font-style:italic}
.say{background:#fffbe8;border-left:4px solid #c9a227;padding:9px 14px;margin:12px 0;font-size:14.5px;border-radius:3px}
.code{color:#8b96a0}
'''
for n, s in enumerate(T, 1):
    parts = [f'<!doctype html><meta charset="utf-8"><style>{CSS}</style><div class="wrap">',
             f'<div class="cap"><h1>{html.escape(s["title"])}</h1></div>',
             f'<div class="where"><b>{html.escape(s["who"])}</b> | {html.escape(s["where"])}</div>']
    buf = []
    def flush():
        if buf:
            parts.append('<div class="term"><div class="bar"><i class="dot"></i><i class="dot"></i><i class="dot"></i>'
                         f'<span class="t">{html.escape(s["who"].split(",")[0])}: terminal</span></div><pre>' + ''.join(buf) + '</pre></div>')
            buf.clear()
    for it in s['items']:
        if 'say' in it:
            flush(); parts.append(f'<div class="say">{html.escape(it["say"])}</div>'); continue
        pr = prompt_for(s, it['prompt'])
        buf.append(f'<span class="p">{html.escape(pr)}</span> <span class="c">{html.escape(it["cmd"])}</span>\n')
        if it.get('note', '').startswith('simulated'):
            buf.append(f'<span class="sim">[{html.escape(it["note"])}]</span>')
        if it['out']:
            cls = ' class="e"' if it['code'] not in (0, 3) else ''
            buf.append(f'<span{cls}>{html.escape(it["out"])}</span>\n')
        buf.append('\n')
    flush()
    parts.append('</div>')
    open(os.path.join(out, f'{n:02d}.html'), 'w', encoding='utf-8').write(''.join(parts))
print(len(T))
