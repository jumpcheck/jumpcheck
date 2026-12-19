import json, subprocess, os
T = json.load(open('transcript.json', encoding='utf-8'))
G = 'sha256:660b8c040b473366968d6187d2726bf4a3f65294e805802a6acaa8fb54a72ef3'
bad = G[:-4] + '2ef4'  # the last group mistyped
P = 'meyer@certa-laptop:~/audit-2026$'
def run(args, show):
    p = subprocess.run([os.path.join('bin', 'jumpcheck-verify.exe')] + args, capture_output=True, text=True)
    return {'prompt': P, 'cmd': show, 'out': (p.stdout + p.stderr).rstrip(), 'code': 0 if p.stdout.startswith('accept') else 1, 'note': ''}
T.append({'title': 'Yearly audit: Dr. Meyer verifies the evidence offline', 'who': 'Dr. Meyer, external auditor (Certa Audit)',
          'where': 'her own laptop, no network; the bundle came on a USB stick, the pin by phone from Ruud (demo bundle from the test generator, not the Noordkust fleet)', 'items': [
    {'say': 'Ruud reads the pin to her over the phone. She types it, and gets the last group wrong.'},
    run(['bundle', '-genesis', bad, 'bundle/auditor-bundle'], f'jumpcheck-verify bundle -genesis {bad} auditor-bundle'),
    {'say': 'She reads the 16 groups back to Ruud, finds the typo in the last group, and runs it again.'},
    run(['bundle', '-genesis', G, 'bundle/auditor-bundle'], f'jumpcheck-verify bundle -genesis {G} auditor-bundle')]})
json.dump(T, open('transcript.json', 'w', encoding='utf-8'), indent=1)
print(T[-1]['items'][1]['out'])
