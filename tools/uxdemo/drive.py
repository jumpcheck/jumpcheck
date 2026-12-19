import json, os, re, subprocess, sys, shutil
U = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(U, 'bin')
os.chdir(U)
W = lambda x: x.replace('/', chr(92))
T = []  # transcript: scenes
def scene(title, who, where, note=''):
    T.append({'title': title, 'who': who, 'where': where, 'note': note, 'items': []})
def run(argv, show=None, env=None, prompt='$', keep=True, note='', trim=0):
    exe = {'jumpcheck-ceremony': 'jumpcheck-ceremony.exe', 'jumpcheck-verify': 'jumpcheck-verify.exe',
           'simtoken': 'simtoken.exe'}.get(argv[0])
    full = [os.path.join(BIN, exe)] + argv[1:] if exe else argv
    e = dict(os.environ); e.update(env or {})
    p = subprocess.run(full, capture_output=True, text=True, env=e)
    out = shown = (p.stdout + p.stderr).rstrip('\n')
    if trim and len(out.splitlines()) > trim:  # trims the screen only; the caller gets everything
        n = len(out.splitlines())
        shown = '\n'.join(out.splitlines()[:trim]) + f'\n... ({n - trim} more lines)'
    if keep:
        T[-1]['items'].append({'prompt': prompt, 'cmd': show or ' '.join(argv), 'out': shown, 'code': p.returncode, 'note': note})
    return p.returncode, out
def say(text):  # a non-command beat: what the person does or says
    T[-1]['items'].append({'say': text})

shutil.rmtree('nkz', ignore_errors=True)
for f in os.listdir('.'):
    if f.startswith('jumpcheck-') and (f.endswith('.pub') or f.endswith('.sig')):
        os.remove(f)

scene('Day 0: Sanne prepares the plan', 'Sanne, MSP engineer (Delta IT)', 'admin workstation, Delta office')
run(['jumpcheck-ceremony', 'plan', '-dir', 'nkz', '-profile', 'customer-sites', '-label', 'Noordkust Zuivel',
     '-customer', 'Noordkust', '-log-host', 'logs.noordkust.nl'],
    show="jumpcheck-ceremony plan -dir nkz -profile customer-sites -label 'Noordkust Zuivel' -customer Noordkust -log-host logs.noordkust.nl")
subprocess.run([sys.executable, 'fill.py', 'nkz/plan.json'], check=True)
say('Sanne fills in plan.json with Ingrid: names, devices, nodes, witnesses (about 20 minutes, in an editor).')
run(['jumpcheck-ceremony', 'check', '-dir', 'nkz'])

# keys
scene('Day 0: Sanne asks for the keys', 'Sanne, MSP engineer (Delta IT)', 'admin workstation')
rc, keys = run(['jumpcheck-ceremony', 'keys', '-dir', 'nkz'])
say('Sanne mails each holder their own steps. Ingrid holds five keys:')
holders = re.findall(r'\(-holder ([a-z0-9-]+)\)', keys)
blocks = []
for hid in holders:
    rc, hk = run(['jumpcheck-ceremony', 'keys', '-dir', 'nkz', '-holder', hid], keep=(hid == 'ingrid'), trim=12)
    blocks += re.split(r'\n(?=[a-z-]+/[a-z0-9-]+:\n)', hk.split('\n', 1)[1])
detail = {'root/mark'}
for b in blocks:
    slot = b.splitlines()[0].rstrip(':')
    kind, sid = slot.split('/')
    pub = f'jumpcheck-{kind}-{sid}.pub'
    claim = f'nkz/keys/claims/{kind}-{sid}.txt'
    sk = '-t ed25519-sk' in b
    name = slot
    if slot in detail:
        scene('Day 0: Mark makes his root key', 'Mark, finance director (root key holder)', 'his own laptop, YubiKey in the USB port')
        say('Mark got his steps from Sanne by mail, with root-mark.txt attached. He plugs in his security key.')
    keep = slot in detail
    if slot == 'audit/audit':
        rc, o = run(['jumpcheck-ceremony', 'keys', '-audit-out', 'audit.key', '-audit-pub', pub], keep=False)
        run(['jumpcheck-ceremony', 'keys', '-dir', 'nkz', '-slot', slot, '-pub', pub], keep=False)
        continue
    run(['simtoken', 'pub', name, 'sk' if sk else 'soft', pub], keep=keep,
        show=f"ssh-keygen -t ed25519-sk -O verify-required -C 'jumpcheck {slot}' -f jumpcheck-{kind}-{sid}" if sk else f'ssh-keygen ... -f jumpcheck-{kind}-{sid}',
        note='simulated: the demo has no hardware token; ssh-keygen asks for the PIN and a touch here')
    args = ['jumpcheck-ceremony', 'keys', '-dir', 'nkz', '-slot', slot, '-pub', pub]
    if 'send the holder' in b:
        run(['simtoken', 'sign', name, 'sk' if sk else 'soft', 'jumpcheck-keyclaim-v1', claim, claim + '.sig'], keep=keep,
            show=f'ssh-keygen -Y sign -n jumpcheck-keyclaim-v1 -f jumpcheck-{kind}-{sid} {kind}-{sid}.txt',
            note='simulated token: PIN and touch')
        args += ['-claim', claim + '.sig']
    if keep:
        rc, o = run(['jumpcheck-ceremony', 'show', claim], keep=False)
        T[-1]['items'].append({'prompt': '$', 'cmd': f'type {kind}-{sid}.txt', 'out': open(claim, encoding='utf-8').read().rstrip(), 'code': 0, 'note': 'what Mark signs'})
    if keep:
        say('Mark mails jumpcheck-root-mark.pub and root-mark.txt.sig back. Sanne collects them:')
        scene('Day 0: Sanne collects Mark\'s key', 'Sanne, MSP engineer (Delta IT)', 'admin workstation')
    rc, o = run(args, keep=keep, show=' '.join(args))
    if rc not in (0, 3):
        print('COLLECT FAIL', slot, o); sys.exit(1)

scene('Day 0: Sanne checks that every key is in', 'Sanne, MSP engineer (Delta IT)', 'admin workstation')
run(['jumpcheck-ceremony', 'keys', '-dir', 'nkz'])
scene('Day 0, genesis ceremony: Sanne makes the genesis', 'Sanne, MSP engineer (Delta IT)', 'meeting room at Noordkust HQ, screen shared; Mark, Ingrid and Ruud present')
rc, out = run(['jumpcheck-ceremony', 'manifest', '-dir', 'nkz'])
G = open('nkz/genesis.txt', encoding='utf-8').read().strip()
GE = {'JUMPCHECK_GENESIS': G}
ns = re.search(r'-n (\S+)', out).group(1)

scene('Genesis ceremony: Mark checks and signs on his own laptop', 'Mark, finance director (root key holder)', 'his own laptop; Sanne copied 0001.json to a USB stick')
run(['jumpcheck-ceremony', 'show', '-key', 'jumpcheck-root-mark.pub', 'nkz/manifests/0001.json'], show='jumpcheck-ceremony show -key jumpcheck-root-mark.pub 0001.json', env=GE)
say('Sanne reads the digest aloud from the shared screen. Mark compares it group by group with his own screen: it matches.')
run(['simtoken', 'sign', 'root/mark', 'sk', ns, 'nkz/manifests/0001.json', 'nkz/manifests/0001.json.mark.sig'],
    show=f'ssh-keygen -Y sign -n {ns} -f jumpcheck-root-mark < 0001.json > 0001.json.mark.sig',
    note='simulated token: Enter PIN for ED25519-SK key, then touch')
for who in ('ingrid', 'ruud'):
    run(['simtoken', 'sign', 'root/' + who, 'sk', ns, 'nkz/manifests/0001.json', f'nkz/manifests/0001.json.{who}.sig'], keep=False)

scene('Genesis ceremony: Sanne collects the signatures', 'Sanne, MSP engineer (Delta IT)', 'meeting room, screen shared')
run(['jumpcheck-ceremony', 'collect', '-dir', 'nkz'], env=GE)
say('Sanne forgets the pin on her next command:')
run(['jumpcheck-ceremony', 'collect', '-dir', 'nkz'], env={'JUMPCHECK_GENESIS': ''})

scene('Day 1: Sanne enrols the four nodes', 'Sanne, MSP engineer (Delta IT)', 'SSH session on each node host, then the admin workstation')
nodes = [('edge-1', '203.0.113.10'), ('edge-2', '10.10.0.11'), ('lly-1', '10.20.0.10'), ('emm-1', '10.30.0.10')]
def member(nid, ip, keep):
    return run(['jumpcheck-ceremony', 'member', '-node', nid, '-host-key', f'host-{nid}.pub', '-log-key', f'log-{nid}.pub',
                '-listen', ip + ':22', '-egress', ip, '-out', f'nkz/members/{nid}.json'], keep=keep, prompt=f'root@{nid}#',
               show=f'jumpcheck-ceremony member -node {nid} -host-key /etc/jumpcheck/host.pub -log-key /etc/jumpcheck/log.pub -listen {ip}:22 -egress {ip} -out {nid}.json')
for i, (nid, ip) in enumerate(nodes):
    run(['simtoken', 'pub', 'host-' + nid, 'soft', f'host-{nid}.pub'], keep=False)
    run(['simtoken', 'pub', 'log-' + nid, 'soft', f'log-{nid}.pub'], keep=False)
    rc, _ = member(nid, ip, i == 0)
    if rc != 0:
        say('Sanne had copied 203.0.113.10 from the install guide example. The node host refuses it on the spot and says which field; she types the real address.')
        member(nid, '10.10.0.10', True)
say('Sanne copies the four member files to nkz/members/ on her workstation.')
rc, out = run(['jumpcheck-ceremony', 'topology', '-dir', 'nkz'], env=GE)
m = re.search(r'-n (\S+)', out)
tns = m.group(1) if m else 'jumpcheck-topology-v1'
tfile = sorted(f for f in os.listdir('nkz/topologies') if re.fullmatch(r'\d{4}\.json', f))[-1]
scene('Day 1: Sanne signs the topology with her own key', 'Sanne, MSP engineer (Delta IT)', 'admin workstation, YubiKey')
run(['jumpcheck-ceremony', 'show', 'nkz/topologies/' + tfile], env=GE, show='jumpcheck-ceremony show nkz/topologies/' + tfile)
run(['simtoken', 'sign', 'topology/sanne', 'sk', tns, 'nkz/topologies/' + tfile, f'nkz/topologies/{tfile}.sanne.sig'],
    show=f'ssh-keygen -Y sign -n {tns} -f jumpcheck-topology-sanne < nkz/topologies/{tfile} > nkz/topologies/{tfile}.sanne.sig',
    note='simulated token: PIN and touch')
run(['jumpcheck-ceremony', 'collect', '-dir', 'nkz'], env=GE)

scene('Day 2: Sanne and Ingrid write the access policy', 'Sanne (keyboard) and Ingrid (OT manager, reads along)', 'Ingrid\'s office, one laptop')
run(['jumpcheck-ceremony', 'compile', '-dir', 'nkz', '-example'], env=GE)
POL = open('policy.toml', encoding='utf-8').read() if os.path.exists('policy.toml') else None
if POL:
    open('nkz/policy/fleet.toml', 'w', encoding='utf-8').write(POL)
    say('They replace the example with Noordkust\'s rules: Brinkmann engineers may reach the line PLCs in Lelystad and Emmen with an approval by Ingrid or Pieter.')
run(['jumpcheck-ceremony', 'compile', '-dir', 'nkz'], env=GE)

scene('Day 2: Sanne writes the ceremony record for Ruud', 'Sanne, MSP engineer (Delta IT)', 'admin workstation')
run(['jumpcheck-ceremony', 'record', '-dir', 'nkz', '-kind', 'genesis', '-present', 'Mark,Ingrid,Ruud,Sanne',
     '-note', 'Genesis at Noordkust HQ; digest read aloud and confirmed by all three root holders.'], env=GE)

json.dump(T, open('transcript.json', 'w', encoding='utf-8'), indent=1)
print('ok', len(T))
