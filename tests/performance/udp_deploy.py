import argparse
import hashlib
import json
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from udp_guest import ROOT, RULES
from udp_pass import digest, plan, require, scenarios

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PAIR = RULES.parent / 'evidence-v6'
SERVER = REPO / 'Build/issue34/miga_server/bin/x64/Release/miga_server'
DRIVER = REPO / 'Artifacts/wt-miga1/lab/Windows.Packet.Filter.3.6.2.1.x64.msi'
PINNED = {SERVER: '9d08dd528a3e1b1c82b4d42cd3a9664166cd04cec9f7905e0d4828892806018b',
          DRIVER: '9c388c0b7f189f7fa98720bae2caecf7d64f30910838b80b438ecf8956b8502c'}
LINUX = (SERVER, HERE.parent / 'e2e/dualstack_lab.py', HERE / 'udp_server.py')
WIN = (HERE / 'guest.ps1', HERE / 'scenarios.ps1', HERE / 'udp_install.ps1', DRIVER)
FILES = ('miga_client.exe', 'WinDivert.dll', 'WinDivert64.sys', 'NDISAPI-LICENSE.txt')
HOST = '192.0.2.130'
GATEWAY = '192.0.2.129'
DIRECT = '192.88.99.10'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def recipes():
    result = {}
    targets = iter(range(40, 90))
    resolver_ips = {'dns-old-resolver': '198.51.100.233', 'dns-new-resolver': '198.51.100.234',
                    'dns-late-resolver': '198.51.100.235'}
    for number, (name, case) in enumerate(scenarios().items(), 1):
        group = case['facts'].get('transition')
        fragmented = bool(case['order'])
        kind = name.rsplit('-', 1)[0] if fragmented else name
        dns = kind.startswith(('dns-', 'domain-'))
        protected = group or kind.startswith(('server-', 'tunnel', 'protected-', 'malformed',
                                              'overcapture-', 'fallback-', 'capture-'))
        addr = GATEWAY if protected else DIRECT
        if kind in ('capture-lost', 'capture-recovered'):
            addr = '198.51.100.230'
            dns = True
        if (kind.startswith('flow-') and kind != 'flow-close') or kind in ('dns-release-300s', 'dns-renew-299s', 'dns-still-shared-301s'):
            addr = '198.51.100.' + str(number)
        if kind == 'startup':
            addr = GATEWAY
        if kind == 'full' or group == 'full':
            addr = '10.253.0.53'
        if kind in ('direct', 'direct-transition'):
            addr = '192.88.99.11'
        if kind == 'overcapture-shared':
            addr = DIRECT
        if group in ('batch-delete-reacquire', 'urgent-add') and 16 <= case['facts']['sequence'] < 48:
            addr = '198.51.100.70' if group == 'batch-delete-reacquire' else '198.51.100.102'
        if kind == 'dns-tunnel':
            addr = '192.88.99.9'
        if kind == 'dns-unknown':
            addr = '198.51.100.231'
        if kind == 'dns-private':
            addr = '10.253.0.53'
        if kind in ('server-backup', 'server-new'):
            addr = '192.0.2.133'
        if kind == 'dns-internal-wrong-source':
            addr = '198.51.100.232'
        addr = resolver_ips.get(kind, addr)
        probe_dns = bool(dns and not group and kind.startswith(('dns-', 'domain-')))
        if kind == 'dns-unknown':
            answer = '192.88.99.' + {'123': '35', '231': '36', '': '37'}[case['order']]
        elif kind.startswith('domain-'):
            answer = '2001:db8:18:2::9' if kind == 'domain-AAAA' else '192.88.99.' + str(number)
        elif probe_dns:
            answer = f'192.88.99.{next(targets)}'
        else:
            answer = DIRECT
        tcp = kind == 'tcp-free-control'
        remote_port = 42522 if kind.startswith('flow-') and kind != 'flow-close' else 53 if dns else 42519
        if kind in ('dns-still-shared-301s', 'shared-released'):
            addr, remote_port, probe_dns = '198.51.100.45', 42519, False
        result[name] = dict(id=name, kind=kind, group=group, port=31000 + number, ipId=10000 + number,
                            remote=addr, answer=answer, remotePort=remote_port, probeDns=probe_dns, order=case['order'],
                            protocol=6 if tcp else 17, sequence=case['facts'].get('sequence'))
    require(result['ownerless-direct']['port'] == 31020, 'owner fixture no longer matches client')
    for i, seconds in enumerate((1199, 1200, 1201), 46):
        r = result[f'flow-{seconds}s']
        require((r['port'], r['remote'], r['remotePort']) == (31000 + i, f'198.51.100.{i}', 42522),
                'timer fixture no longer matches client')
    return result


def match(row):
    if row['kind'] == 'dns-tunnel':
        return dict(src=GATEWAY, dst=HOST, proto=17, outer=True)
    if row['kind'] == 'capture-lost' and row.get('inject'):
        return dict(src=HOST, dst=row['remote'], sport=row['port'], dport=53, proto=17)
    if row['kind'] == 'outbound':
        return dict(src=HOST, dst=DIRECT, sport=row['port'], dport=42519, proto=17)
    if row['protocol'] == 6:
        return dict(src=DIRECT, dst=HOST, proto=6, sport=42519, dport=row['port'], dataOnly=True)
    return dict(src=row['remote'], dst=HOST, proto=17, ipId=row['ipId'])


def manifests():
    for path, expected in PINNED.items():
        require(sha(path) == expected, 'unexpected binary ' + path.name)
    lines = (PAIR / 'SHA256SUMS').read_text(encoding='ascii').splitlines()
    hashes = {mode: {f: sha(PAIR / mode / f) for f in FILES} for mode in ('B', 'C')}
    for mode, files in hashes.items():
        for f, value in files.items():
            require(f'{value}  {mode}/{f}' in lines, 'changed pair ' + f)
    require(hashes['B'][FILES[0]] != hashes['C'][FILES[0]], 'identical builds')
    require(all(hashes['B'][f] == hashes['C'][f] for f in FILES[1:]), 'driver mismatch')
    config = dict(transport='3.0', index=6, source=HOST, gateway=GATEWAY, cases=recipes())
    inputs = (*LINUX, *WIN, RULES, HERE.parent / 'e2e/dualstack.py',
              HERE.parent / 'e2e/windows_dualstack.py', HERE / 'build-udp-pair.ps1', *(HERE / f for f in (
        'udp_deploy.py', 'udp_evidence.py', 'udp_guest.py', 'udp_guest.ps1', 'udp_peer.py', 'udp_functional.py',
        'udp_pass.py', 'lab.py', 'UdpFunctionalLab.h', 'UdpEvents.h', 'UdpReference.h', 'udp_rules.cpp')))
    bench = dict(files={p.name: sha(p) for p in inputs}, shared={f: hashes['B'][f] for f in FILES[1:]},
                 isolation='lab.machines', versions=['1.4.3.0', '1.4.4.0'])
    return hashes, config, bench


def prepare(folder):
    hashes, config, bench = manifests()
    p = plan(uuid4().hex, hashes['B'][FILES[0]], hashes['C'][FILES[0]], digest(config), digest(bench))
    root = folder / 'udp-pass' / p['series']
    root.mkdir(parents=True, exist_ok=False)
    for name, data in [('plan', p), ('bench', bench), ('settings', config), ('builds', hashes)]:
        (root / (name + '.json')).write_text(json.dumps(data, indent=2), encoding='utf-8', newline='\r\n')
    print(root, digest(p))
    return root


def preflight(p, folder=None):
    hashes, config, bench = manifests()
    if folder is not None:
        for name, expected in [('bench', bench), ('settings', config), ('builds', hashes)]:
            require(json.loads((folder / (name + '.json')).read_text(encoding='utf8')) == expected,
                    'changed manifest ' + name)
    require([p['baseline'], p['candidate']] == [hashes[m][FILES[0]] for m in ('B', 'C')],
            'wrong pair')
    require(p['bench'] == digest(bench) and p['config'] == digest(config), 'inputs changed')


class Scenarios:
    def __init__(self, identity, guests, cases):
        self.identity = identity
        self.guests = guests
        self.cases = cases
        self.lock = threading.Lock()
        self.previous_seed = 0
        self.armed = set()
        self.shared_id = uuid4().hex

    def command(self, command):
        with self.lock:
            return self.guests.dispatch(command)

    def prepare_case(self, name, order):
        r = self.cases[name]
        require(r['order'] == order, 'fragment order')
        ready = self.command(f"Initialize-MigaCase '{name}'")
        spec = dict(interface='enp0s3', match=match(dict(r, inject=self.identity['mode'] == 'UDP')),
                    windowMs=45000 if name == 'domain-late' else 30000)
        if name == 'unsolicited-cold':
            require(ready['id'] == name, 'wrong startup case')
            spec['started'] = ready['started']
        if name in ('server-old', 'server-old-live'):
            require(ready['id'] == name, 'wrong server transition')
            spec['serverChange'] = ready['serverChange']
        return spec

    def prepare_series(self, kind, names):
        require(all(self.cases[n]['group'] == kind for n in names), 'wrong group')
        self.command(f"Initialize-MigaCase '{names[0]}'")
        return dict(interface='enp0s3', matches={n: match(self.cases[n]) for n in names}, windowMs=90000)

    def seed(self, name):
        r = self.cases[name]
        with self.lock:
            if not self.armed:
                self.guests.dispatch('Initialize-MigaTimers')
            require(name not in self.armed, 'timer already armed')
            delay = self.previous_seed + 5 - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            start = self.guests.dispatch(f"Start-MigaTimer '{name}' '{self.shared_id}'")
            self.previous_seed = time.monotonic()
            self.armed.add(name)
        require(start['id'] == name, 'timer identity')
        return name, str(r['port']) + '/' + r['remote'], start['origin']

    def prepare_timer(self, token):
        return dict(interface='enp0s3', match=match(self.cases[token]))

    def extension(self, token, deadline):
        require(token == 'dns-renew-299s', 'renewal')
        return self.command(f"Read-MigaRenewal {int(deadline)}")

    def close(self, token):
        require(token in self.cases, 'timer key')
        with self.lock:
            self.guests.dispatch(f"Stop-MigaTimer '{token}' '{self.shared_id}'")
            self.armed.remove(token)
            if not self.armed:
                self.guests.dispatch('Close-MigaTimers')


@contextmanager
def provision(identity, root, logs, guests):
    from dualstack import background
    lab = guests.lab
    hashes, config, bench = manifests()
    mode = {'B1': 'B', 'UDP': 'C'}[identity['mode']]
    actual = dict(identity, build=hashes[mode][FILES[0]], config=digest(config), bench=digest(bench))
    require(actual == identity, 'input mismatch')
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        cases = folder / 'cases.json'
        cases.write_text(json.dumps(config['cases']), encoding='ascii')
        files = (*LINUX, cases)
        cmd = ('set -eu; umask 077; cd /root/miga253; ' +
               ''.join(f'head -c {p.stat().st_size} > {p.name}; ' for p in files) +
               ''.join(f'echo "{sha(p)}  {p.name}" | sha256sum -c - >/dev/null; ' for p in files) +
               'chmod 700 miga_server; ip link set enp0s3 up; python3 -Bu udp_server.py')
        with background(lab.SSH + [cmd]) as (proc, output):
            for f in files:
                proc.stdin.write(f.read_bytes())
            proc.stdin.flush()
            invite = folder / 'invite'
            reserve = folder / 'reserve'
            alternate = folder / 'alternate'
            _, first, second, third = output.until('READY ', 75)[-1].split()
            invite.write_text(first, encoding='ascii')
            reserve.write_text(second, encoding='ascii')
            alternate.write_text(third, encoding='ascii')
            staged = (*WIN, *(PAIR / mode / f for f in FILES), cases, invite, reserve, alternate)
            checks = []
            for file in staged:
                destination = ROOT + '\\' + file.name
                lab.guest(lab.GUEST, 'copyto', file, destination)
                checks.append(f"if ((Get-FileHash -LiteralPath '{destination}').Hash -ne '{sha(file)}')"
                              " {throw 'copy mismatch'}")
            invite.unlink()
            reserve.unlink()
            alternate.unlink()
            version = bench['versions'][int(mode == 'C')]
            lines = guests.windows(';'.join(checks) + f"; & '{ROOT}\\udp_install.ps1' -Hash {actual['build']} -Version {version}")
            build, = [line for line in lines if line.startswith('BUILD ')]
            require(build.lower().endswith(actual['build']), 'guest binary')
            require(output.until('ACTIVE ', 45)[-1] == 'ACTIVE 3.0', 'wrong transport')
            (root / 'guest-environment.txt').write_text('\n'.join(
                line for line in lines if line.startswith(('BUILD ', 'ENV ', 'DRIVER '))), encoding='utf-8')
            try:
                yield Scenarios(actual, guests, config['cases'])
            finally:
                if proc.poll() is None:
                    proc.stdin.write(b'STOP\n')
                    proc.stdin.flush()
                    output.until('STOPPED', 35)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--prepare', required=True, type=Path)
    prepare(parser.parse_args().prepare)
