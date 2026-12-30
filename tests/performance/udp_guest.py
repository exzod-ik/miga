import base64
import hashlib
import ipaddress
import json
import re
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from udp_pass import digest, require, unique, scenarios


HERE = Path(__file__).resolve().parent
ROOT = r'C:\Program Files\MIGA-253'
RULES = HERE.parents[1] / 'Build' / 'udp-functional' / 'udp_rules.exe'
FAULTS = {'set-failure', 'read-failure', 'mode-failure', 'limit', 'partial-install', 'initial-read-failure', 'initial-mismatch'}
FIELDS = ('proto', 'ipId', 'offset', 'src', 'dst', 'sport', 'dport', 'size', 'ttl')


def check_hit(receipt, kind):
    require(receipt['kind'] == kind and receipt['cleared'] is True and receipt['hits'],
            kind + ': missing injection receipt')
    for hit in receipt['hits']:
        require(re.fullmatch(r'\d+\t' + re.escape(kind), hit), kind + ': wrong injection')


def match_frame(line, packet, outbound):
    parts = list(map(int, line.split('\t')))
    require(len(parts) == 12, 'bad capture record')
    _, _, sent, *values = parts
    values[3:5] = [str(ipaddress.IPv4Address(addr)) for addr in values[3:5]]
    return sent == int(outbound) and values == [packet[k] for k in FIELDS]


def action(window, packet, outbound):
    left, right = window['before'], window['after']
    require(left and len(left) == len(right), 'changed table')
    direction = 'tx' if outbound else 'rx'
    hits = []
    closed = set()
    for i, (a, b) in enumerate(zip(left, right)):
        require(all(a[k] == b[k] for k in ('key', 'adapter', 'reset', 'action')), 'changed rule')
        delta = b[direction] - a[direction]
        require(delta >= 0, 'counter reset')
        if a['adapter'] in closed:
            continue
        key = a['key']
        if len(key) == 296 and a['action'] == 3 and key[16:56] == '0300000003000000010000000100000004000000' and key[80:84] == '0008':
            closed.add(a['adapter'])
        require(delta in (0, 1), 'non-isolated counter')
        if delta:
            hits.append((i, a, b))
    require(len(hits) == 1, 'ambiguous rule')
    index, a, b = hits[0]
    require(a['action'] in (1, 3), 'unexpected driver action')
    captured = sum(match_frame(line, packet, outbound) for line in window['captured'])
    require(captured == int(a['action'] == 3), 'capture disagrees with counters')
    return dict(rule=str(index) + '-' + digest(a['key']), path='R' if captured else 'P',
                before=a[direction], after=b[direction], captured=bool(captured), isolated=True)


def assemble(raw, mode):
    name = raw['id']
    evidence = dict(raw['evidence'])
    require(evidence['wire']['id'] == name, name + ': wrong wire ID')
    frames = evidence['wire']['packets']
    windows = evidence['windows']
    actions = []
    if raw['result'] == 'held':
        require(mode == 'UDP' and name == 'capture-lost' and not frames and not windows,
                name + ': unexpected held packet')
        check_hit(evidence['fault'], name)
        path = 'blocked'
    else:
        require(len(frames) == len(windows) == (len(raw['order']) or 1), name + ': missing fragment')
        if raw['order']:
            require(len({(p['src'], p['dst'], p['proto'], p['ipId']) for p in frames}) == 1,
                    name + ': mixed datagram')
            offsets = [p['offset'] for p in frames]
            require(len(set(offsets)) == 3 and min(offsets) == 0 and
                    ''.join(str(sorted(offsets).index(x) + 1) for x in offsets) == raw['order'],
                    name + ': fragment order')
        for window, packet in zip(windows, frames):
            if 'ipValid' in packet:
                require(packet['ipValid'] and 0 < packet['ttl'] <= 255, name + ': IPv4 integrity')
                if packet['proto'] == 17:
                    require(packet['udpValid'], name + ': UDP integrity')
            require(window['id'] == name and type(packet['outgoing']) is bool, name + ': window')
            actions.append(action(window, packet, not packet['outgoing']))
        path = ''.join(a['path'] for a in actions)
    if raw.get('capture') == 'full':
        require(windows and all(r['full'] is True for w in windows for r in w['before'] + w['after']),
                name + ': unconfirmed fallback')
    evidence['driver'] = dict(id=name, actions=actions)
    row = dict(raw, evidence=evidence, path=path, received=evidence['receiver']['count'],
               route=evidence['client']['nextRoute'])
    if evidence['client'].get('schema') == 2:
        from udp_evidence import validate
        evidence.setdefault('application', evidence['receiver'])
        if name not in ('dns-bootstrap', 'dns-internal-disabled-port'):
            require(evidence['application'] == evidence['receiver'], 'changed application observation')
        row['received'] = evidence['application']['count']
        validate(row, mode)
    if row['result'] == 'delivered':
        row['packet'] = digest(evidence['receiver']['normalized'])
    return row


def verify_raw(row, mode):
    require(digest(assemble(row, mode)) == digest(row), row['id'] + ': derived fields disagree')
    if mode == 'UDP' and row['facts'].get('transition') in FAULTS and 16 <= row['facts']['sequence'] < 48:
        check_hit(row['evidence']['fault'], row['facts']['transition'])


class ReferenceCleanupError(Exception):
    pass


class GuestCollectors:
    def __init__(self, lab, mode, root=None):
        self.root = root
        self.lab = lab
        self.mode = mode

    def retain(self, name, row):
        if self.root is not None:
            require(re.fullmatch('[a-zA-Z0-9-]{1,96}', name), 'invalid evidence name')
            with (self.root / 'raw' / (name + '.json')).open('x', encoding='utf-8', newline='\r\n') as stream:
                json.dump(row, stream, allow_nan=False)

    def stage(self):
        (self.root / 'raw').mkdir()
        command = f"New-Item -ItemType Directory -Path '{ROOT}' -ErrorAction Stop | Out-Null"
        self.lab.powershell(self.lab.GUEST, command)
        for file in (RULES, HERE / 'udp_guest.ps1'):
            path = ROOT + '\\' + file.name
            self.lab.guest(self.lab.GUEST, 'copyto', file, path)
            sha = hashlib.sha256(file.read_bytes()).hexdigest()
            self.lab.powershell(self.lab.GUEST,
                f"if ((Get-FileHash -LiteralPath '{path}').Hash -ne '{sha}') {{throw 'copy'}}")
        src = (HERE / 'udp_peer.py').read_bytes()
        setup = 'set -eu; umask 077; mkdir /root/miga253; cd /root/miga253; cat > udp_peer.py; sha256sum udp_peer.py'
        out = subprocess.run(self.lab.SSH + [setup], input=src, capture_output=True, check=True, timeout=30)
        require(out.stdout.split()[0].decode() == hashlib.sha256(src).hexdigest(), 'peer copy')

    def windows(self, script):
        return self.lab.powershell(self.lab.GUEST, f". '{ROOT}\\udp_guest.ps1'; " + script)

    def dispatch(self, command):
        script = (f". '{ROOT}\\scenarios.ps1'; $obs = {command}; "
                  "$data=ConvertTo-Json -InputObject $obs -Depth 24 -Compress; "
                  "'OBS '+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($data))")
        lines = [s for s in self.windows(script) if s.startswith('OBS ')]
        require(len(lines) == 1, 'guest observation missing')
        return json.loads(base64.b64decode(lines[0][4:], validate=True), object_pairs_hook=unique)

    def reference_case(self, command):
        guarded = ("& { try { " + command + " } catch { "
                   "if ($script:Reference -or (Test-Path -LiteralPath \"$script:MigaProbeRoot\\reference.txt\" -ErrorAction Stop)) { throw }; "
                   "@{cleanFailure=$_.Exception.Message} } }")
        try:
            result = self.dispatch(guarded)
        except Exception as exc:
            raise ReferenceCleanupError(f'Unconfirmed reference cleanup: {exc}') from exc
        if 'cleanFailure' in result:
            raise RuntimeError(result['cleanFailure'])
        return result

    def preserve_pktmon(self, name, trace):
        require(re.fullmatch('[0-9a-f]{32}', trace) and name in ('unsolicited-cold', 'unsolicited-direct'),
                'invalid trace request')
        directory = self.root / 'pktmon'
        directory.mkdir(exist_ok=True)
        guest = ROOT + '\\' + trace
        for extension in ('etl', 'txt'):
            if extension == 'txt':
                self.windows(f"$null = & \"$env:SystemRoot\\System32\\pktmon.exe\" etl2txt '{guest}.etl' "
                             f"--out '{guest}.txt' --verbose; if ($LASTEXITCODE) {{throw 'PktMon decode failed'}}")
            path = guest + '.' + extension
            local = directory / f'{name}-{trace}.{extension}'
            self.lab.guest(self.lab.GUEST, 'copyfrom', path, local)
            checksum = hashlib.sha256(local.read_bytes()).hexdigest()
            require(local.stat().st_size > 0, 'empty PktMon file')
            self.windows(f"if ((Get-FileHash -LiteralPath '{path}').Hash -ne '{checksum}') {{throw 'trace copy'}}")

    def case(self, name, order, spec, due=0):
        require(re.fullmatch('[A-Za-z0-9-]{1,96}', name) and order in ('', '123', '231'), 'bad ID')
        inject = self.mode == 'UDP' and name == 'capture-lost'
        require(type(due) is int and due >= 0, 'invalid deadline')
        request = dict(id=name, match=spec['match'], windowMs=20000 if due else spec['windowMs'])
        command = f"Invoke-MigaSingle '{name}' '{order}' -DueMs {due}" + (' -Inject' if inject else '')
        if name in ('server-old', 'server-old-live'):
            since = spec['serverChange']['since']
            require(type(since) is int and since > 0, 'invalid transition clock')
            command = f'& {{ $script:ServerChangeSince={since}; {command} }}'
        trace = uuid4().hex if name in ('unsolicited-cold', 'unsolicited-direct') else None
        if trace:
            command = f"Invoke-MigaMonitored '{name}' '{trace}'"
        try:
            with self.wire(spec['interface'], request) as wire:
                if name in ('tcp-protected-udp-free', 'udp-protected-tcp-free', 'tcp-free-control',
                            'translation-shared-release', 'overcapture-shared'):
                    result = self.reference_case(command)
                else:
                    result = self.dispatch(command)
        except Exception as exc:
            if trace:
                try:
                    self.preserve_pktmon(name, trace)
                except Exception as copy_error:
                    raise RuntimeError(f'{name}: probe and trace recovery failed: {copy_error}') from exc
            raise
        if 'started' in spec:
            result['observation']['evidence']['client']['started'] = spec['started']
        if 'serverChange' in spec:
            result['observation']['evidence']['client']['serverChange'] = spec['serverChange']
        self.retain(name, dict(windows=result, wire=wire))
        require(result['id'] == name, 'guest ID')
        row = result['observation']
        if trace:
            if row['result'] != 'delivered' or row['evidence']['receiver']['count'] != 1 or not row['integrity']:
                self.preserve_pktmon(name, trace)
            require(row['evidence']['client']['pktmon'] == trace, 'PktMon trace ID mismatch')
        require(row['evidence']['client'].get('schema') == 2, 'missing guest instrumentation')
        if name == 'dns-tunnel':
            from udp_evidence import select_outer, catalog
            row['evidence']['outer'] = wire['packets']
            wire = dict(wire, packets=select_outer(wire['packets'], row['evidence']['client'], catalog()[name]['port']))
        row['evidence'].update(windows=result['windows'], wire=wire, fault=result['fault'])
        return row

    def series(self, kind, names, inject, spec):
        require(re.fullmatch('[a-z-]+', kind) and names == [f'{kind}-{i:02}' for i in range(64)], 'series')
        require(inject == (self.mode == 'UDP' and kind in FAULTS), 'wrong injection')
        request = dict(id=kind, batch=[dict(id=n, match=spec['matches'][n]) for n in names],
                       windowMs=spec['windowMs'])
        cmd = (f"Invoke-MigaProbeSeries '{kind}' (0..63 | ForEach-Object {{'{kind}-' + $_.ToString('00')}}) "
               "{param($name) Send-MigaId $name '0'} {param($k) Enter-MigaTransition $k} "
               "{param($k) Exit-MigaTransition $k}" + (' -Inject' if inject else ''))
        with self.wire(spec['interface'], request) as wire:
            trace = self.dispatch(cmd)
        self.retain('series-' + kind, dict(windows=trace, wire=wire))
        rows = []
        for event in trace['rows']:
            name = event['id']
            row = event['observation']
            require(row['id'] == name, 'transition ID')
            require(row['evidence']['client'].get('schema') == 2, 'missing series instrumentation')
            row['evidence'].update(windows=event['windows'], wire=dict(id=name, packets=wire['batch'][name]))
            rows.append(row)
        trace['rows'] = rows
        return trace

    @contextmanager
    def wire(self, interface, request):
        from dualstack import background
        require(re.fullmatch('[a-zA-Z0-9_.-]{1,15}', interface) and not interface.startswith('-'),
                'interface')
        cmd = 'python3 -Bu /root/miga253/udp_peer.py ' + interface
        with background(self.lab.SSH + [cmd]) as (proc, output):
            proc.stdin.write((json.dumps(request) + '\n').encode())
            proc.stdin.flush()
            require(output.until('READY ', 15)[-1].strip() == 'READY ' + request['id'], 'wire not ready')
            result = {}
            yield result
            proc.stdin.write(('DONE ' + request['id'] + '\n').encode())
            proc.stdin.flush()
            line = output.until('WIRE ', request['windowMs'] / 1000 + 10)[-1]
            result.update(json.loads(line.split(' ', 1)[1]))
            require(result['id'] == request['id'], 'wire ID')


def pass_overlap(data, window, packet, incoming):
    from udp_evidence import catalog
    name = data['id']
    recipe = catalog()[name]
    receiver = data['evidence']['receiver']
    client = data['evidence']['client']
    if (scenarios()[name]['path'] != 'P' or recipe['protocol'] != 17 or recipe['order']
            or window['id'] != name or not data['released'] or data['mandatoryBypass']
            or not data['coverage'] or data['capture'] != 'split' or client['nextRoute'] != 'DIRECT'
            or receiver['count'] != 1 or receiver['id'] != name or not packet['outgoing']
            or not packet['ipValid'] or not packet['udpValid'] or packet['offset'] or packet['more']
            or packet['proto'] != 17 or packet['ipId'] != recipe['ipId'] or packet['dst'] != '192.0.2.130'
            or packet['src'] != recipe['remote'] or packet['sport'] != recipe['remotePort']
            or packet['dport'] != recipe['port']):
        return False
    if name in ('unsolicited-cold', 'unsolicited-direct') and client['seed'] is not False:
        return False
    expected = base64.b64encode(('M253:' + name).encode().ljust(96, b'.')).decode()
    if receiver['normalized'] != dict(id=name, payload=expected, source=packet['src'], port=packet['sport']):
        return False
    rx = [r for r in incoming if r[2] == 0]
    if len(rx) != 1 or rx[0][5] or rx[0][7] != 3221226114:
        return False
    if not any(e['op'] == 'tunnel-decode' and e['key'] == rx[0][6] and e['value'] == rx[0][4]
               and client['probeStart'] <= e['at'] <= client['observedAt'] for e in client['trace']):
        return False
    hits = []
    for a, b in zip(window['before'], window['after']):
        if any(a[k] != b[k] for k in ('key', 'reset', 'action', 'adapter')):
            return False
        if a['rx'] != b['rx']:
            if b['rx'] - a['rx'] != 1 or len(a['key']) != 296 or a['key'][152:154] != '11':
                return False
            hits.append(a)
    if len(hits) != 2 or hits[0]['adapter'] != hits[1]['adapter']:
        return False
    redirect, passed = hits
    return (redirect['action'] == 3 and redirect['key'][112:128] == 'c0000281ffffffff'
            and passed['action'] == 1 and passed['key'][96:104] == '04000000')


def control_overlap(raw, mode):
    single = 'rows' not in raw['windows']
    rows = [raw['windows']] if single else raw['windows']['rows']
    if not single and len(rows) != 64:
        return False
    found = False
    for item in rows:
        data = item['observation']
        packets = raw['wire']['packets'] if single else raw['wire']['batch'][item['id']]
        if (len(packets) != len(item['windows']) or not packets or data['result'] != 'delivered'
                or not data['integrity'] or data['evidence']['receiver']['count'] != 1):
            return False
        for window, packet in zip(item['windows'], packets):
            try:
                action(window, packet, False)
            except ValueError as exc:
                if str(exc) not in ('non-isolated counter', 'ambiguous rule'):
                    return False
                incoming = [list(map(int, line.split())) for line in window['captured']]
                if not any(r[2] == 0 and r[3] == 17 and r[6] == 3221226113 and
                           26010 <= r[8] <= 26019 and r[4] != packet['ipId'] for r in incoming):
                    return False
                matches = sum(match_frame(line, packet, False) for line in window['captured'])
                if single and mode == 'UDP' and scenarios()[data['id']]['path'] == 'P':
                    if (matches or len(packets) != 1 or raw['wire']['id'] != data['id']
                            or not pass_overlap(data, window, packet, incoming)):
                        return False
                elif matches != 1:
                    return False
                found = True
    return found


class Observed:
    def __init__(self, source, guests):
        self.guests = guests
        self.source = source
        self.identity = source.identity
        self.mode = self.identity['mode']

    def case(self, name, order):
        for attempt in range(3):
            try:
                return assemble(self.guests.case(name, order, self.source.prepare_case(name, order)), self.mode)
            except ValueError as exc:
                if str(exc) not in ('non-isolated counter', 'ambiguous rule') or attempt == 2:
                    raise
                raw = self.guests.root / 'raw' / (name + '.json')
                if not raw.is_file() or not control_overlap(json.loads(raw.read_text(encoding='utf8')), self.mode):
                    raise
                raw.rename(raw.with_suffix('.overlap-' + str(attempt + 1) + '.json'))
                print('REPEAT', name, 'control traffic', flush=True)

    def seed(self, name):
        token, key, origin = self.source.seed(name)
        return dict(handle=token, name=name, origin=origin, armed=time.monotonic()), key, origin

    def at_deadline(self, token, deadline):
        delay = (deadline - token['origin']) / 1000
        if time.monotonic() < token['armed'] + delay - 15:
            return None
        spec = self.source.prepare_timer(token['handle'])
        result = self.guests.case(token['name'], '', spec, deadline)
        return assemble(result, self.mode)

    def extension(self, token, deadline):
        if time.monotonic() < token['armed'] + (deadline - token['origin']) / 1000:
            return None
        return self.source.extension(token['handle'], deadline)

    def open_series(self, kind):
        return dict(kind=kind, names=[], boundaries=[])

    def enter(self, token):
        token['boundaries'].append(len(token['names']))

    def leave(self, token):
        token['boundaries'].append(len(token['names']))

    def emit(self, token, name):
        token['names'].append(name)

    def finish_series(self, token):
        require(token['boundaries'] == [16, 48] and len(token['names']) == 64, 'series schedule')
        kind = token['kind']
        inject = self.mode == 'UDP' and kind in FAULTS
        for attempt in range(3):
            try:
                return self.collect_series(kind, token, inject)
            except ValueError as exc:
                if str(exc) not in ('non-isolated counter', 'ambiguous rule') or attempt == 2:
                    raise
                raw = self.guests.root / 'raw' / ('series-' + kind + '.json')
                if not raw.is_file() or not control_overlap(json.loads(raw.read_text(encoding='utf8')), self.mode):
                    raise
                raw.rename(raw.with_suffix('.overlap-' + str(attempt + 1) + '.json'))
                print('REPEAT', kind, 'control traffic', flush=True)

    def collect_series(self, kind, token, inject):
        trace = self.guests.series(kind, token['names'], inject,
                                  self.source.prepare_series(kind, token['names']))
        if inject:
            check_hit(trace['fault'], kind)
        else:
            require(not trace.get('fault'), 'unexpected injection')
        require([r['id'] for r in trace['rows']] == token['names'], kind + ': sequence')
        if inject:
            for row in trace['rows'][16:48]:
                require(row['capture'] == 'full', kind + ': no fallback')
                row['evidence']['fault'] = trace['fault']
        trace['rows'] = [assemble(row, self.mode) for row in trace['rows']]
        return trace

    def close(self, token):
        if 'handle' in token:
            self.source.close(token['handle'])


def connect(provision):
    require(RULES.is_file(), 'build udp_rules.vcxproj first')

    @contextmanager
    def connected(identity, root, logs):
        import lab
        guests = GuestCollectors(lab, identity['mode'], root)
        guests.stage()
        (root / 'guest-v2').write_text(identity['plan'], encoding='ascii')
        with provision(identity, root, logs, guests) as source:
            yield Observed(source, guests)
    return connected
