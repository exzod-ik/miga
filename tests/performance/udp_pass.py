import argparse
import hashlib
import json
import re
from fractions import Fraction
from pathlib import Path
from uuid import uuid4

from aba import connection
from split import count, number


MODES = ('B1', 'UDP', 'B3')
LOADS = {'direct': (32, 0), 'mixed': (16, 16)}
CPU = ('cpu', 'service', 'dpc', 'irq')
COUNTS = ('directSent', 'tunnelSent', 'directReceived', 'tunnelReceived',
          'passPackets', 'redirectPackets', 'updates', 'duplicates', 'invalid')
METRICS = ('sec', 'background', 'p50', 'p95', 'p99', 'updateMs')
HEX = re.compile('[a-f0-9]{64}')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def scenarios():
    rows = {}

    def add(name, path='R', result='delivered', order='', exception='', **facts):
        rows[name] = dict(path=path, result=result, order=order, exception=exception, facts=facts)

    add('owned-direct', 'P', direct=True)
    add('unsolicited-direct', 'P')
    add('tcp-protected-udp-free', 'P')
    add('udp-protected-tcp-free', 'R')
    add('tcp-free-control', 'P', tcp=True)
    for name in ('startup', 'outbound', 'full', 'diagnostics', 'off', 'server-first',
                 'server-control', 'server-port-change', 'server-old', 'server-new', 'server-backup',
                 'translation', 'translation-neighbour', 'translation-shared-release',
                 'ownerless-direct', 'live-flow-enable', 'dns-system', 'dns-private', 'dns-app',
                 'dns-retry', 'dns-bootstrap', 'dns-internal', 'dns-internal-disabled-port',
                 'dns-tunnel', 'domain-A', 'domain-AAAA', 'domain-wildcard', 'domain-unsolicited',
                 'domain-late', 'dns-old-resolver', 'dns-new-resolver'):
        add(name, 'P' if name == 'server-old' else 'R')
    for name in ('malformed-tunnel', 'dns-internal-wrong-source', 'dns-internal-expired'):
        add(name, result='rejected')
    for name in ('flow-close', 'owner-change', 'policy-change', 'dns-renew-299s',
                 'dns-release-300s', 'dns-still-shared-301s', 'flow-1199s', 'flow-1200s', 'flow-1201s'):
        add(name, 'R' if name in ('dns-renew-299s', 'dns-still-shared-301s', 'flow-1199s') else 'either')
    for transition in ('enable', 'disable', 'full', 'diagnostics', 'adapter', 'dns', 'server',
                       'batch-delete-reacquire', 'urgent-add', 'set-failure', 'read-failure',
                       'mode-failure', 'limit', 'partial-install'):
        for seq in range(64):
            add(f'{transition}-{seq:02}', sequence=seq, transition=transition)
    add('capture-lost', 'blocked', 'held')
    add('capture-recovered')
    add('fallback-confirmed', fallback=True)
    add('overcapture-shared', extra=True)
    for order in ('123', '231'):
        for target in ('direct', 'translation', 'tunnel', 'dns-known', 'dns-requested', 'dns-internal'):
            add(f'{target}-{order}', 'either' if target == 'direct' else 'R', order=order)
        add(f'protected-transition-{order}', order=order, changed=True)
        add(f'direct-transition-{order}', 'either', order=order, exception='Q2.1',
            changed=True, ordinaryDirect=True)
        add(f'dns-unknown-{order}', order=order, exception='Q3.3',
            unknown=True, requestWithin300s=False, sourcePort=53)
    add('dns-unknown', exception='Q3.3', unknown=True, requestWithin300s=False, sourcePort=53)
    add('dns-late-resolver')
    for transition in ('initial-read-failure', 'initial-mismatch'):
        for seq in range(64):
            add(f'{transition}-{seq:02}', sequence=seq, transition=transition)
    add('server-old-live')
    add('shared-released', 'P')
    add('unsolicited-cold', 'P')
    return rows


def plan(series, baseline, candidate, config, bench):
    require(re.fullmatch('[0-9a-f]{32}', series) and all(HEX.fullmatch(h)
            for h in (baseline, candidate, config, bench)) and baseline != candidate, 'identity')
    return dict(schema='udp-pass-v1', series=series, baseline=baseline, candidate=candidate,
                config=config, bench=bench, reference='B 1.4.3', seconds=120, warm=30,
                payload=1200, pps=2000, loads={k: list(v) for k, v in LOADS.items()},
                slots=[f'{case}-{mode}' for mode in MODES for case in LOADS], scenarios=scenarios())


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def identity(p, mode):
    return dict(plan=digest(p), build=p['candidate' if mode == 'UDP' else 'baseline'],
                config=p['config'], bench=p['bench'], mode=mode)


def check_identity(record, expected):
    require(all(record[k] == v for k, v in expected.items()), 'series or settings mismatch')


def check_case(name, case, b, u):
    for observation in (b, u):
        check_identity(observation, dict(id=name, order=case['order'], facts=case['facts']))
        require(type(observation['route']) is str and observation['route'].strip(), name + ': no route')
        require(observation['mandatoryBypass'] is False, name + ': mandatory bypass')
        if name in ('dns-old-resolver', 'dns-new-resolver', 'dns-late-resolver'):
            require(observation['uncachedRoute'] == observation['route'] == 'DIRECT',
                    name + ': contaminated resolver route')
        require(observation['integrity'] is True and observation['coverage'] is True
                and observation['proof'].strip(), name + ': invalid evidence')
    n = len(case['order']) or 1
    path = u['path']
    expected = case['path']
    if name in ('unsolicited-cold', 'unsolicited-direct'):
        require(b['route'] == u['route'] == 'DIRECT' and u['capture'] == 'split',
                name + ': expected direct delivery in split')
    if name in ('dns-still-shared-301s', 'shared-released'):
        require(u['capture'] == 'split' and u['route'] == b['route'] == 'DIRECT', name + ': split route')
    if name in ('server-old', 'server-old-live'):
        require(b['route'] == u['route'] == 'DIRECT' and u['capture'] == 'split',
                name + ': expected split capture and direct delivery')
    if case['facts'].get('fallback'):
        require(u['capture'] == 'full', name + ': fallback not confirmed')
    if case['facts'].get('extra'):
        require(u['capture'] == 'extra', name + ': extra redirect not confirmed')
    if case['facts'].get('direct') or case['facts'].get('ordinaryDirect'):
        require(b['route'] == 'DIRECT', name + ': B route')
    if case['facts'].get('transition') in ('set-failure', 'read-failure', 'mode-failure', 'limit', 'partial-install',
                                           'initial-read-failure', 'initial-mismatch'):
        if 16 <= case['facts']['sequence'] < 48:
            require(u['capture'] == 'full', name + ': fallback during fault')
    require(b['path'] == ('P' if case['facts'].get('tcp') else 'R' * n)
            and b['result'] == ('delivered' if expected == 'blocked' else case['result']),
            name + ': B control failed')
    for observation in (b, u):
        delivered = observation['result'] == 'delivered'
        require(count(observation['received']) == int(delivered), name + ': delivery count')
        if delivered:
            require(HEX.fullmatch(observation['packet']), name + ': packet digest')
    if expected == 'blocked':
        require(path == 'blocked' and u['result'] == 'held' and u['route'] == 'NONE'
                and u['released'] is False, name + ': unprotected release')
        return
    if case['exception'] == 'Q3.3':
        require(name in ('dns-unknown', 'dns-unknown-123', 'dns-unknown-231')
                and case['facts'] == dict(unknown=True, requestWithin300s=False, sourcePort=53)
                and all(r['facts']['unknown'] is True and r['facts']['requestWithin300s'] is False
                        for r in (b, u)), name + ': protected DNS')
        require(len(path) == n and set(path) <= {'P', 'R'} and u['result'] in ('delivered', 'lost')
                and u['uncachedRoute'] == b['uncachedRoute'] and u['route'] in (b['route'], u['uncachedRoute']),
                name + ': invalid unsolicited DNS observation')
        if u['result'] == 'delivered':
            require(u['packet'] == b['packet'], name + ': unexpected packet')
        else:
            require(u['lossCause'] == ('split-reassembly' if len(set(path)) > 1 else 'unsolicited-dns'),
                    name + ': missing DNS loss evidence')
        return 'Q3.3' if (path, u['result'], u['route']) != (b['path'], b['result'], b['route']) else None
    if u['result'] == 'lost' and case['exception'] == 'Q2.1':
        require(u['lossCause'] == 'split-reassembly' and path in ('PRR', 'RPP', 'PPR', 'RRP')
                and u['route'] == b['route'], name + ': direct transition')
        return 'Q2.1'
    paths = ('P' * n, 'R' * n) if expected == 'either' else (expected * n,)
    require(path in paths and u['result'] == b['result'] and u['route'] == b['route'],
            name + ': path, outcome or route')
    if u['result'] == 'delivered':
        require(u['packet'] == b['packet'], name + ': unexpected packet')


def functional(p, records):
    for mode in ('B1', 'UDP'):
        check_identity(records[mode], identity(p, mode))
        require(records[mode]['ids'].keys() == p['scenarios'].keys(), mode + ': ID set')
    allowed, issues = {}, {}
    for name, case in p['scenarios'].items():
        try:
            reason = check_case(name, case, records['B1']['ids'][name], records['UDP']['ids'][name])
            if reason:
                allowed[name] = reason
        except (KeyError, ValueError, TypeError, AttributeError) as error:
            issues[name] = str(error)
    return dict(allowed=allowed, issues=issues, eligible=not issues)


def point(p, slot, row):
    case, mode = slot.split('-')
    check_identity(row, dict(identity(p, mode), slot=slot, warm=p['warm'], payload=p['payload'],
                             streams=p['loads'][case]))
    values = {k: number(row[k]) for k in CPU + METRICS}
    values.update({k: Fraction(count(row[k])) for k in COUNTS})
    seconds = values['sec']
    require(row['valid'] is True and not values['invalid'] and not values['duplicates']
            and abs(seconds - p['seconds']) <= Fraction(p['seconds'], 100)
            and 0 < values['cpu'] <= 100 and max(values[k] for k in CPU) <= 100
            and values['background'] <= 5 and values['p50'] <= values['p95'] <= values['p99']
            and (values['updates'] > 0 or not values['updateMs']), slot + ': invalid interval')
    for kind, streams in zip(('direct', 'tunnel'), LOADS[case]):
        target = p['pps'] * p['seconds'] * streams // 32
        require(values[kind + 'Sent'] == target and 0 <= values[kind + 'Received'] <= target,
                slot + ': workload')
        if target:
            require(values[kind + 'Received'] > 0, slot + ': no delivery')
    sent = values['directSent'] + values['tunnelSent']
    received = values['directReceived'] + values['tunnelReceived']
    require((values['passPackets'] > 0) == (mode == 'UDP')
            and values['passPackets'] <= values['directSent']
            and values['redirectPackets'] >= values['tunnelReceived']
            and received <= values['passPackets'] + values['redirectPackets'] <= sent
            and (values['redirectPackets'] > 0 or (mode == 'UDP' and case == 'direct')),
            slot + ': missing path evidence')
    values.update(udpSent=sent, udpLost=sent - received,
                  txPPS=sent / seconds, rxPPS=received / seconds)
    for prefix in ('tx', 'rx'):
        values[prefix + 'Mbps'] = values[prefix + 'PPS'] * p['payload'] * 8 / 1000000
    return values


def compare(p, samples):
    require(list(row['slot'] for row in samples) == p['slots'], 'missing, repeated or unordered interval')
    points = {row['slot']: point(p, row['slot'], row) for row in samples}
    results = {}
    for case in LOADS:
        a, u, c = (points[f'{case}-{mode}'] for mode in MODES)
        counters = [('udpLost', 'udpSent')]
        for kind in ('direct', 'tunnel'):
            if a[kind + 'Sent']:
                for v in (a, u, c):
                    v[kind + 'Lost'] = v[kind + 'Sent'] - v[kind + 'Received']
                counters.append((kind + 'Lost', kind + 'Sent'))
        issues, excess = connection(a, u, c, counters)
        for key in ('rxPPS', 'txPPS'):
            if abs(a[key] - c[key]) * 50 > a[key]:
                issues.append('baseline-' + key)
        spread = abs(a['cpu'] - c['cpu'])
        deltas = {k: [float(v[k] - u[k]) for v in (a, c)] for k in CPU}
        gains = [float(100 * (v['cpu'] - u['cpu']) / v['cpu']) for v in (a, c)]
        verdict = 'quality' if issues else 'inconclusive'
        if not issues and min(a['cpu'], c['cpu']) - u['cpu'] > spread:
            verdict = 'lower'
        if not issues and u['cpu'] - max(a['cpu'], c['cpu']) > spread:
            verdict = 'higher'
        results[case] = dict(verdict=verdict, issues=issues, latencyExcessMs=excess,
                             deltaPP=deltas, gainPct=gains, spreadPP=float(spread))
    return dict(cases=results, samples={s: {k: float(v) if isinstance(v, Fraction) else v
                                           for k, v in point.items()} for s, point in points.items()},
                lowerBoth=all(r['verdict'] == 'lower' for r in results.values()))


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 'duplicate JSON key')
    return result


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique)


def evaluate(folder):
    p = read(folder / 'plan.json')
    require(digest(p) == digest(plan(folder.name, p['baseline'], p['candidate'], p['config'], p['bench'])),
            'changed plan')
    result = functional(p, read(folder / 'functional.json'))
    result.update(acceptance=False, plan=digest(p))
    if result['eligible'] and (folder / 'intervals.json').exists():
        result['performance'] = compare(p, read(folder / 'intervals.json'))
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folder', type=Path)
    parser.add_argument('--init', nargs=4, metavar=('B', 'UDP', 'CONFIG', 'BENCH'))
    args = parser.parse_args()
    try:
        if args.init:
            p = plan(uuid4().hex, *args.init)
            path = args.folder / 'udp-pass' / p['series']
            path.mkdir(parents=True, exist_ok=False)
            (path / 'plan.json').write_text(json.dumps(p, indent=2), encoding='utf-8', newline='\r\n')
            print(path, digest(p))
            return
        result = evaluate(args.folder)
        print(json.dumps(result, indent=2))
        if not result['eligible'] or ('performance' in result and
                                     any(c['issues'] for c in result['performance']['cases'].values())):
            raise SystemExit(1)
    except (ValueError, KeyError, TypeError, AttributeError, OSError, ArithmeticError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
