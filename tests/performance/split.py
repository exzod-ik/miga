import argparse
import json
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from statistics import median

from aba import COUNTERS, RATES, connection, validate_lab


STANDARD = dict(seconds=120, warm=30, rate=2000, transport='3.0', background=5)
CONTROLS = dict(idle=(0, 0), direct=(2, 0), many=(32, 0), mixed=(16, 16), split=(0, 32), full=(0, 32))
SAFETY = ('routes', 'dns', 'translations', 'sharedIp', 'tcpPass', 'udpCapture', 'outboundCapture',
          'portReuse', 'generation', 'systemConnect', 'continuousRedirect', 'startup', 'modeSwitch',
          'adapterChange', 'updateFailure', 'captureRecovery')
DISPUTED = ('review', 'uncertain')
RETIRED = frozenset(('remove-1', 'remove-3', 'remove-4', 'remove-50'))


def plan(direct_kbps, mixed_kbps):
    cases = {}
    for name, speed, direct in [('download', direct_kbps, 32), ('balanced', mixed_kbps, 16)]:
        if type(speed) is not int or speed <= 0:
            raise ValueError('Supply positive integer A calibration rates in kbit/s')
        for load in (50, 80):
            for count in (0, 100, 500, 1000, 5000):
                policy = 'stress' if count == 5000 else 'noRegression'
                if load == 80 and count <= 100:
                    policy = 'gain'
                cases[f'{name}-{load}-{count}'] = dict(kind='download', direct=direct, tunnel=32-direct,
                    targetBps=speed * 10 * load, syntheticIps=count, cpuPolicy=policy)
    for rate in (10, 100):
        cases[f'connect-{rate}'] = dict(kind='connect', connectionsPerSecond=rate, cpuPolicy='noRegression')
    for name, (direct, tunnel) in CONTROLS.items():
        cases[name] = dict(kind='echo', direct=direct, tunnel=tunnel, mode='Full' if name == 'full' else 'Split',
                           cpuPolicy='noRegression')
    return dict(standard=STANDARD, cases=cases, safety=list(SAFETY), slots=['A1/A2/A3', 'A1/B2/A3'],
                secondsWithoutSetup=6 * len(cases) * (STANDARD['seconds'] + STANDARD['warm']))


def number(value):
    result = Fraction(str(value))
    if result < 0:
        raise ValueError('Negative counter')
    return result


def count(value):
    result = number(value)
    if result.denominator != 1:
        raise ValueError('Expected an integer count')
    return int(result)


def check_load(case, row, candidate):
    kind = case['kind']
    if kind == 'download':
        target = case['targetBps']
        direct, tunnel = count(row['directBytes']), count(row['tunnelBytes'])
        if (row['targetBps'] != target or row['direct'] != case['direct'] or row['tunnel'] != case['tunnel']
                or row['syntheticIps'] != case['syntheticIps'] or not direct
                or tunnel != (direct if case['tunnel'] else 0)
                or number(row['rxMbps']) <= number(row['txMbps'])):
            raise ValueError('Download profile mismatch')
        seconds = number(row['sec'])
        delivered = (direct + tunnel) * 8 / seconds
        precision = 5 + delivered * Fraction('0.000005') / (seconds - Fraction('0.000005'))
        if abs(delivered - number(row['rxMbps']) * 1000000) > precision:
            raise ValueError('Payload counters disagree with rxMbps')
        if not candidate and abs(delivered - target) * 50 > target:
            raise ValueError('Delivered payload differs from target')
        if candidate and (row['activeRedirect'] != case['syntheticIps'] or not number(row['passPct'])
                          or number(row['passPct']) > 100 or row['directMiss'] is not True):
            raise ValueError('Unconfirmed exception count or PASS path')
    elif kind == 'connect':
        if count(row['opened']) != case['connectionsPerSecond'] * STANDARD['seconds'] or row['closed'] != row['opened']:
            raise ValueError('Connection churn mismatch')
    elif count(row['udpSent']) != (STANDARD['seconds'] * STANDARD['rate'] // 2 if case['direct'] + case['tunnel'] else 0):
        raise ValueError('Echo workload mismatch')


def sample(name, case, row, candidate, *, seconds=STANDARD['seconds']):
    if seconds != STANDARD['seconds'] and (seconds != 30 or case['kind'] != 'download'):
        raise ValueError('Unexpected sample duration')
    check_load(case, row, candidate)
    fields = ['cpu', 'sec', 'background', 'lag', 'pid', 'service', 'irq', 'dpc', 'generator']
    if name != 'idle':
        fields.extend((*RATES, 'p50', 'p95', 'p99', 'tcpSent', 'tcpRetrans', 'udpSent', 'udpLost'))
    point = {k: number(row[k]) for k in fields}
    if (point['cpu'] > 100 or not point['pid'] or row.get('hang') or point['background'] > STANDARD['background']
            or abs(point['sec'] - seconds) > Fraction(seconds, 100)
            or point['lag'] > seconds * 250 // 20):
        raise ValueError('Invalid sample')
    if name != 'idle':
        rates = RATES[1:] if case['kind'] == 'download' else RATES
        if (not all(point[k] for k in (*rates, 'tcpSent')) or point['udpLost'] > point['udpSent']
                or not point['p50'] <= point['p95'] <= point['p99']
                or (case['kind'] != 'echo' and point['udpSent'])):
            raise ValueError('Invalid traffic counters')
    return point


def triple(state, name, case):
    return [sample(name, case, state['samples'][f'{name}-{label}{i}'], label == 'B')
            for i, label in enumerate(state['config']['mode'].upper(), 1)]


def compare(name, case, control, series):
    try:
        noise = [row['cpu'] for row in triple(control, name, case)]
        a, b, c = triple(series, name, case)
    except (KeyError, ValueError, TypeError, ZeroDivisionError) as error:
        return dict(verdict='incomplete', reason=str(error))
    spread = max(noise) - min(noise)
    counters = COUNTERS if case['kind'] == 'echo' else COUNTERS[1:]
    quality, excess = ([], {}) if name == 'idle' else connection(a, b, c, counters)
    if case['kind'] == 'download':
        target = case['targetBps']
        if abs(b['rxMbps'] * 1000000 - target) * 50 > target and 'rxMbps' not in quality:
            quality.append('rxMbps')
    differences = [x['cpu'] - b['cpu'] for x in (a, c)]
    gains = [100 * d / x['cpu'] if x['cpu'] else None for d, x in zip(differences, (a, c))]
    gain = min(gains) if None not in gains else None
    policy = case['cpuPolicy']
    cpu = 'pass'
    if policy == 'gain':
        if gain is None or gain < 10:
            cpu = 'fail'
        elif min(differences) <= spread:
            cpu = 'uncertain'
    elif policy == 'noRegression' and min(differences) < -spread:
        cpu = 'fail'
    elif policy == 'stress':
        cpu = 'stress'
    verdict = 'pass' if cpu == 'stress' else cpu
    if quality and cpu != 'fail':
        verdict = 'review'
    result = dict(id=series['id'], verdict=verdict, cpu=cpu, cpuPolicy=policy, quality=quality,
                  medianExcessMs=excess, controlMedian=float(median(noise)), rangePP=float(spread),
                  deltaPP=list(map(float, differences)), minimumPP=float(min(differences)),
                  gainPercent=[float(x) if x is not None else None for x in gains],
                  minimumPercent=float(gain) if gain is not None else None,
                  goal20=policy == 'gain' and gain is not None and gain >= 20)
    raw = series['samples'][f'{name}-B2']
    if case['kind'] == 'download':
        result['passPct'] = float(raw['passPct'])
    return result


def current_series(state, cases):
    cfg = state['config']
    names = cfg['cases']
    if not RETIRED.intersection(names):
        return state
    legacy = set(cases) | RETIRED
    if len(names) != len(legacy) or set(names) != legacy or cfg['mode'] not in ('aaa', 'aba'):
        raise ValueError('Unexpected legacy matrix')
    excluded = {f'{name}-{label}{i}' for name in RETIRED for i, label in enumerate(cfg['mode'].upper(), 1)}
    result = dict(state, config=dict(cfg, cases=[n for n in names if n not in RETIRED]),
                  samples={slot: row for slot, row in state['samples'].items() if slot not in excluded})
    if 'rejects' in state:
        result['rejects'] = [item for item in state['rejects'] if item['slot'] not in excluded]
    if 'missing' in state:
        result['missing'] = [slot for slot in state['missing'] if slot not in excluded]
    return result


def check_series(state, mode, cases):
    cfg = state['config']
    if (not state['id'] or cfg['mode'] != mode or any(cfg[k] != v for k, v in STANDARD.items())
            or len(cfg['cases']) != len(cases) or set(cfg['cases']) != set(cases)):
        raise ValueError(f'Unexpected {mode} series settings or cases')
    slots = {f'{name}-{label}{i}' for name in cases for i, label in enumerate(mode.upper(), 1)}
    if state['samples'].keys() - slots:
        raise ValueError('Unexpected sample')


def evaluate(control, comparison, *repeats):
    calibration = control['config']['calibrationKbps']
    cases = plan(calibration['direct'], calibration['mixed'])['cases']
    control = current_series(control, cases)
    comparison = current_series(comparison, cases)
    validate_lab(comparison, *repeats)
    if (not comparison['config']['hash_a'] or not comparison['config']['hash_b']
            or control['config']['hash_a'] != comparison['config']['hash_a']
            or any(control[k] != comparison[k] for k in ('A', 'server', 'env'))):
        raise ValueError('Control environment or build mismatch')
    states = (control, comparison, *repeats)
    if len({s['id'] for s in states}) != len(states):
        raise ValueError('Use unique series ids')
    if any(s['config']['calibrationKbps'] != calibration for s in states):
        raise ValueError('Calibration mismatch')
    check_series(control, 'aaa', cases)
    check_series(comparison, 'aba', cases)
    reports = {name: compare(name, case, control, comparison) for name, case in cases.items()}
    for repeat in repeats:
        subset = set(repeat['config']['cases'])
        if any(repeat['config'][key] != comparison['config'][key] for key in ('hash_a', 'hash_b')):
            raise ValueError('Repeat hash mismatch')
        if not subset or not subset <= cases.keys():
            raise ValueError('Unexpected repeat cases')
        check_series(repeat, 'aba', subset)
        for name in subset:
            original = reports[name]
            if original['verdict'] not in DISPUTED or 'original' in original:
                raise ValueError(f'Unexpected repeat for {name}')
            result = compare(name, cases[name], control, repeat)
            if result['verdict'] == 'review':
                result['verdict'] = 'fail'
            reports[name] = result | {'original': original}
    missing = [key for key in SAFETY if comparison.get('safety', {}).get(key) is not True]
    failed = [key for key in SAFETY if any(s.get('safety', {}).get(key) is False for s in states)]
    verdicts = {r['verdict'] for r in reports.values()}
    if missing:
        verdicts.add('incomplete')
    if failed:
        verdicts.add('fail')
    verdict = next(v for v in ('fail', 'incomplete', 'review', 'uncertain', 'pass') if v in verdicts)
    return dict(verdict=verdict, cases=reports, safetyMissing=[k for k in missing if k not in failed],
                safetyFailed=failed, repeat=[k for k, r in reports.items()
                                           if r['verdict'] in DISPUTED and 'original' not in r])


def main():
    parser = argparse.ArgumentParser(description='Offline Windows Split workload plan and acceptance')
    sub = parser.add_subparsers(dest='action', required=True)
    workload = sub.add_parser('plan')
    workload.add_argument('--direct-kbps', type=int, required=True)
    workload.add_argument('--mixed-kbps', type=int, required=True)
    sub.add_parser('report').add_argument('states', type=Path, nargs='+', help='AAA ABA [disputed ABA ...]')
    args = parser.parse_args()
    try:
        if args.action == 'plan':
            result = plan(args.direct_kbps, args.mixed_kbps)
        else:
            if len(args.states) < 2:
                parser.error('Supply AAA and ABA')
            result = evaluate(*(json.loads(p.read_text(encoding='utf-8-sig'), parse_float=Decimal)
                                for p in args.states))
        print(json.dumps(result, indent=2, allow_nan=False))
    except (OSError, KeyError, ValueError, TypeError, AttributeError, OverflowError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
