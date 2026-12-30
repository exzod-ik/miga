import argparse
import json
import re
from decimal import Decimal
from fractions import Fraction
from pathlib import Path
from statistics import median

SPREAD = {'many': Fraction('1.14583'), 'mixed': Fraction('2.96385')}
GROWTH = {'idle': Fraction('.58533'), 'direct': Fraction('1.59506'),
          'split': Fraction('.50456'), 'full': Fraction('1.07096')}
RATES = ('txMbps', 'rxMbps', 'txPPS', 'rxPPS')
COUNTERS = (('udpLost', 'udpSent'), ('tcpRetrans', 'tcpSent'))


def connection(a, b, c, counters=COUNTERS):
    issues = set()
    for ref in (a, c):
        for key in RATES:
            if abs(b[key] - ref[key]) * 50 > ref[key]:
                issues.add(key)
        for loss, total in counters:
            if b[loss] / b[total] - ref[loss] / ref[total] > Fraction(1, 1000):
                issues.add(loss)
    excess = {}
    for key in ('p95', 'p99'):
        deviation = median(b[key] - ref[key] - max(1, ref[key] / 20) for ref in (a, c))
        excess[key] = float(deviation)
        if deviation > 0:
            issues.add(key)
    return sorted(issues), excess


def compare(case, rows):
    fields = ['cpu']
    if case != 'idle':
        fields.extend((*RATES, 'p95', 'p99'))
        for pair in COUNTERS:
            fields.extend(pair)
    values = []
    for row in rows:
        if row.get('hang') or abs(Fraction(str(row.get('sec', 120))) - 120) > Fraction('1.2'):
            return dict(verdict='incomplete')
        sample = {k: Fraction(str(row[k])) for k in fields}
        if sample['cpu'] > 100 or min(sample.values()) < 0:
            return dict(verdict='incomplete')
        if case != 'idle':
            if not all(sample[k] for k in (*RATES, 'udpSent', 'tcpSent')) or sample['udpLost'] > sample['udpSent']:
                return dict(verdict='incomplete')
        values.append(sample)
    a, b, c = values
    quality, excess = ([], {}) if case == 'idle' else connection(a, b, c)
    candidate = b['cpu']
    bases = [a['cpu'], c['cpu']]
    deltas = [x - candidate for x in bases]
    gains = [100 * d / x if x else None for d, x in zip(deltas, bases)]
    minimum = None if None in gains else min(gains)
    cpu = 'pass'
    if case in GROWTH:
        cpu = 'pass' if min(deltas) >= -GROWTH[case] else 'fail'
    elif minimum is None or minimum < 10:
        cpu = 'fail'
    elif min(deltas) <= SPREAD[case]:
        cpu = 'uncertain'
    verdict = 'review' if quality else cpu
    return dict(verdict=verdict, quality=quality, medianExcessMs=excess,
                deltaPP=list(map(float, deltas)), minimumPP=float(min(deltas)),
                gainPercent=[float(g) if g is not None else None for g in gains],
                minimumPercent=float(minimum) if minimum is not None else None, cpu=cpu)


def series(state, case):
    try:
        rows = [state['samples'][f'{case}-{slot}'] for slot in ('A1', 'B2', 'A3')]
        if 'hash_a' in state['config']:
            counters = ('sec', 'service', 'dpc', 'irq', 'generator', 'p50', 'pid', 'lag', 'background')
            if any(Fraction(str(row[key])) < 0 for row in rows for key in counters):
                return dict(verdict='incomplete')
        return compare(case, rows)
    except (KeyError, ValueError, ZeroDivisionError):
        return dict(verdict='incomplete')


def validate_lab(state, *repeats):
    config = state['config']
    if not any(key in config for key in ('hash_a', 'hash_b')):
        return
    server = state.get('server', '')
    if not state.get('env') or not re.fullmatch('[0-9a-fA-F]{64}', server):
        raise ValueError('Missing environment or server hash')
    hashes = []
    for label in ('A', 'B'):
        digest = config.get('hash_' + label.lower(), '')
        if not re.fullmatch('[0-9a-fA-F]{64}', digest) or not state.get(label, '').endswith(' ' + digest):
            raise ValueError(f'Installed build mismatch for {label}')
        hashes.append(digest.lower())
    if hashes[0] == hashes[1]:
        raise ValueError('Identical builds')
    for repeat in repeats:
        if any(repeat.get(key) != state[key] for key in ('env', 'server', 'A', 'B')):
            raise ValueError('Repeat environment or build mismatch')


def evaluate(state, *repeats):
    config = state['config']
    standard = dict(mode='aba', seconds=120, warm=30, rate=2000, transport='3.0')
    if any(config.get(k) != value for k, value in standard.items()):
        return dict(verdict='partial', cases={}, repeat=[])
    validate_lab(state, *repeats)
    cases = {case: series(state, case) for case in (*SPREAD, *GROWTH)}
    disputed = ('review', 'uncertain')
    quality_retries = set()
    for repeat in repeats:
        subset = repeat['config']['cases']
        if repeat['config'] != config | {'cases': subset}:
            raise ValueError('Repeat settings differ')
        for case in subset:
            previous = cases[case]
            if previous['verdict'] not in disputed:
                raise ValueError(f'Unexpected repeat for {case}')
            result = series(repeat, case)
            if previous['quality']:
                quality_retries.add(case)
            if case in quality_retries and result.get('quality'):
                result['verdict'] = 'fail'
            cases[case] = result | {'original': previous}

    verdicts = {report['verdict'] for report in cases.values()}
    verdict = next(v for v in ('fail', 'incomplete', 'review', 'uncertain', 'pass') if v in verdicts)
    if sorted(config['cases']) != sorted(cases):
        verdict = 'partial'
    return dict(cases=cases, verdict=verdict,
                repeat=[case for case, report in cases.items() if report['verdict'] in disputed])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Evaluate six accepted A1/B2/A3 benchmark series')
    parser.add_argument('states', type=Path, nargs='+', help='Initial bench state followed by disputed cases only')
    args = parser.parse_args()
    try:
        states = [json.loads(path.read_text(encoding='utf-8-sig'), parse_float=Decimal) for path in args.states]
        print(json.dumps(evaluate(*states), indent=2, allow_nan=False))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
