import argparse
import json
from decimal import Decimal
from pathlib import Path

import split
from aba import COUNTERS, connection, validate_lab


def plan(direct_kbps, mixed_kbps):
    full = split.plan(direct_kbps, mixed_kbps)
    cases = {k: v for k, v in full['cases'].items() if v['cpuPolicy'] == 'gain'}
    standard = dict(full['standard'], warm=10, seconds=30)
    slots = [f'{name}-{step}' for step in ('A1', 'B2', 'A3') for name in cases]
    return dict(acceptance=False, standard=standard, cases=cases, slots=slots,
                secondsWithoutSetup=len(slots) * (standard['warm'] + standard['seconds']))


def validate(name, case, row, candidate):
    point = split.sample(name, case, row, candidate, seconds=30)
    if not candidate and not point['cpu']:
        raise ValueError('Zero baseline CPU')
    return point


def compare(samples, name, case):
    a, b, c = (validate(name, case, samples[f'{name}-{step}'], step == 'B2')
               for step in ('A1', 'B2', 'A3'))
    quality, excess = connection(a, b, c, COUNTERS[1:])
    target = case['targetBps']
    if abs(b['rxMbps'] * 1000000 - target) * 50 > target and 'rxMbps' not in quality:
        quality.append('rxMbps')
    gains = [100 * (ref['cpu'] - b['cpu']) / ref['cpu'] for ref in (a, c)]
    return dict(gainPercent=list(map(float, gains)), minimumPercent=float(min(gains)),
                baselineDeltaPP=float(abs(a['cpu'] - c['cpu'])), quality=quality,
                medianExcessMs=excess, passPct=float(samples[f'{name}-B2']['passPct']))


def evaluate(state):
    cfg = state['config']
    rates = cfg['calibrationKbps']
    workload = plan(rates['direct'], rates['mixed'])
    if (not state['id'] or cfg['mode'] != 'aba' or not cfg['hash_a'] or not cfg['hash_b']
            or any(cfg[k] != v for k, v in workload['standard'].items())
            or cfg['cases'] != list(workload['cases']) or state['samples'].keys() - set(workload['slots'])):
        raise ValueError('Unexpected express series')
    validate_lab(state)
    results = {}
    for name, case in workload['cases'].items():
        try:
            results[name] = compare(state['samples'], name, case)
        except (KeyError, ValueError, TypeError, ZeroDivisionError) as error:
            results[name] = dict(incomplete=str(error))
    failed = [k for k, value in state.get('safety', {}).items() if value is False]
    complete = all('incomplete' not in r for r in results.values())
    usable = complete and not failed and not any(r['quality'] for r in results.values())
    worst = min(r['minimumPercent'] for r in results.values()) if usable else None
    return dict(acceptance=False, complete=complete, safetyFailed=failed, cases=results, minimumPercent=worst)


def run_express(driver):
    import series_controller

    calibration = json.loads((driver.base / 'calibration.json').read_text(encoding='utf-8-sig'))
    workload = plan(calibration['direct'], calibration['mixed'])
    cases = workload['cases']
    state = series_controller.run(driver, lambda: series_controller.run_series(
        driver, 'aba', list(cases), 'express', calibration, cases, timing=workload['standard'], validate=validate))
    return evaluate(state)


def main():
    parser = argparse.ArgumentParser(description='Offline Split preview only')
    sub = parser.add_subparsers(dest='action', required=True)
    workload = sub.add_parser('plan')
    workload.add_argument('--direct-kbps', type=int, required=True)
    workload.add_argument('--mixed-kbps', type=int, required=True)
    sub.add_parser('report').add_argument('state', type=Path)
    args = parser.parse_args()
    try:
        if args.action == 'plan':
            result = plan(args.direct_kbps, args.mixed_kbps)
        else:
            result = evaluate(json.loads(args.state.read_text(encoding='utf-8-sig'), parse_float=Decimal))
        print(json.dumps(result, indent=2, allow_nan=False))
    except (OSError, KeyError, ValueError, TypeError, AttributeError, OverflowError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
