import argparse
import json
import math
import re
import time
from contextlib import ExitStack
from threading import Event, Thread

from lab import ART, FIELDS, session
from results import NOISE, evaluate


def invalid(row, cfg, case):
    if any(not math.isfinite(row[k]) or row[k] < 0 for k in FIELDS):
        return 'counter'
    if row.get('hang') or abs(row['sec'] - cfg['seconds']) > max(.5, cfg['seconds'] * .01):
        return 'pause/duration'
    if row['cpu'] > 100 or not row['pid'] or row['udpLost'] > row['udpSent']:
        return 'counter'
    if row['background'] > cfg['background']:
        return 'background'
    expected = 0 if case == 'idle' else cfg['seconds'] * cfg['rate'] // 2
    if row['udpSent'] != expected or row['lag'] > cfg['seconds'] * 250 * .05:
        return 'generator'
    return None


def progress(state, current=''):
    cfg = state['config']
    total = len(cfg['cases']) * 3
    done = len(state['samples'])
    left = (total - done) * (cfg['seconds'] + cfg['warm'])
    print(f"{done}/{total} {done/total:.0%}  invalid={len(state['rejects'])}  "
          f"remaining={left//60}m{left%60:02}s  {current}", flush=True)


def save(path, state):
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(state, indent=2, allow_nan=False), encoding='utf8')
    tmp.replace(path)


def run(state, path, retries):
    cfg = state['config']
    stack_active = False
    with ExitStack() as stack:
        for i, label in enumerate(cfg['mode'].upper(), 1):
            todo = [(case, f'{case}-{label}{i}') for case in cfg['cases']
                    if f'{case}-{label}{i}' not in state['samples']]
            if not todo:
                continue
            if i == 1 or cfg['mode'] == 'aba' or not stack_active:
                stack.close()
                meta, measure = stack.enter_context(session(cfg['hash_' + label.lower()],
                    cfg['snapshot_b'] if label == 'B' else None, state.get('server'), cfg['transport'], cfg['background']))
                stack_active = True
                for key in ('env','server'):
                    if state.setdefault(key, meta[key]) != meta[key]:
                        raise ValueError('Environment mismatch')
                if state.setdefault(label, meta['build']) != meta['build']:
                    raise ValueError('Build mismatch')
                save(path, state)
            for case, slot in todo:
                for attempt in range(retries + 1):
                    started = time.monotonic()
                    progress(state, slot)
                    stop = Event()

                    def heartbeat():
                        while not stop.wait(15):
                            progress(state, f'{slot} +{time.monotonic()-started:.0f}s')

                    thread = Thread(target=heartbeat, daemon=True)
                    thread.start()
                    try:
                        row = measure(case, cfg['warm'], cfg['seconds'], cfg['rate'])
                    except BaseException as error:
                        state['errors'].append([slot, type(error).__name__])
                        save(path, state)
                        raise
                    finally:
                        stop.set()
                        thread.join()
                    row['wall'] = time.monotonic() - started
                    reason = invalid(row, cfg, case)
                    if reason:
                        print(slot, reason, flush=True)
                        state['rejects'].append([slot, reason, row])
                    else:
                        state['samples'][slot] = row
                    save(path, state)
                    progress(state)
                    if not reason:
                        break
                    if attempt == retries:
                        raise RuntimeError(f'Invalid {slot}, review before resuming')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', nargs='?', default='plan', choices=['plan','run','report','status'])
    p.add_argument('--id')
    p.add_argument('--mode', choices=['aaa','aba'], default='aaa')
    p.add_argument('--cases', nargs='+', choices=NOISE, default=list(NOISE))
    p.add_argument('--transport', choices=['2.1','3.0'], default='3.0')
    p.add_argument('--warm', type=int, default=30)
    p.add_argument('--seconds', type=int, default=120)
    p.add_argument('--rate', type=int, default=2000)
    p.add_argument('--background', type=float, default=5)
    p.add_argument('--hash-a')
    p.add_argument('--hash-b')
    p.add_argument('--snapshot-b')
    p.add_argument('--retries', type=int, choices=range(4), default=0)
    a = p.parse_args()
    if len(set(a.cases)) != len(a.cases) or min(a.warm,a.seconds,a.rate) < 1 or a.rate % 2 or (
            a.warm+a.seconds > 160 or (a.warm+a.seconds)*a.rate > 3000000 or not 0 < a.background <= 100):
        p.error('Invalid workload')
    cfg = {k:v for k,v in vars(a).items() if k not in ('id','action','retries')}
    state = dict(config=cfg, samples={}, rejects=[], errors=[])
    if a.action == 'plan':
        print(a.mode.upper(), *a.cases, f'3 x ({a.warm}+{a.seconds})s each, excluding setup and retries')
        return progress(state)
    if not re.fullmatch('[a-zA-Z0-9_-]{1,64}', a.id or ''):
        p.error('Specify --id')
    path = ART / 'performance' / a.id / 'series.json'
    if path.exists() or a.action != 'run':
        state = json.loads(path.read_text(encoding='utf8'))
    config = state['config']
    for slot, row in state['samples'].items():
        if slot not in {f'{case}-{label}{i}' for case in config['cases']
                        for i,label in enumerate(config['mode'].upper(),1)} or invalid(row, config, slot.split('-')[0]):
            p.error(f'Corrupt sample {slot}')
    progress(state)
    if a.action == 'status':
        return
    if a.action == 'run':
        hashes = [a.hash_a] + ([a.hash_b] if a.mode == 'aba' else [])
        if not all(re.fullmatch('[0-9a-fA-F]{64}', h or '') for h in hashes) or (
                a.mode == 'aba' and (a.hash_a.lower() == a.hash_b.lower() or not re.fullmatch(
                    '[0-9a-fA-F-]{36}', a.snapshot_b or ''))):
            p.error('Expected SHA256 per build and B snapshot UUID for ABA')
        if cfg != state['config']:
            p.error('Changed settings, use a new id')
        path.parent.mkdir(parents=True, exist_ok=True)
        print(a.mode.upper(), *a.cases, f'3 x ({a.warm}+{a.seconds})s each, excluding setup and retries', flush=True)
        run(state, path, a.retries)
    report = evaluate(state)
    if a.action == 'report':
        for slot, row in state['samples'].items():
            print(slot, ' '.join(f'{k}={row[k]}' for k in FIELDS))
    save(path.with_name('report.json'), report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
