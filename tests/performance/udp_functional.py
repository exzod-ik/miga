import argparse
import importlib.util
import json
import time
from contextlib import contextmanager
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from threading import Barrier, Event

import udp_pass as udp
from udp_pass import require


TIMERS = {
    'dns-renew-299s': 299, 'dns-release-300s': 300, 'dns-still-shared-301s': 301,
    'flow-1199s': 1199, 'flow-1200s': 1200, 'flow-1201s': 1201,
}
MODES = ('B1', 'UDP')
STARTUP = ('unsolicited-cold', 'owned-direct', 'unsolicited-direct')


def schedule(plan):
    groups = defaultdict(list)
    singles = []
    for name, case in plan['scenarios'].items():
        if 'transition' in case['facts']:
            groups[case['facts']['transition']].append(name)
        elif name not in STARTUP and name not in TIMERS and name != 'shared-released':
            singles.append(name)
    for kind, ids in groups.items():
        ids.sort(key=lambda name: plan['scenarios'][name]['facts']['sequence'])
        require(ids == [f'{kind}-{i:02}' for i in range(64)], 'bad sequence ' + kind)
    require(TIMERS.keys() <= plan['scenarios'].keys(), 'missing timer')
    return dict(modes=list(MODES), startup=list(STARTUP), singles=singles, parallel=TIMERS, transitions=dict(groups),
                after={'dns-still-shared-301s': 'shared-released'})


def load_plan(folder):
    p = udp.read(folder / 'plan.json')
    expected = udp.plan(folder.name, p['baseline'], p['candidate'], p['config'], p['bench'])
    require(udp.digest(p) == udp.digest(expected), 'changed plan')
    return expected


def save(path, data):
    content = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)
    with path.open('x', encoding='utf-8', newline='\r\n') as f:
        f.write(content + '\n')


def tick(value):
    require(type(value) is int and value >= 0, 'invalid monotonic timestamp')
    return value


def check_timer(name, timing, mode):
    start = tick(timing['lastUpdateMs'])
    when = tick(timing['probeMs'])
    require((when - start) // 1000 == TIMERS[name], name + ': wrong clock boundary')
    if name.startswith('flow-'):
        require(timing['order'] in ('timer-first', 'packet-first'), name + ': timer order')
    if mode == 'B1':
        return
    if name == 'dns-renew-299s':
        require((tick(timing['checkedMs']) - start) // 1000 == 301 and timing['stillProtected'] is True
                and timing['reinstalled'] is False, name + ': no extension proof')
    if name in ('dns-release-300s', 'dns-still-shared-301s'):
        require(timing['releasedReference'] is True, name + ': reference retained')
        if name == 'dns-still-shared-301s':
            require(timing['otherReference'] is True, name + ': lost shared reference')


def check_series(kind, names, trace):
    require([row['id'] for row in trace['rows']] == names, kind + ': missing or reordered ID')
    ts = [tick(row['sentNs']) for row in trace['rows']]
    require(all(a < b for a, b in zip(ts, ts[1:])), kind + ': broken sequence')
    require(ts[15] < tick(trace['beginNs']) <= ts[16] and
            ts[47] <= tick(trace['endNs']) < ts[48], kind + ': wrong transition window')


def observation(folder, name, row):
    require(type(row['received']) is int and row['received'] >= 0, name + ': count')
    require(row['path'] and row['result'] in ('delivered', 'rejected', 'held', 'lost'),
            name + ': outcome')
    require(row['id'] == name, name + ': wrong ID')
    evidence = row['evidence']
    for key in ('sender', 'receiver', 'driver', 'client'):
        require(isinstance(evidence[key], dict) and evidence[key].get('id') == name,
                name + ': missing ' + key)
    require(evidence['sender']['sent'] is True or row['result'] == 'held', name + ': sender')
    require(tick(evidence['receiver']['count']) == row['received'], name + ': receiver')
    require(row['route'] == evidence['client']['nextRoute'], name + ': route')
    if row['path'] == 'blocked':
        require(evidence['client']['blocked'] is True and evidence['sender']['sent'] is False,
                name + ': no block proof')
    else:
        actions = evidence['driver']['actions']
        require(isinstance(actions, list) and len(actions) == (len(row['order']) or 1),
                name + ': rule observations')
        for action in actions:
            require(action['path'] in ('P', 'R') and action['rule'] and
                    action['captured'] is (action['path'] == 'R'), name + ': ambiguous path')
            require(action['isolated'] is True and tick(action['after']) - tick(action['before']) == 1,
                    name + ': ambiguous path')
        require(''.join(a['path'] for a in actions) == row['path'], name + ': wrong rule')
    if row['result'] == 'delivered':
        require(udp.digest(evidence['receiver']['normalized']) == row['packet'] and
                evidence['receiver']['normalized']['id'] == name, name + ': packet mismatch')
    result = dict(row, proof=folder, evidenceDigest=udp.digest(evidence))
    result.pop('evidence')
    return result


class TimedProbes:
    def __init__(self, backend):
        self.backend = backend
        self.identity = backend.identity

    def case(self, name, order):
        return self.backend.case(name, order)

    def arm(self, name, delay):
        token, key, origin = self.backend.seed(name)
        return dict(name=name, token=token, key=key, origin=origin, delay=delay)

    def poll(self, state):
        if 'series' in state:
            return self.backend.finish_series(state['token'])
        name, token = state['name'], state['token']
        renew = name == 'dns-renew-299s' and self.identity['mode'] == 'UDP'
        if state.get('row') is None:
            state['row'] = self.backend.at_deadline(token, state['origin'] + state['delay'] * 1000)
        if renew and state.get('extension') is None:
            state['extension'] = self.backend.extension(token, state['origin'] + 301000)
        if state['row'] is None or (renew and state['extension'] is None):
            return None
        row = state['row']
        timing = row['timing']
        timing.update(stateKey=state['key'], lastUpdateMs=state['origin'])
        if renew:
            for key in ('checkedMs', 'stillProtected', 'reinstalled'):
                timing[key] = state['extension'][key]
        return row

    def start_series(self, kind, names, begin, end):
        token = self.backend.open_series(kind)
        try:
            for seq, name in enumerate(names):
                if seq == begin:
                    self.backend.enter(token)
                if seq == end:
                    self.backend.leave(token)
                self.backend.emit(token, name)
            return dict(series=kind, token=token)
        except BaseException:
            self.backend.close(token)
            raise

    def disarm(self, state):
        self.backend.close(state['token'])


class ProbeAgent:
    def __init__(self, probes):
        self.probes = probes
        self.identity = probes.identity
        self.restored = False

    def case(self, name, order):
        return self.probes.case(name, order)

    def timer(self, name, delay, cancel):
        state = self.probes.arm(name, delay)
        try:
            deadline = time.monotonic() + delay + 90
            while not cancel.is_set():
                row = self.probes.poll(state)
                if row is not None:
                    return row
                remaining = deadline - time.monotonic()
                require(remaining > 0, name + ': timed out')
                cancel.wait(min(remaining, 5))
            raise InterruptedError(name)
        finally:
            self.probes.disarm(state)

    def transition(self, kind, names, begin, end):
        state = self.probes.start_series(kind, names, begin, end)
        try:
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                trace = self.probes.poll(state)
                if trace is not None:
                    return trace
                time.sleep(1)
            raise TimeoutError(kind)
        finally:
            self.probes.disarm(state)


@contextmanager
def lab_session(provision, identity, root):
    import lab
    with lab.machines() as logs:
        with provision(identity, root, logs) as probes:
            agent = ProbeAgent(TimedProbes(probes))
            yield agent
    agent.restored = True


def timer_group(agent, collect):
    cancel = Event()
    gate = Barrier(len(TIMERS), timeout=30)

    def timer(name, delay):
        gate.wait()
        return agent.timer(name, delay, cancel)

    with ThreadPoolExecutor(max_workers=len(TIMERS)) as pool:
        jobs = {pool.submit(timer, name, delay): name for name, delay in TIMERS.items()}
        try:
            for job in as_completed(jobs, timeout=max(TIMERS.values()) + 120):
                name = jobs[job]
                collect(name, job.result())
                if name == 'dns-still-shared-301s':
                    collect('shared-released', agent.case('shared-released', ''))
        finally:
            cancel.set()
            gate.abort()


def check_timers(ids, mode):
    timings = [ids[name]['timing'] for name in TIMERS]
    require(all(isinstance(t['stateKey'], str) and t['stateKey'].strip() for t in timings), 'timer key')
    require(len({t['stateKey'] for t in timings}) == len(TIMERS), 'shared timer state')
    require(max(t['lastUpdateMs'] for t in timings) < min(t['probeMs'] for t in timings),
            'timer windows did not overlap')
    for name in TIMERS:
        check_timer(name, ids[name]['timing'], mode)


def check_startup(root):
    if not (root / 'guest-v2').exists():
        return
    first, owned, warm = [udp.read(root / (name + '.json'))['evidence']['client'] for name in STARTUP]
    require(first['observedAt'] < owned['probeStart'] and owned['observedAt'] < warm['probeStart']
            and owned['seed'] is True and owned['finalReceipt'] == warm['initialReceipt']
            and first['pktmon'] != warm['pktmon'], 'unconfirmed startup sequence')


def run_mode(folder, plan, mode, session):
    root = folder / 'functional-evidence' / mode
    root.mkdir()
    work = schedule(plan)
    identity = udp.identity(plan, mode)
    ids = {}

    def collect(name, row, filename=None):
        require(name not in ids, name + ': duplicate')
        file = root / (filename or name + '.json')
        if filename is None:
            save(file, row)
        if name in TIMERS:
            check_timer(name, row['timing'], mode)
        ids[name] = observation(file.relative_to(folder).as_posix(), name, row)

    with session(identity.copy(), root) as agent:
        udp.check_identity(agent.identity, identity)
        save(root / 'identity.json', identity)
        failures = {}
        for name in work['startup']:
            if (root / 'guest-v2').exists():
                print(mode, name, flush=True)
            try:
                collect(name, agent.case(name, ''))
            except (ValueError, RuntimeError) as exc:
                if not (root / 'guest-v2').exists():
                    raise
                failures[name] = str(exc)[:240]
                save(root / ('failure-' + name + '.json'), dict(reason=failures[name]))
                print('INVALID', name, failures[name], flush=True)
        if not failures:
            check_startup(root)
        for kind, names in work['transitions'].items():
            if (root / 'guest-v2').exists():
                print(mode, 'series-' + kind, flush=True)
            try:
                trace = agent.transition(kind, tuple(names), 16, 48)
                file = 'series-' + kind + '.json'
                save(root / file, trace)
                check_series(kind, names, trace)
                fingerprint = udp.digest(trace)
                for row in trace['rows']:
                    collect(row['id'], row, file)
                    ids[row['id']]['seriesDigest'] = fingerprint
            except ValueError as exc:
                if not (root / 'guest-v2').exists() or str(exc) not in ('non-isolated counter', 'ambiguous rule', 'changed table', 'changed rule'):
                    raise
                failures[kind] = str(exc)
                save(root / ('failure-series-' + kind + '.json'), dict(reason=str(exc)))
        broken = [kind for kind in work['transitions'] if kind in failures]
        require(not broken, mode + ': incomplete series ' + ', '.join(broken))
        for name in work['singles']:
            if (root / 'guest-v2').exists():
                print(mode, name, flush=True)
            try:
                collect(name, agent.case(name, plan['scenarios'][name]['order']))
            except (ValueError, RuntimeError) as exc:
                if not (root / 'guest-v2').exists():
                    raise
                failures[name] = str(exc)[:240]
                save(root / ('failure-' + name + '.json'), dict(reason=failures[name]))
                print('INVALID', name, failures[name], flush=True)
                if len(failures) >= 3 and not ids:
                    break
        require(not failures, mode + ': incomplete probes ' + ', '.join(failures))
        timer_group(agent, collect)
        check_timers(ids, mode)
    require(agent.restored is True, mode + ': rollback not confirmed')
    save(root / 'restored.json', dict(restored=True, mode=mode))
    require(ids.keys() == plan['scenarios'].keys(), mode + ': incomplete')
    return dict(identity, ids=ids)


def audit(folder):
    plan = load_plan(folder)
    work = schedule(plan)
    records = udp.read(folder / 'functional.json')
    require(udp.read(folder / 'functional-evidence' / 'schedule.json') == work, 'changed schedule')
    for mode in MODES:
        root = folder / 'functional-evidence' / mode
        udp.check_identity(udp.read(root / 'identity.json'), udp.identity(plan, mode))
        restore = udp.read(root / 'restored.json')
        require(restore['restored'] is True and restore['mode'] == mode, 'missing rollback')
        ids = records[mode]['ids']

        def verify(name, row, path, fingerprint=None):
            if (root / 'guest-v1').exists() or (root / 'guest-v2').exists() or 'wire' in row['evidence']:
                if (root / 'guest-v2').exists():
                    require(row['evidence']['client'].get('schema') == 2, 'guest proof downgraded')
                from udp_guest import verify_raw
                verify_raw(row, mode)
            expected = observation(path.relative_to(folder).as_posix(), name, row)
            if fingerprint:
                expected['seriesDigest'] = fingerprint
            require(udp.digest(ids[name]) == udp.digest(expected), name + ': evidence changed')

        for name in work['startup'] + work['singles'] + list(TIMERS) + list(work['after'].values()):
            path = root / (name + '.json')
            verify(name, udp.read(path), path)
        check_startup(root)
        check_timers(ids, mode)
        for kind, names in work['transitions'].items():
            path = root / ('series-' + kind + '.json')
            trace = udp.read(path)
            check_series(kind, names, trace)
            fingerprint = udp.digest(trace)
            for row in trace['rows']:
                verify(row['id'], row, path, fingerprint)
    return compare_records(plan, records)


def compare_records(plan, records):
    for name in TIMERS:
        if not name.startswith('flow-'):
            continue
        left, right = (records[m]['ids'][name]['timing'] for m in MODES)
        require(left['order'] == right['order'], name + ': different timer order')
    return udp.functional(plan, records)


def execute(folder, session):
    plan = load_plan(folder)
    require(not any((folder / f).exists() for f in ('functional.json', 'intervals.json')),
            'use a fresh series')
    root = folder / 'functional-evidence'
    root.mkdir()
    save(root / 'schedule.json', schedule(plan))
    records = {}
    for mode in MODES:
        records[mode] = run_mode(folder, plan, mode, session)
        save(root / (mode + '.json'), records[mode])
        if mode == 'B1':
            for name, row in records[mode]['ids'].items():
                require(row['coverage'] is True and row['integrity'] is True and
                        row['mandatoryBypass'] is False, name + ': invalid baseline')
    result = compare_records(plan, records)
    save(root / 'result.json', result)
    save(folder / 'functional.json', records)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('folder', type=Path)
    parser.add_argument('--driver', type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--execute', action='store_true')
    group.add_argument('--audit', action='store_true')
    args = parser.parse_args()
    if not args.execute:
        if args.driver:
            parser.error('driver requires explicit --execute')
        if args.audit:
            result = audit(args.folder)
            print(json.dumps(result, indent=2))
            if not result['eligible']:
                raise SystemExit(1)
            return
        print(json.dumps(schedule(load_plan(args.folder)), indent=2))
        return
    if not args.driver or not __debug__:
        parser.error('requires --driver and normal Python mode')
    load_plan(args.folder)
    spec = importlib.util.spec_from_file_location('udp_functional_driver', args.driver)
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    driver.preflight(load_plan(args.folder), args.folder)
    from udp_guest import connect
    staged = connect(driver.provision)
    result = execute(args.folder.resolve(), lambda identity, root: lab_session(staged, identity, root))
    print(json.dumps(result, indent=2))
    if not result['eligible']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
