import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import lab
import split
import windows_dualstack

GIB = 1024 ** 3
MAX_ATTEMPTS = 3
MAX_BUSY_CHECKS = 3
CLOSE42_HASH = '3951D96FFA6536750533922238F82F43E05228A054E5DE9F8D7600EAE4FCBCB8'
PREVIOUS_HASH = '97FE7F5F9896B20A067ADEA076708E4EC86115B1DEC932286CFC5B39D872486A'


class NotReady(Exception):
    pass


class RecoveryRequired(Exception):
    pass


def host_resources():
    command = """
$ErrorActionPreference='Stop'
$m=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
$p=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
if ($null -eq $p.PercentProcessorTime -or !$m.CommitLimit -or !$m.CommittedBytes) {throw 'No counters'}
$p.PercentProcessorTime
$m.CommitLimit - $m.CommittedBytes
"""
    output = subprocess.check_output(['pwsh', '-NoProfile', '-NonInteractive', '-Command', command],
                                     timeout=20, text=True)
    cpu, remaining = map(int, output.split())
    return cpu, remaining


def baseline():
    result = {}
    for vm in (lab.LIN, lab.WIN):
        cfg = lab.check(vm)
        try:
            tree = lab.vb('snapshot', vm, 'list', '--machinereadable')
        except subprocess.CalledProcessError as error:
            if (error.returncode != 1 or cfg.get('CurrentSnapshotUUID') or cfg.get('SnapshotName')
                    or (error.output or '').strip() != 'This machine does not have any snapshots'):
                raise
            tree = ''
        if 'miga-perf-' in tree or 'miga-perf-' in cfg.get('CurrentSnapshotName', ''):
            raise RecoveryRequired('Pending temporary snapshot')
        keys = ('CurrentSnapshot', 'memory', 'SnapFldr', 'intnet', 'nic', 'cableconnected', 'Forwarding')
        result[vm] = ({k: v for k, v in cfg.items() if k.startswith(keys)}, tree)
    return result


def preflight(before):
    cpu, remaining = host_resources()
    required = sum(int(cfg['memory']) * 1024 ** 2 for cfg, _ in before.values())
    if not 0 <= cpu <= 20 or remaining < required:
        raise NotReady(f'Host CPU {cpu}%, available commit {remaining/GIB:.2f} GiB, need {required/GIB:.2f} GiB')
    for cfg, _ in before.values():
        if shutil.disk_usage(cfg['SnapFldr'].replace('\\\\', '\\')).free < 8 * GIB:
            raise NotReady('Less than 8 GiB free on snapshot volume')


def guest(args, operation, *values):
    quote = windows_dualstack.quote
    command = (f"& {quote(args.guest_control)} -Vm {quote(args.vm)} -Operation {operation} "
               + "-GuestArguments @(" + ",".join(map(quote, values)) + "); exit $LASTEXITCODE")
    with tempfile.TemporaryFile() as output:
        proc = subprocess.Popen(['pwsh', '-NoProfile', '-NonInteractive', '-Command', command], stdout=output)
        try:
            code = proc.wait(timeout=180)
        except BaseException as error:
            command = (f"Get-CimInstance Win32_Process -Filter \"ParentProcessId={proc.pid} AND Name='VBoxManage.exe'\" "
                       "| Where-Object CommandLine -Match ' guestcontrol ' | ForEach-Object {Stop-Process -Id $_.ProcessId}")
            try:
                subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', command],
                               timeout=10, check=True)
                proc.wait(timeout=10)
            except Exception as cleanup:
                if proc.poll() is None:
                    proc.kill()
                raise RecoveryRequired('Verify Guest Control cleanup') from cleanup
            if isinstance(error, subprocess.TimeoutExpired):
                raise TimeoutError('Guest Control stalled') from None
            raise
        if code:
            raise RuntimeError(f'Guest {operation} failed ({code})')
        output.seek(0)
        return output.read().decode(errors='replace').splitlines()


def select_candidate(driver):
    candidate = lab.HERE.parents[1] / 'Build' / 'split-lab' / 'B' / 'close42'
    digest = hashlib.sha256((candidate / 'miga_client.exe').read_bytes()).hexdigest().upper()
    if digest != CLOSE42_HASH:
        raise ValueError('Unexpected close42 build')
    driver.builds['B'] = candidate
    driver.digests['B'] = digest


def load_driver(path):
    if not __debug__:
        raise ValueError('The lab driver requires Python assertions')
    spec = importlib.util.spec_from_file_location('miga235full', path)
    driver = importlib.util.module_from_spec(spec)
    saved = sys.path[:], lab.vb, lab.guest, windows_dualstack.guest
    try:
        spec.loader.exec_module(driver)
    finally:
        sys.path[:], lab.vb, lab.guest, windows_dualstack.guest = saved
    select_candidate(driver)
    driver.guest = guest
    driver.run_series = lambda *args: run_series(driver, *args)
    return driver


@contextmanager
def stage(driver, label):
    before = baseline()
    preflight(before)
    ensure_running(driver)
    try:
        with driver.stage(label) as session:
            yield session
    finally:
        try:
            after = baseline()
        except Exception as error:
            raise RecoveryRequired('Cannot confirm rollback') from error
        if before != after:
            raise RecoveryRequired('Snapshot tree or machine settings changed')


def ensure_running(driver):
    if (driver.base / 'STOP').exists():
        raise InterruptedError('STOP')


def run(driver, operation):
    lock = driver.base / 'controller.lock'
    try:
        with lock.open('x', encoding='ascii') as handle:
            handle.write(str(os.getpid()))
    except FileExistsError:
        raise RecoveryRequired('Check controller and rollback before removing controller.lock') from None
    saved = lab.vb, lab.guest, windows_dualstack.guest
    blocked = False
    try:
        lab.vb = getattr(driver, 'wrapped', lab.vb)
        lab.guest = windows_dualstack.guest = guest
        for attempt in range(3):
            ensure_running(driver)
            try:
                return operation()
            except (TimeoutError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                if isinstance(error, subprocess.SubprocessError) and error.cmd[1:2] != ['startvm']:
                    raise
                if attempt == 2:
                    raise
                ensure_running(driver)
                print('Restart after rollback:', type(error).__name__, flush=True)
                time.sleep(30)
    except RecoveryRequired:
        blocked = True
        raise
    finally:
        lab.vb, lab.guest, windows_dualstack.guest = saved
        if not blocked:
            lock.unlink()


def save(path, state):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(state, indent=2, allow_nan=False), encoding='utf8')
    temporary.replace(path)


def preflight_failure(item):
    return item.get('row') is None and 'Guest background load did not settle' in item.get('error', '')


def prepare_series(driver, mode, names, tag, calibration, plan, *, timing=None, validate=split.sample):
    if (mode not in ('aaa', 'aba') or not re.fullmatch('[a-zA-Z0-9_-]{1,64}', tag)
            or not names or len(names) != len(set(names)) or not set(names) <= plan.keys()
            or split.RETIRED.intersection(names)):
        raise ValueError('Invalid series')
    stem = tag + '-28' if tag in ('aaa', 'aba', 'repeat') else tag
    path = driver.base / (stem + '-close42.json')
    source = path
    if not path.exists() and tag in ('aaa', 'aba'):
        previous = (driver.base / (name + '.json') for name in (stem, tag))
        source = next((file for file in previous if file.exists()), path)
    config = dict(split.STANDARD | (timing or {}), mode=mode, cases=names,
                  hash_a=driver.digests['A'], hash_b=driver.digests['B'], calibrationKbps=calibration)
    state = dict(id=tag, server=driver.sha, config=config, samples={}, rejects=[], missing=[], safety={})
    phases = [(label, [(name, f'{name}-{label}{i}') for name in names])
              for i, label in enumerate(mode.upper(), 1)]
    if source.exists():
        state = json.loads(source.read_text(encoding='utf-8-sig'))
        if source != path:
            state = split.current_series(state, plan)
            if (mode == tag == 'aaa' and 'B' not in state and config['hash_b'] == CLOSE42_HASH
                    and state['config'].get('hash_b') == PREVIOUS_HASH):
                state['config']['hash_b'] = CLOSE42_HASH
        if state['id'] != tag or state['config'] != config or state['server'] != driver.sha:
            raise ValueError('Configuration changed')
        slots = {slot: (name, label) for label, points in phases for name, slot in points}
        if any(item['slot'] not in slots for item in state['rejects']) or set(state['missing']) - slots.keys():
            raise ValueError('Unknown rejected or missing interval')
        for slot, row in state['samples'].items():
            name, label = slots[slot]
            if not state['env'] or not state[label].endswith(' ' + driver.digests[label]):
                raise ValueError('Missing environment or inconsistent build')
            validate(name, plan[name], row, label == 'B')
    rejected = Counter(item['slot'] for item in state['rejects'] if not preflight_failure(item))
    exhausted = [slot for _, points in phases for _, slot in points
                 if slot not in state['samples'] and rejected[slot] >= MAX_ATTEMPTS]
    if state['missing'] != exhausted or source != path:
        state['missing'] = exhausted
        save(path, state)
    return path, state, phases, rejected


def measure_attempt(driver, path, state, name, slot, case, label, logs, proc, validate, attempt):
    config = state['config']
    for check in range(MAX_BUSY_CHECKS):
        ensure_running(driver)
        print(state['id'], len(state['samples']), slot, attempt, flush=True)
        row = None
        try:
            row = driver.sample(name, case, label, logs, proc, seconds=config['seconds'], warm=config['warm'])
            validate(name, case, row, label == 'B')
        except (RuntimeError, ValueError, KeyError, IndexError, ZeroDivisionError) as error:
            item = dict(slot=slot, error=str(error)[:500], row=row)
            busy = preflight_failure(item)
            item['phase'] = 'preflight' if busy else 'measurement'
            state['rejects'].append(item)
            save(path, state)
            if proc.poll() is not None:
                raise
            if not busy:
                return False
            if check + 1 == MAX_BUSY_CHECKS:
                raise NotReady('Guest background did not settle, measurement budget unchanged') from error
        else:
            state['samples'][slot] = row
            return True


def run_series(driver, mode, names, tag, calibration, plan, *, timing=None, validate=split.sample):
    path, state, phases, rejected = prepare_series(driver, mode, names, tag, calibration, plan,
                                                   timing=timing, validate=validate)
    with ExitStack() as stack:
        active = None
        for label, points in phases:
            todo = [(name, slot) for name, slot in points
                    if slot not in state['samples'] and rejected[slot] < MAX_ATTEMPTS]
            if not todo:
                continue
            for name, slot in todo:
                case = plan[name]
                for attempt in range(rejected[slot] + 1, MAX_ATTEMPTS + 1):
                    if active != label or attempt == MAX_ATTEMPTS:
                        stack.close()
                        ensure_running(driver)
                        env, build, logs, proc = stack.enter_context(stage(driver, label))
                        if (not build.endswith(' ' + driver.digests[label]) or state.setdefault(label, build) != build
                                or not env or state.setdefault('env', env) != env):
                            raise ValueError('Environment changed')
                        active = label
                        save(path, state)
                    if measure_attempt(driver, path, state, name, slot, case, label, logs, proc, validate, attempt):
                        break
                else:
                    if slot not in state['missing']:
                        state['missing'].append(slot)
                save(path, state)
    return state


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--run-full', type=Path, required=True, metavar='MIGA235FULL.PY')
    driver = load_driver(parser.parse_args().run_full)
    run(driver, driver.main)
