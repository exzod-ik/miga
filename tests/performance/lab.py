import hashlib
import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, ExitStack
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
E2E = HERE.parent / 'e2e'
ART = HERE.parents[1] / 'Artifacts'
sys.path.insert(0, str(E2E))
from windows_dualstack import guest, powershell
from dualstack import background

WIN = 'a2eccdfe-95d1-400e-a87c-2776566dee7a'
LIN = 'cc080d8c-ac4d-4872-ace0-acdf9b1b73e7'
CONTROL = ART / 'miga-e2e-vm/Invoke-MigaGuest.ps1'
KEY = CONTROL.parent / 'credentials/MIGA-22/root_ed25519'
HOSTS = ART / 'MIGA-24/known_hosts'
SSH = ['ssh', '-T', '-p', '2222', '-i', str(KEY), '-o', 'BatchMode=yes', '-o',
       'StrictHostKeyChecking=yes', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=5',
       '-o', f'UserKnownHostsFile={HOSTS}', 'root@127.0.0.1']
GUEST = SimpleNamespace(vm='MIGA E2E 20261115', guest_control=CONTROL)
FIELDS = ('sec cpu service dpc irq generator txMbps rxMbps txPPS rxPPS udpSent udpLost '
          'tcpSent tcpRetrans p50 p95 p99 lag pid background').split()


def vb(*args):
    return subprocess.check_output([r'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe', *args],
                                   timeout=150, encoding='utf8', errors='replace')


def info(vm):
    raw = vb('showvminfo', vm, '--machinereadable')
    return dict(re.findall(r'^([^=\n]+)="?([^"\n]*)', raw, re.M))


def check(vm):
    cfg = info(vm)
    nics = {k: v for k, v in cfg.items() if re.fullmatch('nic[0-9]+', k) and v != 'none'}
    expected = {'nic1':'nat', 'nic2':'intnet'} if vm == WIN else {'nic2':'nat','nic3':'intnet'}
    if cfg['UUID'] != vm or cfg['VMState'] != 'poweroff' or nics != expected:
        raise RuntimeError(f'Unexpected VM state or NICs {vm}')
    if any(cfg.get('cableconnected'+key[3:]) != 'on' for key in nics):
        raise RuntimeError('Disconnected VM adapter')
    if vm == WIN and cfg['name'] != GUEST.vm:
        raise RuntimeError('Unexpected Windows guest')
    if vm == LIN and [v for k,v in cfg.items() if k.startswith('Forwarding')] != [
            'MIGA22-SSH,tcp,127.0.0.1,2222,,22','MIGA24-explicit-ssh,tcp,127.0.0.1,2228,10.0.3.15,22']:
        raise RuntimeError('Unexpected NAT rules')
    return cfg


def rollback(vm, marker, candidate):
    cfg = info(vm)
    if cfg.get('CurrentSnapshotName') != marker and (
            not candidate or cfg.get('CurrentSnapshotUUID') != candidate):
        raise RuntimeError(f'Unexpected snapshot, manual recovery required {vm} {marker}')
    print('Restoring', vm, marker, flush=True)
    if cfg['VMState'] == 'running':
        vb('controlvm', vm, 'poweroff')
    for _ in range(30):
        if info(vm)['VMState'] == 'poweroff':
            break
        time.sleep(1)
    else:
        raise RuntimeError(f'Check VM {vm} {marker}')
    vb('snapshot', vm, 'restore', marker)
    vb('snapshot', vm, 'delete', marker)
    check(vm)


@contextmanager
def machines(candidate=None):
    for path in (CONTROL, KEY, HOSTS):
        if not path.is_file():
            raise FileNotFoundError(path)
    marker = 'miga-perf-' + secrets.token_hex(10)
    with ExitStack() as stack:
        for vm in (LIN, WIN):
            cfg = check(vm)
            snapshots = vb('snapshot', vm, 'list', '--machinereadable') if cfg.get('CurrentSnapshotUUID') else ''
            if '="miga-perf-' in snapshots:
                raise RuntimeError('Pending recovery')
            if vm == WIN and candidate and candidate not in re.findall(
                    r'SnapshotUUID[-0-9]*="([^"]+)"', snapshots):
                raise ValueError('Unknown B snapshot')
        for vm in (LIN, WIN):
            print('Snapshot', vm, marker, flush=True)
            vb('snapshot', vm, 'take', marker)
            stack.callback(rollback, vm, marker, candidate if vm == WIN else None)
        if candidate:
            vb('snapshot', WIN, 'restore', candidate)
            check(WIN)
        vb('modifyvm', LIN, '--nic1', 'intnet', '--intnet1', marker, '--cableconnected1', 'on',
           '--cableconnected3', 'off', '--natpf2', 'delete', 'MIGA24-explicit-ssh')
        vb('modifyvm', WIN, '--cableconnected1', 'off', '--intnet2', marker)
        for vm in (LIN, WIN):
            vb('startvm', vm, '--type', 'headless')
        print('Waiting for Debian SSH', flush=True)
        for _ in range(60):
            if subprocess.run(SSH + ['echo READY'], capture_output=True, timeout=12).stdout.strip() == b'READY':
                break
            time.sleep(3)
        else:
            raise TimeoutError('SSH')
        print('Waiting for Guest Control', flush=True)
        for _ in range(16):
            try:
                if 'OK' in powershell(GUEST, "if ((Get-Service MigaClient).Status -eq 'Running') {'OK'}"):
                    break
            except RuntimeError:
                pass
            time.sleep(4)
        else:
            raise TimeoutError('Guest Control')
        yield [Path(info(vm)['LogFldr'].replace('\\\\','\\')) / 'VBox.log' for vm in (WIN,LIN)]


@contextmanager
def session(digest, candidate=None, server_hash=None, transport='3.0', background_limit=5):
    with machines(candidate) as logs, tempfile.TemporaryDirectory() as temp:
        binary = Path(temp) / 'miga_server'
        guest(GUEST, 'copyfrom', r'C:\Program Files\M.I.G.A\miga_server', binary)
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        if server_hash and server_hash != sha:
            raise ValueError('Server changed')
        files = [binary, E2E / 'dualstack_lab.py', HERE / 'echo_lab.py']
        cmd = ('set -eu; umask 077; cd "$(mktemp -d /root/migaperf.XXXXXXXX)"; ' +
               ''.join(f'head -c {p.stat().st_size} > {p.name}; ' for p in files) +
               'chmod 700 miga_server; ip link set enp0s3 up; python3 -Bu echo_lab.py ' + transport)
        with background(SSH + [cmd]) as (proc, output):
            for p in files:
                proc.stdin.write(p.read_bytes())
            proc.stdin.flush()
            invitation = output.until('READY ', 45)[-1].split(' ', 1)[1]
            remote = 'C:\\perf-' + secrets.token_hex(6)
            powershell(GUEST, f"New-Item -ItemType Directory -Path '{remote}' | Out-Null")
            ticket = Path(temp) / 'invite'
            ticket.write_text(invitation, encoding='ascii')
            for p in [HERE/'guest.ps1', HERE/'Meter.cs', ticket]:
                guest(GUEST, 'copyto', p, remote + '\\' + p.name)
            ticket.unlink()
            command = f"& '{remote}\\guest.ps1' -Index 6 -Hash '{digest}' -Transport '{transport}'"
            print('Server SHA256', sha, flush=True)
            print('Checking build and routes', flush=True)
            lines = powershell(GUEST, command)
            build, = [x for x in lines if x.startswith('BUILD ')]
            env, = [x for x in lines if x.startswith('ENV ')]
            print(build, env, flush=True)
            active = output.until('ACTIVE ', 25)[-1]
            print(active, flush=True)
            if active != 'ACTIVE ' + transport:
                raise RuntimeError('Transport mismatch')

            def sample(case, warm, seconds, rate):
                offsets = [p.stat().st_size for p in logs]
                rows = powershell(GUEST, command + f' -Case {case} -Warm {warm} -Seconds {seconds} -Rate {rate} -BackgroundLimit {background_limit}')
                line, = [x[7:] for x in rows if x.startswith('SAMPLE ')]
                data = dict(zip(FIELDS, map(float, line.split(',')), strict=True))
                for path, pos in zip(logs, offsets):
                    with path.open('rb') as log:
                        log.seek(pos)
                        fragment = log.read()
                        if path.stat().st_size < pos or any(
                                x in fragment for x in (b'HeartbeatFlatlined', b'Giving up catch-up')):
                            data['hang'] = True
                if proc.poll() is not None:
                    raise RuntimeError('Lab disconnected')
                return data

            yield {'server':sha, 'env':env, 'build':build}, sample
            proc.stdin.write(b'STOP\n')
            proc.stdin.flush()
            output.until('STOPPED', 35)
