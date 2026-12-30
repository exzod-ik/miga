import json
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from split import SAFETY, STANDARD, evaluate, plan

PRIMARY = 'download-80-0'


def series(mode):
    cases = plan(100000, 80000)['cases']
    cfg = dict(STANDARD, mode=mode, cases=list(cases), calibrationKbps=dict(direct=100000, mixed=80000),
               hash_a='a' * 64, hash_b='b' * 64)
    samples = {}
    for name, case in cases.items():
        for i, label in enumerate(mode.upper(), 1):
            row = dict(cpu=32 if label == 'B' else (41 if i == 2 else 40),
                       sec=120, pid=1, lag=0, background=1, service=10, dpc=1, irq=1, generator=1,
                       txMbps=1, rxMbps=10, txPPS=1000, rxPPS=2000, tcpSent=10000, tcpRetrans=0,
                       udpSent=0, udpLost=0, p50=1, p95=10, p99=40)
            if case['kind'] == 'download':
                n = case['targetBps'] * 120 // 8
                row.update(direct=case['direct'], tunnel=case['tunnel'], targetBps=case['targetBps'],
                           syntheticIps=case['syntheticIps'], directBytes=n // 2 if case['tunnel'] else n,
                           tunnelBytes=n // 2 if case['tunnel'] else 0, rxMbps=case['targetBps'] / 1000000)
                if label == 'B':
                    row.update(activeRedirect=case['syntheticIps'], passPct=50, directMiss=True)
            elif case['kind'] == 'connect':
                row.update(opened=case['connectionsPerSecond'] * 120, closed=case['connectionsPerSecond'] * 120)
            elif name != 'idle':
                row['udpSent'] = 120000
            samples[f'{name}-{label}{i}'] = row
    return dict(id=mode, config=cfg, samples=samples, safety=dict.fromkeys(SAFETY, True),
                server='e' * 64, env='same', A='client ' + cfg['hash_a'], B='client ' + cfg['hash_b'])


def retry(state, name):
    data = deepcopy(state)
    data['id'] = name
    data['config']['cases'] = [name]
    data['samples'] = {k: v for k, v in data['samples'].items() if k.rsplit('-', 1)[0] == name}
    return data


class Split(unittest.TestCase):
    def setUp(self):
        self.a = series('aaa')
        self.b = series('aba')

    def result(self, *repeats):
        return evaluate(self.a, self.b, *repeats)

    def test_plan_and_cli(self):
        workload = plan(100000, 80000)
        self.assertEqual(workload['secondsWithoutSetup'], 25200)
        self.assertEqual(len(workload['cases']), 28)
        self.assertFalse(any(name.startswith('remove-') for name in workload['cases']))
        self.assertEqual(len(self.a['samples']) + len(self.b['samples']), 168)
        cases = workload['cases']
        self.assertEqual(sum(c['cpuPolicy'] == 'gain' for c in cases.values()), 4)
        self.assertEqual(cases['balanced-50-1000']['targetBps'], 40000000)
        self.assertEqual(cases['balanced-80-100']['targetBps'], 64000000)
        self.assertEqual(cases['download-80-5000']['cpuPolicy'], 'stress')
        with self.assertRaises(ValueError):
            plan(1, 0)
        with TemporaryDirectory() as directory:
            paths = []
            for state in (self.a, self.b):
                path = Path(directory) / state['id']
                path.write_text(json.dumps(state), encoding='utf8')
                paths.append(path)
            cmd = [sys.executable, '-B', str(Path(__file__).with_name('split.py'))]
            output = subprocess.check_output([*cmd, 'report', *paths])
            self.assertEqual(json.loads(output)['verdict'], 'pass')
            output = subprocess.check_output([*cmd, 'plan', '--direct-kbps', '100000', '--mixed-kbps', '80000'])
            self.assertEqual(json.loads(output), workload)

    def test_legacy_report_preserves_sources_and_strict_checks(self):
        for state in (self.a, self.b):
            state['config']['cases'].extend(['remove-1', 'remove-3', 'remove-4', 'remove-50'])
            state['samples']['remove-4-A1'] = {'hang': True}
        before = deepcopy(self.a)
        result = self.result()
        self.assertEqual(self.a, before)
        self.assertEqual(result['verdict'], 'pass')
        self.assertEqual(len(result['cases']), 28)
        del self.a['samples']['idle-A2']
        self.assertEqual(self.result()['verdict'], 'incomplete')
        self.b['safety']['tcpPass'] = False
        self.assertEqual(self.result()['verdict'], 'fail')
        self.a['config']['cases'].remove('remove-3')
        with self.assertRaises(ValueError):
            self.result()

    def test_worst_neighbor_gain_and_current_noise(self):
        row = self.b['samples'][PRIMARY + '-B2']
        self.assertTrue(self.result()['cases'][PRIMARY]['goal20'])
        row['cpu'] = 36
        self.assertEqual(self.result()['verdict'], 'pass')
        row['cpu'] = '36.000000000000000001'
        self.assertEqual(self.result()['verdict'], 'fail')
        row['cpu'] = 36
        self.a['samples'][PRIMARY + '-A2']['cpu'] = 44
        report = self.result()
        self.assertEqual(report['verdict'], 'uncertain')
        self.assertEqual(report['cases'][PRIMARY]['minimumPP'], 4)
        self.assertEqual(report['cases'][PRIMARY]['minimumPercent'], 10)
        self.assertEqual(report['cases'][PRIMARY]['rangePP'], 4)
        self.b['samples'][PRIMARY + '-A3']['cpu'] = 39
        self.assertEqual(self.result()['verdict'], 'fail')

    def test_other_points_and_stress(self):
        self.b['samples']['download-80-5000-B2']['cpu'] = 99
        for case in ('idle', 'mixed', 'many', 'download-50-0', 'balanced-80-500', 'connect-100'):
            self.b['samples'][case + '-B2']['cpu'] = 41
        self.assertEqual(self.result()['verdict'], 'pass')
        self.b['samples']['balanced-80-500-B2']['cpu'] = 41.001
        self.assertEqual(self.result()['verdict'], 'fail')

    def test_quality_limits_and_multiple_repeats(self):
        row = self.b['samples'][PRIMARY + '-B2']
        row.update(txMbps=1.02, rxPPS=1960, tcpRetrans=10, p95=11, p99=42)
        echo = self.b['samples']['full-B2']
        echo['udpLost'] = 120
        self.assertEqual(self.result()['verdict'], 'pass')
        repeat1 = retry(self.b, PRIMARY)
        repeat2 = retry(self.b, 'full')
        row.update(txMbps=1.021, rxPPS=1959, tcpRetrans=11, p95=11.1, p99=42.01)
        echo['udpLost'] += 1
        bad = self.result()
        self.assertEqual(bad['repeat'], [PRIMARY, 'full'])
        self.assertEqual(bad['cases'][PRIMARY]['quality'], ['p95', 'p99', 'rxPPS', 'tcpRetrans', 'txMbps'])
        self.assertEqual(self.result(repeat1, repeat2)['verdict'], 'pass')
        failed = self.result(retry(self.b, PRIMARY), repeat2)
        self.assertEqual(failed['verdict'], 'fail')
        self.assertEqual(failed['cases'][PRIMARY]['original']['verdict'], 'review')
        with self.assertRaises(ValueError):
            self.result(repeat1, repeat1 | {'id': 'again'})

    def test_no_acceptance_with_missing_or_wrong_load(self):
        for name, change in [('balanced-80-100', dict(directBytes=1)), (PRIMARY, dict(targetBps=1)),
                             (PRIMARY, dict(rxMbps=8)), (PRIMARY, dict(txMbps=100)),
                             (PRIMARY, dict(directMiss=False)), (PRIMARY, dict(passPct=0)),
                             ('download-80-5000', dict(activeRedirect=0)),
                             ('connect-10', dict(opened=1)), ('connect-100', dict(closed=42)),
                             ('many', dict(udpSent=0)), ('idle', dict(cpu=101)), ('full', dict(hang=True))]:
            with self.subTest(name=name, change=change):
                key = name + '-B2'
                before = self.b['samples'][key]
                self.b['samples'][key] = before | change
                self.assertEqual(self.result()['verdict'], 'incomplete')
                self.b['samples'][key] = before
        del self.a['samples']['idle-A2']
        self.assertEqual(self.result()['verdict'], 'incomplete')

    def test_uncertain_once_and_safety_veto(self):
        self.a['samples'][PRIMARY + '-A2']['cpu'] = 48
        retried = self.result(retry(self.b, PRIMARY))
        self.assertEqual(retried['verdict'], 'uncertain')
        self.assertEqual(retried['repeat'], [])
        del self.b['safety']['continuousRedirect']
        self.assertEqual(self.result()['verdict'], 'incomplete')
        self.b['safety']['continuousRedirect'] = False
        self.assertEqual(self.result()['verdict'], 'fail')

    def test_mismatched_runs(self):
        for key in ('env', 'server', 'A'):
            with self.assertRaises(ValueError):
                evaluate(self.a | {key: 'other'}, self.b)
        self.b['config']['calibrationKbps']['mixed'] = 79000
        with self.assertRaises(ValueError):
            self.result()

    def test_cpu_failure_is_not_retryable_even_with_quality_failure(self):
        self.b['samples'][PRIMARY + '-B2'].update(cpu=39, p99=1000)
        result = self.result()
        self.assertEqual(result['verdict'], 'fail')
        self.assertEqual(result['repeat'], [])

    def test_reduced_delivery_is_quality_failure_not_bad_sample(self):
        self.b['samples'][PRIMARY + '-B2'].update(rxMbps=40, directBytes=600000000)
        report = self.result()
        self.assertEqual(report['cases'][PRIMARY]['quality'], ['rxMbps'])
        self.assertEqual(report['repeat'], [PRIMARY])
        self.assertEqual(self.result(retry(self.b, PRIMARY))['verdict'], 'fail')

    def test_download_rounding_and_ack_only(self):
        for state in (self.a, self.b):
            state['config']['calibrationKbps']['direct'] = 1250000
            for key, row in state['samples'].items():
                if key.startswith('download-'):
                    rate = 625000000 if '-50-' in key else 1000000000
                    row.update(txMbps=0, targetBps=rate, directBytes=rate * 15,
                               rxMbps=round(rate / 1e6 * 120 / 120.0000049, 5))
        self.assertEqual(self.result()['verdict'], 'pass')

    def test_repeat_hashes_and_safety_are_checked(self):
        repeat = retry(self.b, PRIMARY)
        self.b['samples'][PRIMARY + '-B2']['p99'] = 1000
        repeat['safety']['continuousRedirect'] = False
        result = self.result(repeat)
        self.assertEqual(result['verdict'], 'fail')
        self.assertEqual(result['safetyFailed'], ['continuousRedirect'])
        for field in ('hash_a', 'hash_b'):
            with self.assertRaises(ValueError):
                self.result(repeat | {'config': repeat['config'] | {field: 'f' * 64}})


if __name__ == '__main__':
    unittest.main()
