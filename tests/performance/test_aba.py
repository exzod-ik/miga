import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from aba import compare, evaluate


def sample(cpu, **overrides):
    row = dict(cpu=cpu, txMbps=10, rxMbps=10, txPPS=2000, rxPPS=2000,
               udpSent=10000, udpLost=0, tcpSent=10000, tcpRetrans=0, p95=10, p99=40)
    return row | overrides


class Acceptance(unittest.TestCase):
    def test_primary_cases_require_both_neighbors(self):
        result = compare('mixed', [sample(20), sample(17), sample(19)])
        self.assertEqual(result['deltaPP'], [3, 2])
        self.assertEqual(result['gainPercent'], [15, 200 / 19])
        self.assertEqual(result['minimumPP'], 2)
        self.assertEqual(result['minimumPercent'], 200 / 19)
        self.assertEqual(result['cpu'], 'uncertain')
        for case, b, a in [('many', 8.85417, 10), ('mixed', 17.03615, 20)]:
            with self.subTest(case=case):
                self.assertEqual(compare(case, [sample(a), sample(b), sample(30)])['cpu'], 'uncertain')
                self.assertEqual(compare(case, [sample(a), sample(b - .000001), sample(30)])['cpu'], 'pass')
                self.assertEqual(compare(case, [sample(40), sample(27), sample(30)])['cpu'], 'pass')
                self.assertEqual(compare(case, [sample(40), sample('27.000000000000000001'), sample(30)])['cpu'], 'fail')
                regression = compare(case, [sample(30), sample(21), sample(20)])
                self.assertEqual(regression['minimumPercent'], -5)
                self.assertEqual(regression['cpu'], 'fail')

    def test_growth_limits_include_equality_even_with_zero_idle_cpu(self):
        for case, b in [('idle', .58533), ('direct', 11.59506), ('split', 10.50456), ('full', 11.07096)]:
            with self.subTest(case=case):
                last = dict(cpu=0) if case == 'idle' else sample(10)
                result = compare(case, [sample(20), sample(b), last])
                self.assertEqual(result['cpu'], 'pass')
                if case == 'idle':
                    self.assertIsNone(result['minimumPercent'])
                self.assertEqual(compare(case, [last, sample(b + .000001), sample(20)])['cpu'], 'fail')

    def test_comparable_load_and_loss_limits_against_both_neighbors(self):
        candidate = sample(15, txMbps=9.8, rxMbps=10.2, txPPS=2040, rxPPS=1960,
                           udpLost=11, tcpRetrans=11)
        baseline = sample(20, udpLost=1, tcpRetrans=1)
        result = compare('many', [baseline, candidate, baseline])
        self.assertEqual(result['quality'], [])
        self.assertEqual(result['verdict'], 'pass')
        for k, v in dict(txMbps=10.01, rxMbps=9.99, txPPS=1999, rxPPS=2001,
                         udpLost=0, tcpRetrans=0).items():
            with self.subTest(metric=k):
                bad = compare('many', [baseline, candidate, baseline | {k: v}])
                self.assertEqual(bad['quality'], [k])
                self.assertEqual(bad['verdict'], 'review')
        empty = sample(5, udpSent=0, tcpSent=0)
        self.assertEqual(compare('idle', [empty] * 3)['quality'], [])
        self.assertEqual(compare('full', [empty] * 3)['verdict'], 'incomplete')

    def test_latency_median_uses_each_baselines_own_allowance(self):
        first = sample(20, p95=10, p99=20)
        last = sample(20, p95=30, p99=60)
        middle = sample(14, p95=21.25, p99=42, p50=10)
        result = compare('mixed', [first, middle, last])
        self.assertEqual(result['quality'], [])
        self.assertEqual(result['medianExcessMs'], {'p95': 0, 'p99': 0})
        for key in ('p95', 'p99'):
            bad = compare('mixed', [first, middle | {key: middle[key] + .001}, last])
            self.assertEqual(bad['quality'], [key])
            self.assertEqual(bad['medianExcessMs'][key], .001)

    def test_repeat_only_disputed_cases_and_keep_independent_failures(self):
        cases = ['idle', 'direct', 'many', 'mixed', 'split', 'full']
        cfg = dict(mode='aba', seconds=120, warm=30, rate=2000, transport='3.0', cases=cases)
        data = {f'{case}-{slot}': sample(cpu) for case in cases
                for slot, cpu in [('A1', 20), ('B2', 15), ('A3', 20)]}
        state = dict(config=cfg, samples=data)
        self.assertEqual(evaluate(state)['verdict'], 'pass')
        repeat = dict(config=cfg | {'cases': ['mixed']},
                      samples={k: v for k, v in data.items() if k.startswith('mixed-')})
        data['mixed-B2'] = sample(17)
        data['mixed-A3'] = sample(19)
        self.assertEqual(evaluate(state)['repeat'], ['mixed'])
        self.assertEqual(evaluate(state, repeat)['verdict'], 'pass')
        data['mixed-B2'] = sample(15, rxPPS=2050)
        self.assertEqual(evaluate(state)['verdict'], 'review')
        self.assertEqual(evaluate(state, repeat)['verdict'], 'pass')
        repeat['samples']['mixed-B2'] = sample(15, udpLost=11)
        failed = evaluate(state, repeat)
        self.assertEqual(failed['verdict'], 'fail')
        self.assertEqual(failed['repeat'], [])
        self.assertEqual(failed['cases']['mixed']['original']['quality'], ['rxPPS'])
        data['many-B2'] = sample(19)
        self.assertEqual(evaluate(state)['verdict'], 'fail')
        data.pop('many-A3')
        self.assertEqual(evaluate(state)['cases']['many']['verdict'], 'incomplete')

    def test_cli_reads_bench_state_without_rounding_or_accepting_control_runs(self):
        cases = ['idle', 'direct', 'many', 'mixed', 'split', 'full']
        cfg = dict(mode='aba', seconds=120, warm=30, rate=2000, transport='3.0', cases=cases)
        data = {f'{case}-{slot}': sample(cpu) for case in cases
                for slot, cpu in [('A1', 30), ('B2', 15), ('A3', 30)]}
        data['mixed-B2'] = sample('boundary')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'state.json'
            for mode, expected in [('aba', 'fail'), ('aaa', 'partial')]:
                cfg['mode'] = mode
                raw = json.dumps(dict(config=cfg, samples=data))
                path.write_text(raw.replace('"boundary"', '27.000000000000000001'), encoding='utf8')
                output = subprocess.check_output([sys.executable, '-B', Path(__file__).with_name('aba.py'), path])
                self.assertEqual(json.loads(output)['verdict'], expected)

    def test_invalid_measurements_do_not_establish_a_gain(self):
        for invalid in (dict(cpu=-1), dict(cpu=101), dict(udpLost=-1), dict(udpLost=10001),
                        dict(p95=-1), dict(hang=True), dict(sec=30)):
            with self.subTest(row=invalid):
                result = compare('many', [sample(20), sample(15) | invalid, sample(20)])
                self.assertEqual(result['verdict'], 'incomplete')

    def test_measured_series_requires_matching_installed_clients_and_lab(self):
        cfg = dict(mode='aba', seconds=120, warm=30, rate=2000, transport='3.0',
                   cases=['idle', 'direct', 'many', 'mixed', 'split', 'full'],
                   hash_a='a' * 64, hash_b='b' * 64)
        data = {f'{case}-{slot}': sample(cpu, sec=120, service=2, dpc=1, irq=1, generator=5,
                                         p50=1, background=1, lag=0, pid=4, udpSent=120000)
                for case in cfg['cases'] for slot, cpu in [('A1', 30), ('B2', 15), ('A3', 30)]}
        for slot in ('A1', 'B2', 'A3'):
            data['idle-' + slot]['udpSent'] = 0
        state = dict(config=cfg, samples=data, server='f' * 64, env='ENV Windows',
                     A='BUILD 1.4 ' + cfg['hash_a'], B='BUILD 1.4 ' + cfg['hash_b'])
        self.assertEqual(evaluate(state)['verdict'], 'pass')
        with self.assertRaises(ValueError):
            evaluate(state | {'B': state['A']})
        for key in ('sec', 'service', 'dpc', 'irq', 'generator', 'p50', 'pid', 'lag', 'background'):
            incomplete = {k: v for k, v in data['many-B2'].items() if k != key}
            with self.subTest(missing=key):
                result = evaluate(state | {'samples': data | {'many-B2': incomplete}})
                self.assertEqual(result['cases']['many']['verdict'], 'incomplete')
        data['mixed-B2']['p95'] = 30
        repeat = state | {'config': cfg | {'cases': ['mixed']},
                          'samples': {k: v for k, v in data.items() if k.startswith('mixed-')}}
        for key in ('env', 'server'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                evaluate(state, repeat | {key: 'e' * 64})
