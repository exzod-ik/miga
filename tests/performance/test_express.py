import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import express
import split
from test_split import PRIMARY, series


def preview():
    state = series('aba')
    workload = express.plan(100000, 80000)
    state['config'].update(workload['standard'], cases=list(workload['cases']))
    state['samples'] = {key: state['samples'][key] for key in workload['slots']}
    for row in state['samples'].values():
        row.update(sec=30, directBytes=row['directBytes'] // 4, tunnelBytes=row['tunnelBytes'] // 4)
    return state


class Express(unittest.TestCase):
    def test_offline_plan(self):
        workload = express.plan(375000, 70000)
        self.assertEqual(list(workload['cases']), ['download-80-0', 'download-80-100',
                                                  'balanced-80-0', 'balanced-80-100'])
        self.assertEqual(workload['cases'][PRIMARY]['targetBps'], 300000000)
        self.assertEqual(workload['cases']['balanced-80-100']['targetBps'], 56000000)
        self.assertEqual(len(set(workload['slots'])), 12)
        self.assertEqual(workload['secondsWithoutSetup'], 480)
        self.assertEqual(split.plan(375000, 70000)['secondsWithoutSetup'], 25200)

    def test_worst_gain_and_regression(self):
        state = preview()
        state['samples'][PRIMARY + '-A3']['cpu'] = 30
        result = express.evaluate(state)
        self.assertAlmostEqual(result['minimumPercent'], -100 / 15)
        self.assertEqual(result['cases'][PRIMARY]['gainPercent'][0], 20)
        self.assertFalse(result['acceptance'])

    def test_incomplete(self):
        for key, value in [('sec', 120), ('lag', 376), ('background', 6), ('directMiss', False),
                           ('activeRedirect', 100), ('passPct', 0)]:
            state = preview()
            state['samples'][PRIMARY + '-B2'][key] = value
            self.assertFalse(express.evaluate(state)['complete'], key)
        state = preview()
        del state['samples'][PRIMARY + '-A1']
        self.assertIsNone(express.evaluate(state)['minimumPercent'])

    def test_suppress_aggregate(self):
        state = preview()
        state['safety']['tcpPass'] = False
        self.assertIsNone(express.evaluate(state)['minimumPercent'])
        state = preview()
        state['samples'][PRIMARY + '-B2']['p99'] = 90
        result = express.evaluate(state)
        self.assertIn('p99', result['cases'][PRIMARY]['quality'])
        self.assertIsNone(result['minimumPercent'])

    def test_strict_is_separate(self):
        with self.assertRaises(ValueError):
            split.evaluate(series('aaa'), preview())
        with self.assertRaises(ValueError):
            express.evaluate(series('aba'))
        state = preview()
        state['B'] = state['A']
        with self.assertRaises(ValueError):
            express.evaluate(state)

    def test_offline_cli(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'state.json'
            path.write_text(json.dumps(preview()), encoding='utf8')
            result = json.loads(subprocess.check_output([sys.executable, '-B', express.__file__, 'report', path]))
            self.assertEqual(result['minimumPercent'], 20)
            self.assertFalse(result['acceptance'])
