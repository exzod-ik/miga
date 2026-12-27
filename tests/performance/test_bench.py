import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from bench import invalid, run
from lab import FIELDS, WIN, rollback
from results import NOISE, compare, evaluate


def sample(cpu, **values):
    row = dict.fromkeys(FIELDS, 1)
    row.update(cpu=cpu, sec=120, udpSent=120000, tcpSent=10000, udpLost=0, tcpRetrans=0)
    row.update(values)
    return row


class Tests(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(transport='3.0', mode='aaa', cases=['mixed'], seconds=120, warm=30, rate=2000,
                        background=5, hash_a='a', hash_b='b', snapshot_b='snapshot')
        self.state = dict(config=self.cfg, samples={}, errors=[], rejects=[])

    def test_signed(self):
        result = compare('mixed', [sample(20), sample(17), sample(19)])
        self.assertEqual(result['cpu'], 'uncertain')
        self.assertEqual(result['deltaPP'], [3,2])
        self.assertEqual(compare('mixed', [sample(20), sample(16), sample(15)])['cpu'], 'fail')

    def test_boundaries(self):
        self.assertEqual(compare('many', [sample(20),sample(18),sample(20)])['cpu'], 'pass')
        self.assertEqual(compare('idle', [sample(0),sample(.58533),sample(0)])['cpu'], 'pass')
        self.assertEqual(compare('idle', [sample(0),sample(.58534),sample(0)])['cpu'], 'fail')

    def test_quality(self):
        rows = [sample(20), sample(14, p95=2, p99=2.1, udpLost=120, tcpRetrans=11,
                                   txMbps=1.02, rxPPS=.979), sample(20)]
        self.assertEqual(compare('mixed',rows)['quality'], ['p99','rxPPS','tcpRetrans'])
        self.assertIsNone(invalid(rows[1], self.cfg, 'mixed'))

    def test_invalid(self):
        for change in (dict(hang=True),dict(sec=123),dict(background=6),dict(udpSent=3),
                       dict(cpu=float('nan')),dict(pid=0),dict(lag=2000)):
            self.assertTrue(invalid(sample(21) | change, self.cfg,'mixed'))

    def test_resume(self):
        self.state['samples']['mixed-A1'] = sample(20)
        self.assertEqual(evaluate(self.state)['verdict'],'incomplete')
        events = []
        def measure(*args):
            events.append('sample')
            return sample(19, hang=events.count('sample')==1)

        @contextmanager
        def fake(*args):
            try:
                yield dict(build='a',env='win',server='linux'), measure
            finally:
                events.append('rollback')

        with tempfile.TemporaryDirectory() as root, patch('bench.session',fake), redirect_stdout(StringIO()):
            path = Path(root)/'test.json'
            with self.assertRaises(RuntimeError):
                run(self.state, path, 0)
            self.assertEqual(events, ['sample','rollback'])
            run(self.state, path, 0)
            run(self.state, path, 0)
        self.assertEqual(events.count('sample'), 3)
        self.assertEqual(len(self.state['rejects']), 1)
        self.assertEqual(evaluate(self.state)['verdict'], 'partial')

    def test_complete_matrix(self):
        self.cfg.update(mode='aba', cases=list(NOISE))
        for case in NOISE:
            for slot, cpu in [('A1',20),('B2',15),('A3',20)]:
                self.state['samples'][case+'-'+slot] = sample(cpu)
        self.assertEqual(evaluate(self.state)['verdict'], 'pass')
        self.state['samples']['mixed-B2']['udpLost'] = 121
        self.assertEqual(evaluate(self.state)['verdict'], 'review')
        self.state['samples']['many-B2']['cpu'] = 22
        self.assertEqual(evaluate(self.state)['verdict'], 'fail')
        self.cfg['transport'] = '2.1'
        self.assertEqual(evaluate(self.state)['verdict'], 'partial')

    def test_rollback_guard(self):
        with patch('lab.info', return_value={'CurrentSnapshotName':'foreign'}), patch('lab.vb') as vb:
            with self.assertRaises(RuntimeError):
                rollback(WIN, 'ours', None)
            vb.assert_not_called()

    def test_aba(self):
        self.cfg['mode'] = 'aba'
        events = []

        @contextmanager
        def fake(digest, candidate, server, transport, background_limit):
            events.append((digest,candidate))
            try:
                yield dict(build=digest,env='win',server='linux'), lambda *args: sample(20)
            finally:
                events.append('rollback')

        with tempfile.TemporaryDirectory() as root, patch('bench.session',fake), redirect_stdout(StringIO()):
            run(self.state, Path(root)/'test.json', 0)
        self.assertEqual(events, [('a',None),'rollback',('b','snapshot'),'rollback',('a',None),'rollback'])
