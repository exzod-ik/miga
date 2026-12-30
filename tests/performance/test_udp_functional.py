import json
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from threading import Barrier
from unittest.mock import patch

import udp_functional as runner
import udp_pass as udp
from test_udp_pass import PLAN, capture


class Fixtures:
    def __init__(self, identity):
        self.identity = identity
        self.rows = capture(identity['mode'])['ids']
        self.barrier = Barrier(6, timeout=3)
        self.closed = []
        for name, row in self.rows.items():
            normalized = dict(id=name, payload='fixture')
            row['packet'] = udp.digest(normalized)
            row['evidence'] = dict(
                sender=dict(id=name, sent=row['result'] != 'held'),
                receiver=dict(id=name, count=row['received'], normalized=normalized),
                client=dict(id=name, nextRoute=row['route'], blocked=row['result'] == 'held'),
                driver=dict(id=name, actions=[
                    dict(path=p, rule='fixture-rule', before=30, after=31, captured=p == 'R', isolated=True)
                    for p in row['path']]))
            if name in runner.TIMERS:
                row['timing'] = dict(stateKey=name, lastUpdateMs=0, order='timer-first',
                                     probeMs=runner.TIMERS[name] * 1000, checkedMs=301000,
                                     stillProtected=True, reinstalled=False,
                                     releasedReference=True, otherReference=True)

    def case(self, name, order):
        return self.rows[name]

    def arm(self, name, delay):
        self.barrier.wait()
        return name

    def start_series(self, kind, names, begin, end):
        rows = [dict(self.rows[n], sentNs=100 * i) for i, n in enumerate(names)]
        return dict(rows=rows, beginNs=100 * begin - 1, endNs=100 * end - 1)

    def poll(self, state):
        return self.rows[state] if isinstance(state, str) else state

    def disarm(self, state):
        self.closed.append(state)


class GuestFixture(Fixtures):
    def seed(self, name):
        self.barrier.wait()
        return name, name, 100

    def at_deadline(self, token, deadline):
        row = self.rows[token]
        row['timing'] = dict(order='timer-first', probeMs=deadline, releasedReference=True,
                             otherReference=True)
        return row

    def extension(self, token, deadline):
        return dict(checkedMs=deadline, stillProtected=True, reinstalled=False)

    def open_series(self, kind):
        return dict(rows=[])

    def enter(self, token):
        token['beginNs'] = len(token['rows']) * 100 - 1

    def leave(self, token):
        token['endNs'] = len(token['rows']) * 100 - 1

    def emit(self, token, name):
        token['rows'].append(dict(self.rows[name], sentNs=len(token['rows']) * 100))

    def finish_series(self, token):
        return token

    def close(self, token):
        self.closed.append(token)


class FunctionalRunner(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / PLAN['series']
        self.folder.mkdir()
        runner.save(self.folder / 'plan.json', PLAN)
        self.sessions = []
        self.restores = []

    @contextmanager
    def session(self, identity, root):
        agent = runner.ProbeAgent(Fixtures(identity))
        self.sessions.append(agent)
        try:
            yield agent
        finally:
            self.restores.append(identity['mode'])
            agent.restored = True

    def run_all(self):
        return runner.execute(self.folder, self.session)

    def test_lab_transport_offline(self):
        from types import SimpleNamespace
        guests = []

        @contextmanager
        def provision(identity, root, logs):
            guests.append(GuestFixture(identity))
            yield guests[-1]

        @contextmanager
        def machines():
            yield []

        def session(identity, root):
            return runner.lab_session(provision, identity, root)

        with patch.dict('sys.modules', lab=SimpleNamespace(machines=machines)):
            result = runner.execute(self.folder, session)
        self.assertTrue(result['eligible'])
        self.assertEqual([len(g.closed) for g in guests], [22, 22])
        self.assertEqual(runner.audit(self.folder), result)

    def test_extension_armed_before_first_result(self):
        agent = GuestFixture({'mode': 'UDP'})
        probes = runner.TimedProbes(agent)
        state = dict(name='dns-renew-299s', token='dns-renew-299s', key='dns', origin=10, delay=299)
        with patch.object(agent, 'at_deadline', return_value=None), patch.object(
                agent, 'extension', return_value=None) as extension:
            self.assertIsNone(probes.poll(state))
            extension.assert_called_once_with('dns-renew-299s', 301010)

    def test_series_cleanup(self):
        agent = GuestFixture({'mode': 'UDP'})
        probes = runner.TimedProbes(agent)
        with patch.object(agent, 'emit', side_effect=RuntimeError('send failed')):
            with self.assertRaisesRegex(RuntimeError, 'send failed'):
                probes.start_series('test', ['probe'], 16, 48)
        self.assertEqual(len(agent.closed), 1)

    def test_startup_precedes_series_and_rejects_reordered_evidence(self):
        work = runner.schedule(PLAN)
        names = ['unsolicited-cold', 'owned-direct', 'unsolicited-direct']
        self.assertEqual(work['startup'], names)
        self.assertFalse(set(names) & set(work['singles']))
        root = self.folder / 'mock-startup'
        root.mkdir()
        (root / 'guest-v2').touch()
        for i, name in enumerate(names):
            c = dict(observedAt=i*10+5, probeStart=i*10, seed=i == 1, pktmon=str(i),
                     initialReceipt=['a'], finalReceipt=['a'])
            runner.save(root / (name+'.json'), dict(evidence=dict(client=c)))
        runner.check_startup(root)
        path = root / 'unsolicited-direct.json'
        row = udp.read(path)
        row['evidence']['client']['probeStart'] = 1
        path.write_text(json.dumps(row))
        with self.assertRaisesRegex(ValueError, 'startup sequence'):
            runner.check_startup(root)

    def test_both_modes(self):
        result = self.run_all()
        self.assertTrue(result['eligible'])
        self.assertEqual(runner.audit(self.folder), result)
        self.assertTrue(udp.evaluate(self.folder)['eligible'])
        self.assertEqual(self.restores, ['B1', 'UDP'])
        for agent in self.sessions:
            self.assertEqual(len(agent.probes.closed), 22)
        records = udp.read(self.folder / 'functional.json')
        for mode in runner.MODES:
            self.assertEqual(len(records[mode]['ids']), 1099)
            for row in records[mode]['ids'].values():
                self.assertTrue((self.folder / row['proof']).is_file())
        with self.assertRaises(ValueError):
            self.run_all()

    def test_reference_failure_stops_before_next_case_and_restores(self):
        from udp_guest import ReferenceCleanupError
        original = Fixtures.case
        seen = []

        def fail(agent, name, order):
            seen.append(name)
            if name == 'tcp-protected-udp-free':
                (self.folder / 'functional-evidence' / 'B1' / 'guest-v2').touch()
                raise ReferenceCleanupError('OFF timeout')
            return original(agent, name, order)

        with patch.object(Fixtures, 'case', fail), self.assertRaisesRegex(ReferenceCleanupError, 'OFF timeout'):
            self.run_all()
        self.assertEqual(seen[-1], 'tcp-protected-udp-free')
        self.assertEqual(self.restores, ['B1'])
        self.assertFalse((self.folder / 'functional.json').exists())

    def test_missing_rule_proof_stops_and_restores(self):
        def bad(agent, name, order):
            row = agent.rows[name]
            row['evidence']['driver']['actions'][0]['after'] = 30
            return row
        with patch.object(Fixtures, 'case', bad), self.assertRaisesRegex(ValueError, 'ambiguous'):
            self.run_all()
        self.assertEqual(self.restores, ['B1'])
        self.assertFalse((self.folder / 'functional.json').exists())
        with self.assertRaises(FileExistsError):
            self.run_all()

    def test_late(self):
        original = Fixtures.poll
        def late(agent, state):
            row = original(agent, state)
            if not isinstance(state, str):
                return row
            row['timing']['probeMs'] += 1000
            return row
        with patch.object(Fixtures, 'poll', late), self.assertRaisesRegex(ValueError, 'clock'):
            self.run_all()
        self.assertEqual(self.restores, ['B1'])

    def test_independent_keys(self):
        original = Fixtures.poll
        def collide(agent, state):
            row = original(agent, state)
            if not isinstance(state, str):
                return row
            row['timing']['stateKey'] = 'same'
            return row
        with patch.object(Fixtures, 'poll', collide), self.assertRaisesRegex(ValueError, 'shared'):
            self.run_all()

    def test_order_mismatch(self):
        original = Fixtures.poll
        def reversed_order(agent, state):
            row = original(agent, state)
            if state == 'flow-1200s' and agent.identity['mode'] == 'UDP':
                row['timing']['order'] = 'packet-first'
            return row
        with patch.object(Fixtures, 'poll', reversed_order), self.assertRaisesRegex(ValueError, 'different'):
            self.run_all()

    def test_missing_transition_id(self):
        original = Fixtures.start_series
        def gap(agent, *args):
            trace = original(agent, *args)
            del trace['rows'][30]
            return trace
        with patch.object(Fixtures, 'start_series', gap), self.assertRaisesRegex(ValueError, 'missing'):
            self.run_all()
        self.assertEqual(self.restores, ['B1'])

    def test_fault_too_short(self):
        original = Fixtures.start_series
        def brief(agent, *args):
            trace = original(agent, *args)
            trace['endNs'] = 4700 - 1
            return trace
        with patch.object(Fixtures, 'start_series', brief), self.assertRaisesRegex(ValueError, 'window'):
            self.run_all()

    def test_baseline_does_not_require_udp_references(self):
        for name in runner.TIMERS:
            if name.startswith('dns-'):
                t = dict(lastUpdateMs=100, probeMs=100 + runner.TIMERS[name] * 1000)
                runner.check_timer(name, t, 'B1')
                with self.assertRaises(KeyError):
                    runner.check_timer(name, t, 'UDP')

    def test_renewal(self):
        t = Fixtures({'mode': 'UDP'}).rows['dns-renew-299s']['timing']
        t['reinstalled'] = True
        with self.assertRaisesRegex(ValueError, 'extension'):
            runner.check_timer('dns-renew-299s', t, 'UDP')

    def test_changed_evidence(self):
        self.run_all()
        file = self.folder / 'functional-evidence/UDP/series-dns.json'
        trace = udp.read(file)
        trace['rows'][13]['evidence']['driver']['actions'][0]['captured'] = False
        file.unlink()
        runner.save(file, trace)
        with self.assertRaisesRegex(ValueError, 'evidence changed'):
            runner.audit(self.folder)

    def test_cancel_other_waits(self):
        def broken(agent, state):
            if not isinstance(state, str):
                return state
            if state == 'dns-release-300s':
                raise RuntimeError('probe stopped')
            return None
        with patch.object(Fixtures, 'poll', broken), self.assertRaisesRegex(RuntimeError, 'probe stopped'):
            self.run_all()
        self.assertEqual({t for t in self.sessions[0].probes.closed if isinstance(t, str)}, set(runner.TIMERS))
        self.assertEqual(self.restores, ['B1'])

    def test_nonoverlap(self):
        original = Fixtures.poll
        def delayed(agent, state):
            row = original(agent, state)
            if state == 'flow-1200s':
                for k in ('lastUpdateMs', 'probeMs'):
                    row['timing'][k] += 310000
            return row
        with patch.object(Fixtures, 'poll', delayed), self.assertRaisesRegex(ValueError, 'overlap'):
            self.run_all()

    def test_changed_plan(self):
        with patch.object(udp, 'read', return_value=dict(PLAN, seconds=1)), self.assertRaises(ValueError):
            self.run_all()
        self.assertFalse(self.sessions)

    def test_incomplete_rollback(self):
        @contextmanager
        def incomplete(identity, root):
            yield runner.ProbeAgent(Fixtures(identity))
        with self.assertRaisesRegex(ValueError, 'rollback'):
            runner.execute(self.folder, incomplete)
        self.assertFalse((self.folder / 'functional.json').exists())

    def test_regression_report(self):
        original = Fixtures.case
        def wrong(agent, name, order):
            row = original(agent, name, order)
            if name == 'translation' and agent.identity['mode'] == 'UDP':
                row['route'] = row['evidence']['client']['nextRoute'] = 'DIRECT'
            return row
        with patch.object(Fixtures, 'case', wrong):
            self.assertIn('translation', self.run_all()['issues'])


if __name__ == '__main__':
    unittest.main()
