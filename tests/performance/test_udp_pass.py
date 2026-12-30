import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

import udp_pass as udp


PLAN = udp.plan('0' * 32, *[ch * 64 for ch in 'abcd'])


def capture(mode):
    ids = {}
    for name, case in PLAN['scenarios'].items():
        n = len(case['order']) or 1
        path = case['path']
        result = case['result']
        if mode == 'B1':
            path = 'P' if case['facts'].get('tcp') else 'R'
            if result == 'held':
                result = 'delivered'
        if path == 'either':
            path = 'R'
        route = 'DIRECT' if case['facts'].get('direct') or case['facts'].get('ordinaryDirect') else 'TUNNEL:1'
        if name in ('dns-old-resolver', 'dns-new-resolver', 'dns-late-resolver', 'server-old', 'server-old-live'):
            route = 'DIRECT'
        ids[name] = dict(id=name, order=case['order'], facts=deepcopy(case['facts']),
                         path=path if path == 'blocked' else path * n, result=result,
                         received=int(result == 'delivered'), released=result != 'held',
                         proof='evidence/' + name, mandatoryBypass=False, integrity=True, coverage=True,
                         route='NONE' if result == 'held' else route, uncachedRoute='DIRECT',
                         packet='c' * 64, capture='extra' if name == 'overcapture-shared' else 'full')
        if name in ('server-old', 'server-old-live', 'unsolicited-direct', 'unsolicited-cold', 'dns-still-shared-301s', 'shared-released'):
            ids[name].update(capture='split', route='DIRECT')
    return dict(udp.identity(PLAN, mode), ids=ids)


def samples():
    rows = []
    for slot in PLAN['slots']:
        case, mode = slot.split('-')
        direct, tunnel = (v * 7500 for v in PLAN['loads'][case])
        passed = direct if mode == 'UDP' else 0
        rows.append(dict(udp.identity(PLAN, mode), slot=slot, streams=PLAN['loads'][case],
                         payload=1200, warm=30, valid=True, sec=120, background=1,
                         cpu={'B1': 20, 'UDP': 17, 'B3': 21}[mode], service=3, dpc=5, irq=1,
                         directSent=direct, tunnelSent=tunnel, directReceived=direct, tunnelReceived=tunnel,
                         passPackets=passed, redirectPackets=240000 - passed, updates=3, updateMs=1.5,
                         p50=2, p95=4, p99=5, invalid=0, duplicates=0))
    return rows


def loss(row, path):
    row.update(result='lost', path=path, received=0, lossCause='split-reassembly')


class FunctionalTests(unittest.TestCase):
    def setUp(self):
        self.records = {m: capture(m) for m in ('B1', 'UDP')}
        self.ids = self.records['UDP']['ids']

    def report(self):
        return udp.functional(PLAN, self.records)

    def test_only_permitted_losses(self):
        loss(self.ids['direct-transition-123'], 'PRR')
        loss(self.ids['direct-transition-231'], 'RPP')
        loss(self.ids['dns-unknown-231'], 'PPR')
        self.ids['dns-unknown-231']['route'] = 'DIRECT'
        result = self.report()
        self.assertTrue(result['eligible'])
        self.assertEqual(result['allowed'], {'direct-transition-123': 'Q2.1',
                                             'direct-transition-231': 'Q2.1', 'dns-unknown-231': 'Q3.3'})

    def test_unsolicited_dns(self):
        loss(self.ids['dns-unknown-123'], 'RPP')
        self.ids['dns-unknown'].update(result='lost', path='P', received=0, lossCause='unsolicited-dns')
        self.assertEqual(self.report()['allowed'], {'dns-unknown-123': 'Q3.3', 'dns-unknown': 'Q3.3'})
        self.ids['dns-unknown-123']['mandatoryBypass'] = True
        self.ids['dns-unknown']['facts']['unknown'] = False
        self.assertEqual(set(self.report()['issues']), {'dns-unknown-123', 'dns-unknown'})

    def test_reject_wrong_path_or_cause(self):
        for name in ('direct-231', 'dns-unknown-123', 'dns-known-231', 'dns-requested-231',
                     'translation-123', 'protected-transition-231', 'dns-internal-231'):
            loss(self.ids[name], 'PPR')
        loss(self.ids['dns-unknown-231'], 'PPR')
        self.ids['dns-unknown-123']['lossCause'] = 'other'
        self.ids['dns-unknown-231']['facts']['requestWithin300s'] = True
        loss(self.ids['direct-transition-123'], 'PPP')
        loss(self.ids['direct-transition-231'], 'RPP')
        self.ids['direct-transition-231']['mandatoryBypass'] = True
        self.assertEqual(len(self.report()['issues']), 10)

    def test_bad_controls(self):
        for name, changes in [('owned-direct', dict(path='R')), ('domain-A', dict(route='DIRECT')),
                              ('domain-AAAA', dict(proof='')), ('translation', dict(packet='d' * 64)),
                              ('translation-neighbour', dict(received=2)), ('server-first', dict(coverage=False)),
                              ('set-failure-32', dict(path='P')), ('read-failure-30', dict(capture='extra')),
                              ('initial-read-failure-16', dict(capture='split')), ('initial-mismatch-47', dict(capture='split')),
                              ('partial-install-16', dict(capture='extra')), ('capture-lost', dict(released=True)),
                              ('malformed-tunnel', dict(received=1)), ('fallback-confirmed', dict(capture='extra')),
                              ('direct-123', dict(integrity=False))]:
            self.ids[name].update(changes)
        self.records['B1']['ids']['server-old']['received'] = 0
        self.assertEqual(len(self.report()['issues']), 16)

    def test_server_lifetime(self):
        for name, wrong in (('server-old-live', 'P'), ('server-old', 'R'), ('server-new', 'P')):
            with self.subTest(name=name):
                case = PLAN['scenarios'][name]
                baseline = self.records['B1']['ids'][name]
                candidate = self.ids[name]
                udp.check_case(name, case, baseline, candidate)
                with self.assertRaises(ValueError):
                    udp.check_case(name, case, baseline, dict(candidate, path=wrong))

    def test_gap_in_mandatory_ids(self):
        del self.ids['batch-delete-reacquire-25']
        with self.assertRaises(ValueError):
            self.report()


class ComparisonTests(unittest.TestCase):
    def test_total_is_not_a_sum(self):
        result = udp.compare(PLAN, samples())
        self.assertTrue(result['lowerBoth'])
        self.assertEqual(result['cases']['mixed']['deltaPP']['cpu'], [3, 4])
        self.assertEqual(result['cases']['direct']['gainPct'][0], 15)
        self.assertEqual(result['samples']['direct-UDP']['cpu'], 17)
        self.assertEqual(result['samples']['mixed-UDP']['rxPPS'], 2000)

    def test_quality_and_spread(self):
        rows = samples()
        rows[2].update(cpu=19, p99=6, directReceived=239760)
        rows[3].update(tunnelReceived=119879, p95=6, p99=7)
        result = udp.compare(PLAN, rows)
        self.assertFalse(result['lowerBoth'])
        self.assertEqual(result['cases']['direct']['verdict'], 'inconclusive')
        self.assertEqual(result['cases']['mixed']['issues'], ['p95', 'p99', 'tunnelLost'])
        rows[2].update(cpu=24, sec=118.8)
        rows[0].update(sec=121.2)
        self.assertIn('txPPS', udp.compare(PLAN, rows)['cases']['direct']['issues'])
        rows[2].update(sec=120)
        self.assertEqual(udp.compare(PLAN, rows)['cases']['direct']['verdict'], 'higher')

    def test_invalid_series(self):
        for changes in (dict(slot='direct-B1'), dict(plan='other'), dict(build=PLAN['baseline']),
                        dict(cpu=-1), dict(valid=False), dict(duplicates=1), dict(dpc=101), dict(warm=0),
                        dict(streams=[0, 32]), dict(redirectPackets=0), dict(passPackets=120001), dict(passPackets=0),
                        dict(directSent=0), dict(p99=0), dict(tunnelReceived=120001)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                rows = samples()
                rows[3].update(changes)
                udp.compare(PLAN, rows)
        with self.assertRaises(ValueError):
            udp.compare(PLAN, samples()[:-1])

    def test_cli_creates_isolated_series(self):
        with tempfile.TemporaryDirectory() as root:
            previous = Path(root) / 'state.json'
            previous.write_text('previous')
            cmd = [sys.executable, '-B', udp.__file__, root, '--init', *[ch * 64 for ch in 'abcd']]
            first, second = (subprocess.check_output(cmd, text=True).strip().rsplit(' ', 1)
                             for _ in range(2))
            self.assertNotEqual(first, second)
            for directory, hash_value in (first, second):
                folder = Path(directory)
                self.assertEqual(folder.parent, Path(root) / 'udp-pass')
                plan = udp.read(folder / 'plan.json')
                self.assertEqual(hash_value, udp.digest(plan))
                plan['pps'] = 1000
                (folder / 'plan.json').write_text(json.dumps(plan))
                with self.assertRaisesRegex(ValueError, 'changed plan'):
                    udp.evaluate(folder)
            self.assertEqual(previous.read_text(), 'previous')

    def test_offline_files_and_functional_gate(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / PLAN['series']
            folder.mkdir()
            (folder / 'plan.json').write_text(json.dumps(PLAN))
            records = {m: capture(m) for m in ('B1', 'UDP')}
            observations = folder / 'functional.json'
            observations.write_text(json.dumps(records))
            self.assertNotIn('performance', udp.evaluate(folder))
            (folder / 'intervals.json').write_text(json.dumps(samples()))
            self.assertTrue(udp.evaluate(folder)['performance']['lowerBoth'])
            records['UDP']['ids']['server-new']['path'] = 'P'
            observations.write_text(json.dumps(records))
            self.assertNotIn('performance', udp.evaluate(folder))
            observations.write_text('{"a":1,"a":2}')
            with self.assertRaises(ValueError):
                udp.evaluate(folder)


if __name__ == '__main__':
    unittest.main()
