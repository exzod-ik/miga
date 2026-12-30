import unittest
from copy import deepcopy
from unittest.mock import Mock
from contextlib import contextmanager, nullcontext
from unittest.mock import patch

import udp_guest as guest
import udp_peer
import udp_functional as runner
from test_udp_functional import Fixtures


def sample(name, mode='UDP', order='', path='R'):
    row = Fixtures({'mode': mode}).rows[name]
    row.pop('path')
    data = row['evidence']
    data.pop('driver')
    frames, windows = [], []
    for part in order or '1':
        offset = int(part) - 1
        packet = dict(ipId=44, offset=offset, src='192.0.2.1', dst='192.0.2.2', ttl=32,
                      sport=0, dport=0, size=80, proto=17, outgoing=True)
        rule = dict(adapter='1', key='rule', reset=0, rx=10, tx=88,
                    action=3 if path == 'R' else 1, full=path == 'R')
        line = f'14\t3\t0\t17\t44\t{offset}\t3221225985\t3221225986\t0\t0\t80\t32'
        windows.append(dict(id=name, before=[rule], after=[dict(rule, rx=11)],
                            captured=[line] if path == 'R' else []))
        frames.append(packet)
    data.update(wire=dict(id=name, packets=frames), windows=windows)
    row['capture'] = 'full' if path == 'R' else 'split'
    return row


class GuestEvidence(unittest.TestCase):
    def test_reference_cleanup_stops_mode(self):
        collector = guest.GuestCollectors(None, 'UDP')
        collector.wire = Mock(return_value=nullcontext({}))
        collector.dispatch = Mock(side_effect=RuntimeError('OFF timeout'))
        spec = dict(interface='test', match={}, windowMs=1)
        for name in ('tcp-protected-udp-free', 'udp-protected-tcp-free', 'tcp-free-control',
                     'translation-shared-release', 'overcapture-shared'):
            with self.assertRaises(guest.ReferenceCleanupError):
                collector.case(name, '', spec)
        self.assertFalse(issubclass(guest.ReferenceCleanupError, (RuntimeError, ValueError)))
        collector.dispatch = Mock(return_value=dict(cleanFailure='ON timeout'))
        with self.assertRaisesRegex(RuntimeError, 'ON timeout'):
            collector.case('tcp-protected-udp-free', '', spec)


    def test_pass_overlap_only_allows_one_verified_delivery(self):
        name = 'unsolicited-direct'
        data = sample(name, path='P')
        evidence = data['evidence']
        client = evidence['client']
        client.update(seed=False, probeStart=100, observedAt=120, trace=[
            dict(op='tunnel-decode', key=3221226113, value=47, at=110)])
        payload = guest.base64.b64encode(('M253:' + name).encode().ljust(96, b'.')).decode()
        evidence['receiver']['normalized'] = dict(id=name, source='192.88.99.10', port=42519, payload=payload)
        frame = evidence['wire']['packets'][0]
        frame.update(src='192.88.99.10', dst='192.0.2.130', sport=42519, dport=31002, ipId=10002,
                     ipValid=True, udpValid=True, more=False)
        window = evidence['windows'][0]
        window['captured'] = ['110\t6\t0\t17\t47\t0\t3221226113\t3221226114\t26018\t59688\t109\t64']
        for side in ('before', 'after'):
            passed = window[side][0]
            passed['key'] = '0'*96 + '04000000' + '0'*48 + '11' + '0'*142
            control_key = '0'*112 + 'c0000281ffffffff' + '0'*24 + '11' + '0'*142
            window[side].insert(0, dict(passed, action=3, key=control_key))
        raw = dict(windows=dict(id=name, observation=data, windows=[window]), wire=evidence['wire'])
        self.assertTrue(guest.control_overlap(raw, 'UDP'))
        self.assertFalse(guest.control_overlap(raw, 'B1'))
        for change in (lambda d: d['receiver'].update(count=0), lambda d: d['receiver'].update(count=2),
                       lambda d: d['client'].update(trace=[]), lambda d: d['windows'][0]['after'][1].update(rx=12),
                       lambda d: d['wire']['packets'][0].update(udpValid=False)):
            bad = deepcopy(raw)
            change(bad['windows']['observation']['evidence'])
            self.assertFalse(guest.control_overlap(bad, 'UDP'))

    def test_trace_recovered_on_guest_error_and_loss(self):
        name = 'unsolicited-direct'
        collector = guest.GuestCollectors(None, 'UDP')
        collector.retain = Mock()
        collector.preserve_pktmon = Mock()
        collector.wire = Mock(return_value=nullcontext({}))
        collector.dispatch = Mock(side_effect=RuntimeError('guest error'))
        spec = dict(match={}, interface='fixture', windowMs=100)
        with self.assertRaisesRegex(RuntimeError, 'guest error'):
            collector.case(name, '', spec)
        collector.preserve_pktmon.assert_called_once()
        collector.preserve_pktmon.reset_mock()
        collector.wire = Mock(return_value=nullcontext({}))
        def dispatch(command):
            row = sample(name, path='P')
            row['result'] = 'lost'
            row['evidence']['client'].update(schema=2, pktmon=command.split("'")[3])
            row['evidence']['receiver']['count'] = 0
            return dict(id=name, observation=row, windows=[], fault=None)
        collector.dispatch = dispatch
        collector.case(name, '', spec)
        collector.preserve_pktmon.assert_called_once()

    def test_pass_and_redirect(self):
        for name, path in [('owned-direct', 'P'), ('translation', 'R')]:
            row = guest.assemble(sample(name, path=path), 'UDP')
            self.assertEqual(row['path'], path)
            self.assertEqual(runner.observation('proof', name, row)['path'], path)

    def test_recompute(self):
        row = guest.assemble(sample('translation'), 'UDP')
        guest.verify_raw(row, 'UDP')
        row['path'] = 'P'
        with self.assertRaisesRegex(ValueError, 'derived'):
            guest.verify_raw(row, 'UDP')

    def test_bad_counters(self):
        for change in [dict(key='other'), dict(rx=10), dict(rx=12), dict(rx=0), dict(reset=123),
                       dict(full=False), dict(action=1)]:
            row = sample('translation')
            row['evidence']['windows'][0]['after'][0].update(change)
            with self.assertRaises(ValueError):
                guest.assemble(row, 'UDP')

    def test_ipv4_terminal(self):
        row = sample('translation')
        window = row['evidence']['windows'][0]
        key = '00' * 8 + '0300000003000000010000000100000004000000' + '00' * 12 + '0008' + '00' * 106
        for side in ('before', 'after'):
            rule = window[side][0]
            rule['key'] = key
            window[side].append(dict(rule, key='fallback'))
        guest.assemble(row, 'UDP')
        window['after'][0]['rx'] += 1
        with self.assertRaisesRegex(ValueError, 'non-isolated'):
            guest.assemble(row, 'UDP')
        window['after'][0]['rx'] -= 1
        for side in ('before', 'after'):
            window[side][0]['key'] = key.replace('0008', 'dd86')
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            guest.assemble(row, 'UDP')

    def test_extra_capture(self):
        for count in (0, 2):
            row = sample('translation')
            row['evidence']['windows'][0]['captured'] *= count
            with self.assertRaisesRegex(ValueError, 'capture disagrees'):
                guest.assemble(row, 'UDP')

    def test_mixed_or_reordered_fragments(self):
        row = sample('translation-231', order='231')
        self.assertEqual(guest.assemble(row, 'UDP')['path'], 'RRR')
        packets = row['evidence']['wire']['packets']
        packets.reverse()
        with self.assertRaisesRegex(ValueError, 'order'):
            guest.assemble(row, 'UDP')
        packets[1]['ipId'] += 1
        with self.assertRaisesRegex(ValueError, 'mixed'):
            guest.assemble(row, 'UDP')

    def test_fault_acknowledgement(self):
        for kind in guest.FAULTS:
            hit = dict(kind=kind, cleared=True, hits=['123\t' + kind])
            guest.check_hit(hit, kind)
            for wrong in (dict(cleared=False), dict(hits=[]), dict(hits=['123\tother'])):
                with self.assertRaises(ValueError):
                    guest.check_hit(dict(hit, **wrong), kind)

    def test_lost(self):
        row = sample('capture-lost')
        row['capture'] = 'lost'
        data = row['evidence']
        data.update(fault=dict(kind='capture-lost', hits=['99\tcapture-lost'], cleared=True))
        with self.assertRaises(ValueError):
            guest.assemble(row, 'UDP')
        data['windows'].clear()
        data['wire']['packets'].clear()
        result = guest.assemble(row, 'UDP')
        self.assertEqual(runner.observation('proof', 'capture-lost', result)['path'], 'blocked')

    def test_wire(self):
        frame = bytes(12) + bytes.fromhex('08004500001c002c000020110000c0000201c000020204d2003500080000')
        decoded = udp_peer.decode(frame)
        self.assertEqual((decoded['src'], decoded['dst'], decoded['ipId'], decoded['sport'], decoded['dport']),
                         ('192.0.2.1', '192.0.2.2', 44, 1234, 53))
        self.assertIsNone(udp_peer.decode(frame[:-1]))

    def test_timer_guest_clock(self):
        class Source:
            identity = {'mode': 'UDP'}

            def seed(self, name):
                return 123, name, 9000

            def prepare_timer(self, token):
                return dict(interface='fixture', match={})

        transport = guest.GuestCollectors(None, 'UDP')
        agent = guest.Observed(Source(), transport)
        name = 'flow-1199s'
        with patch.object(guest.time, 'monotonic', side_effect=[5, 6, 1195]), patch.object(
                transport, 'case', return_value=sample(name)) as call:
            token, key, origin = agent.seed(name)
            due = origin + 1199000
            self.assertIsNone(agent.at_deadline(token, due))
            self.assertFalse(call.called)
            self.assertEqual(agent.at_deadline(token, due)['path'], 'R')
            self.assertEqual(call.call_args.args[-1], due)

    def test_server_transition_transport(self):
        import udp_deploy as deploy
        transport = guest.GuestCollectors(None, 'UDP')
        source = deploy.Scenarios({'mode': 'UDP'}, transport, deploy.recipes())
        for name in ('server-old', 'server-old-live'):
            change = dict(since=12345)
            ready = dict(id=name, serverChange=change)
            data = dict(id=name, observation=dict(evidence=dict(client=dict(schema=2))), windows=[], fault=None)
            with patch.object(transport, 'dispatch', side_effect=[ready, data]) as dispatch, patch.object(
                    transport, 'wire') as wire:
                wire.return_value.__enter__.return_value = {}
                spec = source.prepare_case(name, '')
                row = transport.case(name, '', spec)
                self.assertIn('$script:ServerChangeSince=12345', dispatch.call_args.args[0])
                self.assertEqual(row['evidence']['client']['serverChange'], change)

    def test_series_transport(self):
        kind = 'set-failure'
        names = [f'{kind}-{i:02}' for i in range(64)]
        spec = dict(matches={name: {} for name in names}, interface='fixture', windowMs=50)
        rows = []
        batch = {}
        for i, name in enumerate(names):
            raw = sample(name)
            from udp_evidence import catalog, ip
            recipe = catalog()[name]
            frame = raw['evidence']['wire']['packets'][0]
            frame.update(src=recipe['remote'], ipId=recipe['ipId'], dport=recipe['port'], sport=42519,
                         ipValid=True, udpValid=True)
            raw['evidence']['windows'][0]['captured'] = [
                f"14\t3\t0\t17\t{recipe['ipId']}\t0\t{ip(recipe['remote'])}\t3221225986\t42519\t{recipe['port']}\t80\t32"]
            raw['evidence']['client'].update(schema=2, pid=42, probeStart=10, observedAt=12, routeAt=14,
                                             active=kind if 16 <= i < 48 else None, nextRoute='DIRECT',
                                             initialReceipt=['0'*64, '10:1', 'routing_mode=split'],
                                             finalReceipt=['0'*64, '10:1', 'routing_mode=split'])
            raw['sentNs'] = 100 * i
            batch[name] = raw['evidence'].pop('wire')['packets']
            rows.append(dict(id=name, windows=raw['evidence'].pop('windows'), observation=raw))
        trace = dict(rows=rows, beginNs=1590, endNs=4790,
                     fault=dict(kind=kind, cleared=True, hits=['123\tset-failure']))

        @contextmanager
        def wire(interface, request):
            self.assertEqual([s['id'] for s in request['batch']], names)
            yield dict(batch=batch)

        transport = guest.GuestCollectors(None, 'UDP')
        source = Fixtures({'mode': 'UDP'})
        source.prepare_series = lambda *args: spec
        probes = runner.TimedProbes(guest.Observed(source, transport))
        with patch.object(transport, 'wire', wire), patch.object(transport, 'dispatch', return_value=trace) as call:
            result = probes.poll(probes.start_series(kind, names, 16, 48))
            self.assertIn('-Inject', call.call_args.args[0])
            runner.check_series(kind, names, result)
            self.assertEqual(result['rows'][20]['evidence']['fault'], trace['fault'])


if __name__ == '__main__':
    unittest.main()
