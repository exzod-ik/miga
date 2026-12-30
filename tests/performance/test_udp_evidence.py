import base64
import ipaddress
import unittest
from copy import deepcopy

import udp_evidence as proof
import udp_guest
import udp_pass
from test_udp_pass import PLAN
from test_udp_functional import Fixtures


def trace(op, key, value, at=50):
    return dict(op=op, key=key, value=value, at=at)


def instrument(row, recipe, mode):
    name, kind, group = row['id'], recipe['kind'], recipe['group']
    address, port = proof.ip(recipe['remote']), recipe['port']
    data = row['evidence']
    c = data['client']
    c.update(schema=2, probeStart=32000, observedAt=33000, routeAt=34000, preparedAt=0, routeBeforeAt=10,
             pid=42, previousPid=10, seed=kind not in ('domain-unsolicited', 'dns-unknown'), trace=[], active=None)
    full = name == 'full' or (group == 'full' and 16 <= recipe['sequence'] < 48)
    c['initialReceipt'] = ['0'*64, '10:1', 'routing_mode=full' if full else 'routing_mode=split']
    c['finalReceipt'] = list(c['initialReceipt'])
    if kind in ('live-flow-enable','policy-change','dns-internal-disabled-port','direct-transition',
                'protected-transition') or (kind == 'fallback-confirmed' and mode == 'UDP'):
        c['finalReceipt'][1] = '10:2'
    events = c['trace']
    frames, windows = [], []
    data.update(wire=dict(id=name, packets=frames), windows=windows)
    if row['path'] == 'blocked':
        del c['finalReceipt']
        row['capture'] = 'split'
        events.append(trace('held', address, 0, 32001))
        data['fault'] = dict(kind=name, hits=['1\t' + name], cleared=True)
        return
    for index, part in enumerate(row['order'] or '1'):
        first = part == '1'
        frame = dict(src=recipe['remote'], dst='192.0.2.130', ipId=recipe['ipId'], outgoing=True,
                     offset=(int(part)-1)*3, ttl=64, proto=recipe['protocol'], size=72, ipValid=True,
                     udpValid=True, sport=recipe['remotePort'] if first else 0, dport=port if first else 0,
                     dnsId=501)
        if kind == 'dns-tunnel':
            frame.update(src='192.0.2.129', sport=26015)
            data['outer'] = [frame]
            events.append(trace('inner', port, frame['ipId'], 32001))
        if kind == 'outbound':
            frame.update(src='192.0.2.130', dst=recipe['remote'], sport=port, dport=42519, outgoing=False)
        frames.append(frame)
        path = row['path'][index]
        rule = dict(adapter='1', key='k', reset=0, action=3 if path == 'R' else 1, rx=0, tx=0, full=True)
        if name == 'dns-still-shared-301s':
            rule['key'] = '0'*112 + 'c633642dffffffff' + '0'*24 + '11' + '0'*142
        after = dict(rule, rx=int(frame['outgoing']), tx=int(not frame['outgoing']))
        fields = [1, 2, int(not frame['outgoing'])] + [proof.ip(frame[k]) if k in ('src','dst') else frame[k]
                                                      for k in udp_guest.FIELDS]
        windows.append(dict(id=name, before=[rule], after=[after],
                            captured=['\t'.join(map(str, fields))] if path == 'R' else []))
    c['target'] = recipe['answer']
    for frame in frames:
        frame['atNs'] = 1000
    data['wire']['queries'] = [] if kind == 'dns-unknown' else [
        dict(port=port, dnsId=501, target=recipe['remote'], atNs=ns) for ns in (200, 300)]
    if group and 16 <= recipe['sequence'] < 48:
        c['active'] = group
        if group in udp_guest.FAULTS:
            data['fault'] = dict(kind=group, hits=['1\t' + group], cleared=True)
        if group in ('urgent-add', 'batch-delete-reacquire'):
            urgent = group == 'urgent-add'
            events.extend([trace('pending', address, 32), trace('installed' if urgent else 'reacquired', address, 32),
                           trace('fixture-on', address, 4 if urgent else 3), trace('replaced', 0, 32 if urgent else 31)])
    if kind in ('malformed-tunnel','dns-internal-wrong-source','dns-internal-expired','dns-internal-disabled-port',
                'dns-bootstrap','dns-internal'):
        event = {'malformed-tunnel':'tunnel-reject', 'dns-internal-wrong-source':'dns-foreign',
                 'dns-internal-expired':'dns-stale','dns-internal-disabled-port':'dns-disabled',
                 'dns-bootstrap':'bootstrap-request', 'dns-internal':'dns-answer'}[kind]
        events.append(trace(event, address, recipe['ipId'] if kind == 'malformed-tunnel' else 501, 32001))
        if kind == 'dns-bootstrap':
            events.append(trace('bootstrap-result', proof.ip(recipe['answer']), 1, 32002))
        if kind != 'dns-internal':
            row.update(result='lost', coverage=False, integrity=False)
            data['receiver']['count'] = 0
    if kind.startswith('server-') or kind in ('startup', 'tunnel'):
        c['control'] = [dict(server=address, port=p, at=p, outbound=False) for p in (26011,26111,26211)]
    if kind in ('server-old', 'server-old-live'):
        live = kind == 'server-old-live'
        c['serverChange'] = dict(since=20000, prior=['1'*64, '10:9', 'routing_mode=split'],
                                 current=list(c['initialReceipt']), old=dict(c['control'][0], at=19000),
                                 new=dict(server=proof.ip('192.0.2.133'), port=26111, at=21000, outbound=False),
                                 active=c['control'][0] if live else None)
        if not live and mode == 'UDP':
            events.append(trace('release', address, 0, 22000))
    if kind in ('tcp-protected-udp-free','udp-protected-tcp-free','tcp-free-control','overcapture-shared'):
        c.update(tcpPeer=recipe['remote'] + ':42519', tcpPort=32000)
        events.extend([trace('require', address, 2), trace('release', address, 1),
                       trace('fixture-on', address, {'tcp-protected-udp-free':1,'overcapture-shared':6}.get(kind,2))])
    if kind.startswith('translation'):
        c['synthetic'] = '198.18.0.1'
        data['receiver']['normalized']['source'] = recipe['remote']
        if kind != 'translation-neighbour':
            events.extend([trace('translated', port, address), trace('reverse', port, proof.ip(c['synthetic']), 32001)])
        if kind == 'translation-shared-release':
            events.extend([trace('release', address, 1), trace('fixture-on', address, 5)])
    if kind == 'ownerless-direct':
        events.append(trace('owner-detached', address, port))
    if 'timing' in row:
        c['events'] = [dict(op='dns', at=0, value=0)]
        if kind.startswith('flow-'):
            c['events'] = [dict(op='commit', at=0, value=port), dict(op='erase', at=1200000, value=port),
                           dict(op='arrived', at=1200001, value=recipe['ipId'])]
        elif name == 'dns-renew-299s':
            c['renewal'] = dict(checkedMs=301000)
            c['events'].append(dict(op='dns', at=299000, value=0))
        else:
            c['events'].extend([dict(op='expired', at=300000, value=0), dict(op='release', at=300001, value=1)])
    if name in ('dns-still-shared-301s', 'shared-released'):
        c['shared'] = [dict(op=op, value=value, at=at) for op, value, at in (
            ('require', 1, 0), ('fixture-on', 7, 0), ('require', 2, 0), ('dns', 0, 0),
            ('expired', 0, 300000), ('release', 1, 300001), ('arrived', 10045, 301001))]
        if name == 'shared-released':
            c['shared'].extend([dict(op='release', value=0, at=301100), dict(op='fixture-off', value=7, at=301101)])
        c.update(probeStart=302000 if name == 'shared-released' else 300900, observedAt=303000, routeAt=303001)
    if kind == 'owner-change':
        events.extend([trace('generation', port, 1), trace('owner', port, 10)])
    events.extend([trace('generation', port, 2), trace('owner', port, 0 if kind == 'ownerless-direct' else 42)])
    c['resolvers'] = [] if kind in ('dns-old-resolver', 'dns-unknown') else [recipe['remote']]
    if kind in ('dns-old-resolver', 'dns-new-resolver', 'dns-late-resolver'):
        if kind != 'dns-new-resolver':
            c['resolvers'] = ['192.0.2.129']
        frames[0]['dnsId'] = recipe['ipId']
        data['wire']['queries'] = [dict(port=port, dnsId=recipe['ipId'], target=recipe['remote'], atNs=200)]
        if kind == 'dns-late-resolver':
            c.update(atQuery=[recipe['remote']], switchedAt=100)
            data['wire']['switches'] = [dict(stage='before', atNs=300), dict(stage='after', atNs=400)]
    if kind.startswith('domain-') or kind in ('dns-old-resolver', 'dns-new-resolver', 'dns-late-resolver'):
        c['target'] = recipe['answer']
        payload = recipe['ipId'].to_bytes(2, 'big') + ipaddress.ip_address(c['target']).packed
        data['receiver']['normalized']['payload'] = base64.b64encode(payload).decode()
    if kind == 'fallback-confirmed':
        c['fallback'] = dict(kind='set-failure', hits=['1\tset-failure'], cleared=True)
    if name in ('unsolicited-direct', 'unsolicited-cold'):
        c.update(seed=False, pktmon='a'*32 if name == 'unsolicited-direct' else 'b'*32)
        if name == 'unsolicited-cold':
            c['started'] = dict(pid=10, previous=5, readyAt=100)
    if kind == 'capture-recovered':
        events.append(trace('dns', address, 0))


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {mode: Fixtures(dict(mode=mode)).rows for mode in ('B1','UDP')}
        for mode, rows in cls.rows.items():
            for name, r in proof.catalog().items():
                instrument(rows[name], r, mode)

    def test_all_evidence_round_trips(self):
        for mode, rows in self.rows.items():
            self.assertEqual(1099, len(rows))
            for name, raw in rows.items():
                with self.subTest(mode=mode, name=name):
                    observation = udp_guest.assemble(deepcopy(raw), mode)
                    udp_guest.verify_raw(observation, mode)
                    self.assertTrue(observation['coverage'] and observation['integrity'])

    def test_complete_pair_uses_acceptance_gate(self):
        records = {}
        for mode, rows in self.rows.items():
            result = {name: udp_guest.assemble(deepcopy(raw), mode) for name, raw in rows.items()}
            records[mode] = dict(udp_pass.identity(PLAN, mode), ids=result)
        report = udp_pass.functional(PLAN, records)
        self.assertTrue(report['eligible'], list(report['issues'].items())[:3])
        records['UDP']['ids']['urgent-add-16']['path'] = 'P'
        self.assertFalse(udp_pass.functional(PLAN, records)['eligible'])

    def test_fault_phase_and_recovery_proof(self):
        for name, wrong in (('initial-read-failure-16', 'read-failure'), ('partial-install-47', 'initial-mismatch')):
            row = udp_guest.assemble(deepcopy(self.rows['UDP'][name]), 'UDP')
            row['evidence']['fault'] = dict(kind=wrong, cleared=True, hits=['1\t' + wrong])
            with self.subTest(name=name), self.assertRaises(ValueError):
                udp_guest.verify_raw(row, 'UDP')
        for key, value in [('trace', []), ('initialReceipt', ['0'*64, '10:1', 'routing_mode=full'])]:
            raw = deepcopy(self.rows['UDP']['capture-lost'])
            raw['evidence']['client'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                udp_guest.assemble(raw, 'UDP')

    def test_shared_dns_requires_both_references_and_release(self):
        for name in ('dns-still-shared-301s', 'shared-released'):
            for index in range(len(self.rows['UDP'][name]['evidence']['client']['shared'])):
                raw = deepcopy(self.rows['UDP'][name])
                raw['evidence']['client']['shared'].pop(index)
                with self.subTest(name=name, index=index), self.assertRaises(ValueError):
                    udp_guest.assemble(raw, 'UDP')
            raw = deepcopy(self.rows['UDP'][name])
            raw['evidence']['wire']['packets'][0]['sport'] = 53
            with self.assertRaises(ValueError):
                udp_guest.assemble(raw, 'UDP')

    def test_shared_probe_wrong_ip_or_stale_rule(self):
        raw = deepcopy(self.rows['UDP']['dns-still-shared-301s'])
        window = raw['evidence']['windows'][0]
        for side in ('before', 'after'):
            window[side][0]['key'] = window[side][0]['key'].replace('c633642d', 'c633642e')
        with self.assertRaisesRegex(ValueError, 'per-address'):
            udp_guest.assemble(raw, 'UDP')
        raw = deepcopy(self.rows['UDP']['shared-released'])
        initial = self.rows['UDP']['dns-still-shared-301s']['evidence']['windows'][0]['before'][0]
        for side in ('before', 'after'):
            raw['evidence']['windows'][0][side].append(deepcopy(initial))
        with self.assertRaisesRegex(ValueError, 'per-address'):
            udp_guest.assemble(raw, 'UDP')

    def test_unseeded_direct_requires_fresh_process_and_delivery(self):
        for name in ('unsolicited-cold', 'unsolicited-direct'):
            for key, value in [('seed', True), ('pktmon', '')]:
                raw = deepcopy(self.rows['UDP'][name])
                raw['evidence']['client'][key] = value
                with self.assertRaises(ValueError):
                    udp_guest.assemble(raw, 'UDP')
            raw = deepcopy(self.rows['UDP'][name])
            raw['result'] = 'lost'
            raw['evidence']['receiver']['count'] = 0
            with self.assertRaises(ValueError):
                udp_guest.assemble(raw, 'UDP')
        raw = deepcopy(self.rows['UDP']['unsolicited-cold'])
        raw['evidence']['client']['started']['previous'] = 10
        with self.assertRaises(ValueError):
            udp_guest.assemble(raw, 'UDP')

    def test_server_lifetime_evidence(self):
        for name in ('server-old', 'server-old-live'):
            raw = deepcopy(self.rows['UDP'][name])
            c = raw['evidence']['client']
            del c['serverChange']
            with self.subTest(name=name), self.assertRaises(ValueError):
                udp_guest.assemble(raw, 'UDP')
        address = proof.ip('192.0.2.129')
        for replacement in ([], [trace('release', address, 1, 21000)], [trace('release', address, 0, 32100)],
                            [trace('release', address, 0, 21000), trace('require', address, 1, 22000)]):
            raw = deepcopy(self.rows['UDP']['server-old'])
            raw['evidence']['client']['trace'] = replacement
            with self.subTest(trace=replacement), self.assertRaises(ValueError):
                udp_guest.assemble(raw, 'UDP')
        raw = deepcopy(self.rows['UDP']['server-old-live'])
        raw['evidence']['client']['trace'].append(trace('release', address, 0, 23000))
        with self.assertRaises(ValueError):
            udp_guest.assemble(raw, 'UDP')

    def test_wrong_resolver_or_missing_retry(self):
        for name in ['dns-app', 'dns-retry', 'dns-bootstrap', 'dns-internal-expired']:
            row = deepcopy(self.rows['UDP'][name])
            queries = row['evidence']['wire']['queries']
            queries[:] = queries[:1] if name == 'dns-retry' else []
            with self.subTest(name=name), self.assertRaises(ValueError):
                udp_guest.assemble(row, 'UDP')

    def test_lifecycle_requires_primary_events(self):
        for name in ('flow-1199s','flow-1200s','flow-1201s','dns-release-300s','dns-still-shared-301s','dns-renew-299s'):
            row = deepcopy(self.rows['UDP'][name])
            row['evidence']['client']['events'].pop()
            with self.subTest(name=name), self.assertRaises(ValueError):
                udp_guest.assemble(row, 'UDP')

    def test_no_terminal_or_wrong_id(self):
        for name in ['malformed-tunnel','dns-internal-wrong-source','dns-internal-expired','dns-bootstrap',
                     'dns-internal-disabled-port','dns-internal','capture-lost','dns-tunnel']:
            row = deepcopy(self.rows['UDP'][name])
            for e in row['evidence']['client']['trace']:
                e['key'] += 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                udp_guest.assemble(row, 'UDP')

    def test_batch_order(self):
        for name in ('urgent-add-16','batch-delete-reacquire-47'):
            for pos in range(4):
                row = deepcopy(self.rows['UDP'][name])
                del row['evidence']['client']['trace'][pos]
                with self.subTest(name=name, pos=pos), self.assertRaises(ValueError):
                    udp_guest.assemble(row, 'UDP')

    def test_unrelated_events(self):
        for name, field in [('translation-shared-release','trace'),('owner-change','trace'),
                            ('server-port-change','control'),('overcapture-shared','trace')]:
            row = deepcopy(self.rows['UDP'][name])
            row['evidence']['client'][field] = []
            with self.subTest(name=name), self.assertRaises(ValueError):
                udp_guest.assemble(row, 'UDP')

    def test_dns_baseline_and_late_switch(self):
        for name in ('dns-tunnel', 'dns-old-resolver', 'dns-new-resolver', 'domain-A', 'dns-late-resolver'):
            row = deepcopy(self.rows['UDP'][name])
            row['uncachedRoute'] = 'TUNNEL:1'
            with self.assertRaisesRegex(ValueError, 'clean DNS baseline'):
                udp_guest.assemble(row, 'UDP')
        for mutation in ('early', 'late', 'missing', 'reversed', 'original', 'unchanged', 'answer'):
            row = deepcopy(self.rows['UDP']['dns-late-resolver'])
            data = row['evidence']
            wire = data['wire']
            if mutation == 'early':
                wire['packets'][0]['atNs'] = 350
            elif mutation == 'late':
                wire['queries'][0]['atNs'] = 500
            elif mutation == 'missing':
                wire['switches'].pop()
            elif mutation == 'reversed':
                wire['switches'].reverse()
            elif mutation == 'original':
                data['client']['atQuery'] = []
            elif mutation == 'unchanged':
                data['client']['resolvers'] = data['client']['atQuery']
            else:
                data['receiver']['normalized']['payload'] = ''
            with self.assertRaisesRegex(ValueError, 'resolver'):
                udp_guest.assemble(row, 'UDP')

    def test_resolver_change_requires_query(self):
        for name in ('dns-old-resolver', 'dns-new-resolver', 'dns-late-resolver'):
            row = deepcopy(self.rows['UDP'][name])
            row['evidence']['wire']['queries'] = []
            with self.assertRaisesRegex(ValueError, 'upstream request missing'):
                udp_guest.assemble(row, 'UDP')

    def test_unknown_dns_guards(self):
        for name in ('dns-unknown', 'dns-unknown-123', 'dns-unknown-231'):
            for change in (dict(seed=True), dict(resolvers=[proof.catalog()[name]['remote']])):
                row = deepcopy(self.rows['UDP'][name])
                row['evidence']['client'].update(change)
                with self.assertRaisesRegex(ValueError, 'previous DNS request'):
                    udp_guest.assemble(row, 'UDP')

    def test_first_fragment_redirect(self):
        row = deepcopy(self.rows['UDP']['dns-unknown-123'])
        row.update(path='RPP', result='lost', received=0)
        client = row['evidence']['client']
        frames = row['evidence']['wire']['packets']
        client['trace'].append(trace('fragment-wait', frames[0]['ipId'], 0, 32001))
        proof.split_loss(row, client, frames)
        self.assertEqual('split-reassembly', row['lossCause'])

    def test_split_loss(self):
        row = deepcopy(self.rows['UDP']['dns-unknown-231'])
        row.update(path='PPR', result='lost', received=0)
        client = row['evidence']['client']
        frames = row['evidence']['wire']['packets']
        with self.assertRaises(ValueError):
            proof.split_loss(row, client, frames)
        client['trace'].append(trace('fragment-wait', frames[2]['ipId'], 0, 32001))
        proof.split_loss(row, client, frames)
        self.assertEqual('split-reassembly', row['lossCause'])


if __name__ == '__main__':
    unittest.main()