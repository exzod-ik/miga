import base64
import ipaddress
import re
from functools import lru_cache

from udp_pass import require


@lru_cache(maxsize=1)
def catalog():
    from udp_deploy import recipes
    return recipes()


def ip(value):
    return int(ipaddress.ip_address(value))


def events(client, op, key=None, value=None, during=False):
    start = client['probeStart'] if during else 0
    return [e for e in client['trace'] if e['op'] == op and start <= e['at'] <= client['observedAt']
            and (key is None or e['key'] == key) and (value is None or e['value'] == value)]


def select_outer(packets, client, port):
    decoded = events(client, 'inner', port, during=True)
    require(len(decoded) == 1, 'tunnel: missing or duplicate inner packet')
    result = [p for p in packets if p['ipId'] == decoded[0]['value'] and p['outgoing']
              and p['src'] == '192.0.2.129' and 26010 <= p['sport'] <= 26019]
    require(len(result) == 1, 'tunnel: ambiguous outer packet')
    return result


def batch(client, group, address, candidate):
    op = 4 if group == 'urgent-add' else 3
    pending = events(client, 'pending', address, 32)
    active = events(client, 'fixture-on', address, op)
    require(len(pending) == len(active) == 1 and pending[0]['at'] <= active[0]['at'] <= client['probeStart'],
            group + ': no pending batch')
    if not candidate:
        return
    action = 'installed' if op == 4 else 'reacquired'
    change = events(client, action, address)
    completed = events(client, 'replaced', 0)
    trace = client['trace']
    require(any(e['value'] >= 32 and trace.index(pending[0]) < trace.index(e) < trace.index(active[0])
                for e in change), group + ': acquisition outside cleanup')
    require(any(e['value'] >= (32 if op == 4 else 31) and trace.index(e) > trace.index(active[0])
                and e['at'] <= client['probeStart'] for e in completed), group + ': no verified replacement')


def split_loss(row, client, frames):
    path = row['path']
    if row['id'].startswith('direct-transition-'):
        require(path in ('PRR', 'RPP', 'PPR', 'RRP') and row['facts'].get('changed')
                and row['route'] == 'DIRECT', 'not a direct transition')
    else:
        require(row['id'] in ('dns-unknown-123', 'dns-unknown-231') and set(path) == {'P', 'R'} and row['uncachedRoute']
                and not row['facts']['requestWithin300s'], 'not a permitted DNS loss')
    expected = [f['offset'] for action, f in zip(path, frames) if action == 'R']
    key = frames[0]['ipId']
    waits = events(client, 'fragment-wait', key, during=True)
    require([e['value'] for e in waits] == expected and not events(client, 'fragment-complete', key)
            and row['received'] == 0 and all(f['udpValid'] for f in frames), 'no split reassembly proof')
    row.update(lossCause='split-reassembly', integrity=True, coverage=True)


def terminal(row, client, packet, kind):
    address = ip(packet['src'])
    if kind == 'malformed-tunnel':
        op, value = 'tunnel-reject', packet['ipId']
    else:
        op = {'dns-internal-expired': 'dns-stale', 'dns-internal-wrong-source': 'dns-foreign',
              'dns-internal-disabled-port': 'dns-disabled', 'dns-bootstrap': 'bootstrap-request',
              'dns-internal': 'dns-answer'}[kind]
        value = packet['dnsId']
    hits = events(client, op, address, value, True)
    require(len(hits) == 1 and 'P' not in row['path'], kind + ': terminal not confirmed')
    if kind == 'dns-internal':
        require(row['received'] == 1 and row['integrity'], 'resolver: missing reply')
        return
    require(row['received'] == 0, kind + ': unexpected user delivery')
    if kind in ('dns-bootstrap', 'dns-internal-disabled-port'):
        if kind == 'dns-bootstrap':
            require(len(events(client, 'bootstrap-result', ip(catalog()[row['id']]['answer']), 1, True)) == 1,
                    'bootstrap did not resolve')
        normalized = dict(id=row['id'], source=packet['src'], port=packet['sport'], endpoint=op)
        row['evidence']['receiver'] = dict(id=row['id'], normalized=normalized, count=1)
        row.update(result='delivered', received=1)
    else:
        row.update(result='rejected')
    row.update(coverage=True, integrity=True)


def server_change(row, client, candidate, address):
    change = client.get('serverChange')
    require(change and 0 < change['since'] < client['probeStart'], 'missing server transition')
    prior, current = change['prior'], change['current']
    require(current == client['initialReceipt'] and prior[2] == current[2] == 'routing_mode=split'
            and re.fullmatch('[0-9a-fA-F]{64}', prior[0]) and prior[0] != current[0]
            and re.fullmatch('[1-9][0-9]*:[1-9][0-9]*', prior[1]) and prior[1] != current[1]
            and prior[1].split(':')[0] == current[1].split(':')[0], 'unconfirmed server switch')

    def inbound(event, server, low):
        return (event and event['outbound'] is False and int(event['server']) == server
                and low <= event['port'] < low + 10 and event['at'] > 0)

    old, new, active = change['old'], change['new'], change['active']
    require(inbound(old, address, 26010) and inbound(new, ip(catalog()['server-new']['remote']), 26110)
            and old['at'] < new['at'], 'missing old or new control traffic')
    live = row['id'] == 'server-old-live'
    if live:
        require(inbound(active, address, 26010) and active['at'] > old['at']
                and active in client['control'], 'old server not active')
    else:
        require(active is None, 'old server still active')
    if not candidate:
        return
    refs = [e for e in client['trace'] if change['since'] <= e['at'] <= client['observedAt']
            and e['key'] == address and e['op'] in ('require', 'release')]
    zeros = [e for e in refs if e['op'] == 'release' and e['value'] == 0]
    if live:
        require(not zeros, 'live server lost coverage')
    else:
        require(len(zeros) == 1 and zeros[0] == refs[-1] and zeros[0]['at'] < client['probeStart'],
                'old server not released before probe')


def shared_dns(row, client, candidate):
    after = row['id'] == 'shared-released'
    expected = 'P' if after and candidate else 'R'
    require(row['path'] == expected and row['route'] == 'DIRECT' and row['result'] == 'delivered',
            'wrong shared address path')
    if not candidate:
        return
    primary = catalog()['dns-still-shared-301s']
    require(catalog()['shared-released']['remote'] == primary['remote'] and primary['remotePort'] == 42519
            and catalog()['shared-released']['remotePort'] == 42519, 'shared address or port')
    window, = row['evidence']['windows']
    matches = [i for i, rule in enumerate(window['before']) if rule['action'] == 3 and len(rule['key']) == 296
               and rule['key'][112:128] == ipaddress.ip_address(primary['remote']).packed.hex() + 'ffffffff'
               and rule['key'][152:154] == '11']
    action, = row['evidence']['driver']['actions']
    require(not matches if after else int(action['rule'].split('-')[0]) in matches,
            'wrong per-address UDP rule')
    log = client.get('shared', [])
    refs = [e for e in log if e['op'] in ('require', 'release', 'fixture-on', 'fixture-off', 'dns', 'expired')
            or (e['op'] == 'arrived' and e['value'] == primary['ipId'])]
    sequence = [('require', 1), ('fixture-on', 7), ('require', 2), ('dns', 0), ('expired', 0),
                ('release', 1), ('arrived', primary['ipId'])]
    if after:
        sequence.extend([('release', 0), ('fixture-off', 7)])
    require([(e['op'], e['value']) for e in refs] == sequence, 'incomplete shared DNS lifecycle')
    stamps = [e['at'] for e in refs]
    require(stamps == sorted(stamps) and stamps[-1] <= client['observedAt']
            and stamps[4] >= stamps[3] + 300000 and stamps[5] < stamps[3] + 302000,
            'wrong shared DNS expiration')
    if after:
        require(stamps[-1] < client['probeStart'], 'shared address still armed')
    else:
        probe = row['timing']['probeMs']
        require(stamps[5] <= probe <= stamps[6] and (probe - stamps[3]) // 1000 == 301
                and [e for e in client['events'] if e['op'] in ('dns', 'expired', 'release')] == refs[3:6],
                'shared DNS probe outside release window')


def timer(row, recipe, client, candidate):
    name = row['id']
    t = row['timing']
    log = client['events']
    if name.startswith('flow-'):
        commits = [e for e in log if e['op'] == 'commit' and e['value'] == recipe['port']]
        erases = [i for i,e in enumerate(log) if e['op'] == 'erase' and e['value'] == recipe['port']]
        arrivals = [i for i,e in enumerate(log) if e['op'] == 'arrived' and e['value'] == recipe['ipId']]
        require(len(commits) == 1 and len(erases) <= 1 and len(arrivals) == int(row['path'] == 'R'),
                name + ': lifecycle evidence')
        first = bool(erases) and (erases[0] < arrivals[0] if arrivals else log[erases[0]]['at'] <= t['probeMs'])
        require((arrivals or first) and t['order'] == ('timer-first' if first else 'packet-first'),
                name + ': wrong arrival order')
        origin = commits[0]['at']
    elif candidate:
        queries = [e['at'] for e in log if e['op'] == 'dns']
        expired = [e['at'] for e in log if e['op'] == 'expired']
        drops = [e for e in log if e['op'] == 'release']
        require(queries, name + ': no client DNS request')
        origin = queries[0]
        if name == 'dns-renew-299s':
            renewal = client['renewal']
            require(len(queries) == 2 and 299000 <= queries[1] - origin < 300000 and
                    301000 <= renewal['checkedMs'] - origin < 302000 and not expired and not drops and
                    not any(e['op'] == 'installed' and e['at'] > origin for e in log),
                    name + ': renewal continuity')
        else:
            require(len(queries) == len(expired) == len(drops) == 1 and
                    origin + 300000 <= expired[0] <= drops[0]['at'] <= origin + 302100,
                    name + ': no release at deadline')
            if name == 'dns-still-shared-301s':
                require(drops[0]['value'] > 0, 'shared reference missing')
    else:
        return
    require(t.get('lastUpdateMs', origin) == origin, name + ': clock origin mismatch')


def validate(row, mode):
    name = row['id']
    recipe = catalog()[name]
    kind, group = recipe['kind'], recipe['group']
    port, address = recipe['port'], ip(recipe['remote'])
    evidence = row['evidence']
    client = evidence['client']
    candidate = mode == 'UDP'
    frames = evidence['wire']['packets']
    require(client['pid'] > 0 and client['probeStart'] <= client['observedAt'], name + ': invalid interval')
    blocked = row['path'] == 'blocked'
    for key in (('initialReceipt',) if blocked else ('initialReceipt', 'finalReceipt')):
        revision, service, routing = client[key]
        require(re.fullmatch('[0-9a-fA-F]{64}', revision) and re.fullmatch('[1-9][0-9]*:[1-9][0-9]*', service)
                and routing in ('routing_mode=split','routing_mode=full'), name + ': invalid config receipt')
    if blocked:
        require(candidate and name == 'capture-lost' and not frames and client['initialReceipt'][2] == 'routing_mode=split'
                and events(client, 'held', address, 0, True) and not row['released'] and not row['received']
                and client['blocked'] and row['route'] == 'NONE', 'no release barrier')
        return
    changed = kind in ('live-flow-enable', 'policy-change', 'dns-internal-disabled-port',
                       'direct-transition', 'protected-transition') or (kind == 'fallback-confirmed' and candidate)
    require((client['initialReceipt'][1] != client['finalReceipt'][1]) == changed, name + ': config transition')
    full = name == 'full' or (group == 'full' and 16 <= recipe['sequence'] < 48)
    require((client['finalReceipt'][2] == 'routing_mode=full') == full, name + ': routing mode')

    if name in ('unsolicited-cold', 'unsolicited-direct'):
        require(client['seed'] is False and re.fullmatch('[0-9a-f]{32}', client.get('pktmon', ''))
                and row['received'] == 1 and row['result'] == 'delivered' and row['route'] == 'DIRECT',
                name + ': missing unseeded delivery or trace')
        if name == 'unsolicited-cold':
            start = client.get('started', {})
            require(start and str(start['pid']) == client['initialReceipt'][1].split(':')[0]
                    and start['pid'] != start['previous'] and 0 < start['readyAt'] <= client['probeStart'],
                    'fresh service not confirmed')
    if recipe['probeDns']:
        require(client['target'] == recipe['answer'] and row['uncachedRoute'] == 'DIRECT'
                and client['preparedAt'] <= client['routeBeforeAt'] <= client['probeStart'],
                name + ': missing clean DNS baseline')

    require(row['route'] in ('DIRECT', 'TUNNEL:1') and client['routeAt'] >= client['observedAt'],
            name + ': missing route observation')
    require(all(f['ipValid'] and (f['proto'] != 17 or f['udpValid']) for f in frames), name + ': checksum')
    first = next(f for f in frames if not f['offset'])
    if kind not in ('outbound', 'dns-tunnel', 'tcp-free-control'):
        require(all(f['src'] == recipe['remote'] and f['ipId'] == recipe['ipId'] and f['outgoing']
                    for f in frames), name + ': wrong source or ID')
        if not kind.startswith('dns-internal') and kind not in ('malformed-tunnel', 'dns-bootstrap'):
            require(first['dport'] == port and first['sport'] == recipe['remotePort'], name + ': wrong ports')
    if kind in ('flow-1199s','flow-1200s','flow-1201s','dns-release-300s','dns-still-shared-301s','dns-renew-299s'):
        timer(row, recipe, client, candidate)
    if kind in ('dns-still-shared-301s', 'shared-released'):
        shared_dns(row, client, candidate)
    if kind in ('dns-app', 'dns-requested', 'dns-private', 'dns-system', 'dns-retry',
                'dns-old-resolver', 'dns-new-resolver', 'dns-late-resolver',
                'dns-bootstrap', 'dns-internal', 'dns-internal-disabled-port', 'dns-internal-expired'):
        queries = [q for q in evidence['wire']['queries'] if q['dnsId'] == first['dnsId']
                   and q['port'] == first['dport'] and q['target'] == first['src'] and q['atNs'] < first['atNs']]
        require(len(queries) >= (2 if kind == 'dns-retry' else 1), name + ': upstream request missing')
    if group:
        inside = 16 <= recipe['sequence'] < 48
        require(client['active'] == (group if inside else None), name + ': transition not observed')
        if inside and group in ('batch-delete-reacquire', 'urgent-add'):
            batch(client, group, address, candidate)
    elif kind in ('malformed-tunnel', 'dns-bootstrap') or kind.startswith('dns-internal'):
        terminal(row, client, first, kind)
    elif kind == 'dns-tunnel':
        require(select_outer(evidence['outer'], client, port) == frames, 'changed outer packet')
    elif kind.startswith('server-') or kind in ('startup', 'tunnel'):
        low = 26110 if recipe['remote'] == '192.0.2.133' else 26010
        if kind in ('server-old', 'server-old-live'):
            server_change(row, client, candidate, address)
        if kind == 'server-port-change':
            low = 26210
            changed = [c for c in client['control'] if not c['outbound'] and int(c['server']) == address]
            require(any(26010 <= a['port'] < 26020 and low <= b['port'] < low + 10 and a['at'] < b['at']
                        for a in changed for b in changed), 'no same-IP port change')
        require(any(int(c['server']) == address and low <= c['port'] < low + 10 and not c['outbound']
                    for c in client['control']), name + ': no inbound server traffic')
    elif kind in ('tcp-protected-udp-free', 'udp-protected-tcp-free', 'tcp-free-control', 'overcapture-shared'):
        op = {'tcp-protected-udp-free': 1, 'overcapture-shared': 6}.get(kind, 2)
        require(events(client, 'fixture-on', address, op), name + ': reference not armed')
        if op == 6:
            require(any(e['value'] > 1 for e in events(client, 'require', address)) and
                    any(e['value'] > 0 for e in events(client, 'release', address)), 'shared reference absent')
        elif kind != 'tcp-free-control':
            require(client['tcpPeer'] == recipe['remote'] + ':42519' and client['tcpPort'], 'different IP')
    elif kind.startswith('translation'):
        mapped = ip(client['synthetic'])
        require(ipaddress.ip_address(mapped) in ipaddress.ip_network('198.18.0.0/15'), 'non-synthetic mapping')
        reverse = events(client, 'reverse', port, mapped, True)
        if kind == 'translation-neighbour':
            require(not reverse and row['evidence']['receiver']['normalized']['source'] == recipe['remote'],
                    'neighbour unexpectedly translated')
        else:
            require(len(reverse) == 1 and events(client, 'translated', port, address), 'missing reverse translation')
        if kind == 'translation-shared-release':
            require(events(client, 'fixture-on', address, 5) and (not candidate or
                    any(e['value'] > 0 for e in events(client, 'release', address))), 'last reference lost')
    elif kind in ('ownerless-direct', 'owned-direct', 'owner-change', 'flow-close', 'live-flow-enable', 'policy-change'):
        owners = [e['value'] for e in events(client, 'owner', port)]
        require(owners and owners[-1] == (0 if kind == 'ownerless-direct' else client['pid']), name + ': owner')
        if kind == 'ownerless-direct':
            require(events(client, 'owner-detached', address, port), 'missing owner-loss injection')
        if kind == 'owner-change':
            generations = events(client, 'generation', port)
            require(client['previousPid'] != client['pid'] and client['previousPid'] in owners[:-1]
                    and len({e['value'] for e in generations}) >= 2, 'no successor')
    elif kind in ('dns-old-resolver', 'dns-new-resolver', 'dns-late-resolver', 'dns-private', 'dns-system'):
        if kind in ('dns-old-resolver', 'dns-new-resolver', 'dns-late-resolver'):
            expected = recipe['remote'] if kind == 'dns-new-resolver' else '192.0.2.129'
            require(client['resolvers'] == [expected] and client['seed'] and row['path'] == 'R'
                    and row['route'] == 'DIRECT', name + ': resolver state or route')
            payload = base64.b64decode(evidence['receiver']['normalized']['payload'], validate=True)
            require(int.from_bytes(payload[:2], 'big') == first['dnsId'] == recipe['ipId']
                    and payload.endswith(ipaddress.ip_address(recipe['answer']).packed),
                    name + ': wrong resolver answer')
            if kind == 'dns-late-resolver':
                markers = evidence['wire']['switches']
                require(client['atQuery'] == [recipe['remote']]
                        and client['routeBeforeAt'] <= client['switchedAt'] <= client['probeStart']
                        and [m['stage'] for m in markers] == ['before', 'after']
                        and len(queries) == 1
                        and queries[0]['atNs'] < markers[0]['atNs'] < markers[1]['atNs'] < first['atNs'],
                        name + ': invalid resolver switch order')
        else:
            require(recipe['remote'] in client['resolvers'], 'resolver state')
    elif kind.startswith('domain-'):
        if kind == 'domain-late':
            require(client['probeStart'] - client['preparedAt'] >= 31000, 'domain response not late')
        require(client['seed'] == (kind != 'domain-unsolicited'), 'unexpected query state')
        raw = base64.b64decode(evidence['receiver']['normalized']['payload'], validate=True)
        target = ipaddress.ip_address(recipe['answer'])
        require(client['target'] == str(target) and raw.endswith(target.packed) and
                int.from_bytes(raw[:2], 'big') == recipe['ipId'], name + ': wrong DNS answer or target')
    elif kind == 'fallback-confirmed' and candidate:
        from udp_guest import check_hit
        check_hit(client['fallback'], 'set-failure')
    if kind == 'dns-unknown':
        require(recipe['remote'] not in client['resolvers'] and not client['seed']
                and row['facts']['unknown'] is True and row['facts']['requestWithin300s'] is False
                and first['sport'] == 53 and not events(client, 'dns', address) and not evidence['wire']['queries']
                and client['target'] == recipe['answer'], 'previous DNS request or wrong target')
        row['facts'] = dict(row['facts'], sourcePort=first['sport'])
    if row['result'] == 'lost' and candidate and kind in ('direct-transition', 'dns-unknown'):
        if kind == 'dns-unknown' and len(set(row['path'])) == 1:
            require(row['received'] == 0, name + ': unexpected delivery')
            row.update(lossCause='unsolicited-dns', integrity=True, coverage=True)
        else:
            split_loss(row, client, frames)
    if kind == 'capture-recovered' and candidate:
        require(events(client, 'dns', address) and row['path'] == 'R', 'no renewed DNS coverage')
    if row['result'] == 'delivered':
        require(row['received'] == 1 and row['integrity'], name + ': invalid delivery')
    require(row['coverage'] and row['integrity'], name + ': incomplete guest proof')
