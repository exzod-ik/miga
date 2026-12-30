import ipaddress
import json
import os
import re
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import time
from contextlib import ExitStack


GATEWAY = '192.0.2.129'
HOST = '192.0.2.130'
DIRECT = '192.88.99.10'
TUNNEL = '192.88.99.9'


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    value = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return (~value) & 65535


def question(query):
    end = 12
    while end < len(query) and 0 < query[end] <= 63:
        end += query[end] + 1
    if end + 5 > len(query) or query[end]:
        raise ValueError('bad DNS label')
    return query[:6] + bytes(6) + query[12:end+5]


def answer(query, address):
    query = question(query)
    if len(query) < 17 or query[2:6] != b'\1\0\0\1' or query[-2:] != b'\0\1':
        raise ValueError('invalid DNS question')
    typ = query[-4:-2]
    value = socket.inet_aton(address) if typ == b'\0\1' else socket.inet_pton(socket.AF_INET6, '2001:db8:18:2::9')
    return (query[:2] + b'\x81\x80\0\1\0\1\0\0\0\0' + query[12:] +
            b'\xc0\x0c' + typ + struct.pack('!HIH', 1, 60, len(value)) + value)


def fragments(case, payload):
    src, dst = socket.inet_aton(case['remote']), socket.inet_aton(HOST)
    length = len(payload) + 8
    hdr = struct.pack('!HHHH', case['remotePort'], case['port'], length, 0)
    check = checksum(src + dst + struct.pack('!BBH', 0, 17, length) + hdr + payload)
    body = hdr[:6] + struct.pack('!H', check or 65535) + payload
    parts = [body[:24], body[24:48], body[48:]] if case['order'] else [body]
    offset = 0
    result = {}
    for i, part in enumerate(parts):
        if not part:
            raise ValueError('empty part')
        flags = offset // 8 | (0x2000 if i + 1 < len(parts) else 0)
        header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(part), case['ipId'], flags, 64, 17, 0, src, dst)
        result[str(i+1) if case['order'] else '0'] = header[:10] + struct.pack('!H', checksum(header)) + header[12:] + part
        offset += len(part)
    return result


def fragment_link():
    device = 'uplink'
    entries = json.loads(subprocess.check_output(['ip', '-j', 'neigh', 'show', HOST, 'dev', device], timeout=3))
    mac, = [item['lladdr'] for item in entries if item.get('dst') == HOST and 'lladdr' in item]
    link = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
    link.bind((device, 0x0800))
    source = link.getsockname()[4]
    target = bytes.fromhex(mac.replace(':', ''))
    if len(source) != 6 or len(target) != 6 or target[0] & 1:
        raise RuntimeError('lab link address')
    return link, target + source + b'\x08\x00'


def respond(peer):
    cases = json.loads(Path('cases.json').read_text())
    endpoint = TUNNEL if peer else DIRECT
    expected = '192.0.2.1' if peer else HOST
    listener = socket.socket()
    listener.bind((endpoint, 42519))
    listener.listen()
    readers = [listener]
    relays = {}
    if not peer:
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        echo.bind(('192.88.99.11', 42519))
        readers.append(echo)
        for port in range(26210, 26220):
            frontend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            frontend.bind((GATEWAY, port))
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.connect(('192.0.2.194', port))
            readers.extend((frontend, upstream))
            relays[frontend] = (upstream, None)
            relays[upstream] = (frontend, None)
    link = None
    queries = {}
    v6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    v6.bind(('2001:db8:18:2::9', 42521))
    readers.append(v6)
    raw = None
    if not peer:
        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'uplink\0')
    routes = {endpoint}
    if not peer:
        routes.add('192.88.99.11')
        routes.update(r['answer'] for r in cases.values() if ':' not in r['answer'])
    for address in routes:
        route = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        route.bind((address, 42521))
        readers.append(route)
    resolvers = {TUNNEL, '192.0.0.9'} if peer else {DIRECT, '10.253.0.53', GATEWAY}
    if not peer:
        resolvers.update(r['remote'] for r in cases.values()
                         if (r['remotePort'] == 53 or r['kind'] == 'dns-still-shared-301s') and r['remote'] != TUNNEL)
    for address in resolvers:
        resolver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        resolver.bind((address, 53))
        readers.append(resolver)
    for port in ([42519] if peer else [42519, 42522, 42530]):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((endpoint if port == 42519 else '', port))
        readers.append(s)
    print('BOUND', flush=True)
    while True:
        for conn in select.select(readers, [], [])[0]:
            if conn in relays:
                data, who = conn.recvfrom(65535)
                partner, client = relays[conn]
                if who[0] == HOST:
                    relays[partner] = (conn, who)
                    partner.send(data)
                elif who[0] == '192.0.2.194' and client:
                    partner.sendto(data, client)
            elif conn == listener:
                child, who = conn.accept()
                if who[0] == expected:
                    readers.append(child)
                else:
                    child.close()
            elif conn.type == socket.SOCK_STREAM:
                try:
                    data = conn.recv(4096)
                    if data:
                        conn.sendall(data)
                        continue
                except OSError:
                    pass
                readers.remove(conn)
                conn.close()
            else:
                data, who = conn.recvfrom(4096)
                port = conn.getsockname()[1]
                if port == 42521 and data.startswith(b'route:'):
                    label = b'DIRECT' if who[0] in (HOST, '2001:db8:18:3::2', '192.0.2.134') else b'TUNNEL:1'
                    conn.sendto(label + b'|' + data, who)
                elif port == 42519 and who[0] == expected:
                    conn.sendto(data, who)
                elif port == 53 and len(data) >= 17:
                    if not any(suffix in data[12:].lower() for suffix in (b'\x06lab253\x04test\0', b'\x07issue18\x04test\0')):
                        if data[2:6] == b'\1\0\0\1':
                            conn.sendto(data[:2] + b'\x81\x83\0\1\0\0\0\0\0\0' + question(data)[12:], who)
                        continue
                    if data[12:16] == b'\x03tag' and b'dns-bootstrap' in data and not peer and who[0] == HOST:
                        row = dict(cases['dns-bootstrap'], port=who[1])
                        raw.sendto(fragments(row, answer(data, row['answer']))['0'], (HOST, 0))
                        continue
                    if peer and b'dns-tunnel' in data:
                        conn.sendto(answer(data, cases['dns-tunnel']['answer']), who)
                        continue
                    if data[12:16] == b'\x03map' and peer:
                        continue
                    if data[12:16] == b'\x03tag':
                        queries[data[:2]] = (data, who[1])
                        queries[data[16:17+data[16]]] = (data, who[1])
                    elif data[2:6] == b'\1\0\0\1':
                        conn.sendto(answer(data, TUNNEL if b'issue18' in data else DIRECT), who)
                elif port == 42530 and who[0] == HOST:
                    command = data.decode('ascii', errors='ignore').split('|')
                    if len(command) not in (3, 5) or command[0] != 'M253' or command[1] not in cases:
                        continue
                    row = cases[command[1]]
                    if len(command) == 5:
                        if row['kind'] != 'malformed-tunnel' or not all(n.isdecimal() for n in command[3:]):
                            continue
                        sport, dport = map(int, command[3:])
                        if not (26010 <= sport <= 26019 and 1024 <= dport <= 65535):
                            continue
                        row = dict(row, remotePort=sport, port=dport)
                    if command[2] not in (row['order'] or '0'):
                        continue
                    payload = ('M253:' + row['id']).encode().ljust(96, b'.')
                    if row['protocol'] == 6:
                        for channel in readers:
                            if channel != listener and channel.type == socket.SOCK_STREAM:
                                try:
                                    if channel.getpeername() == (HOST, row['port']):
                                        channel.sendall(payload)
                                        break
                                except OSError:
                                    continue
                        continue
                    if row['remotePort'] == 53:
                        tag = struct.pack('!H', row['ipId'])
                        label = row['id'].encode('ascii')
                        cache = queries.get(bytes([len(label)]) + label) or queries.get(tag)
                        if cache:
                            queries[tag] = cache
                        query = cache[0] if cache else None
                        if not query:
                            if row['kind'].startswith('dns-internal'):
                                continue
                            typ = 28 if row['kind'] == 'domain-AAAA' else 1
                            query = (tag + b'\1\0\0\1\0\0\0\0\0\0\3tag' + bytes([len(label)]) + label +
                                     b'\7issue18\4test\0' + struct.pack('!HH', typ, 1))
                        payload = answer(query, row['answer'])
                    if row['kind'].startswith('dns-internal') and tag in queries:
                        row = dict(row, port=queries[tag][1])
                    packet = fragments(row, payload)[command[2]]
                    if row['order']:
                        if link is None:
                            link, header = fragment_link()
                        if link.send(header + packet) != len(header) + len(packet):
                            raise RuntimeError('short lab frame')
                    else:
                        raw.sendto(packet, (HOST, 0))


def main():
    import dualstack_lab as lab
    os.umask(0o077)
    os.environ['MIGA_TEST_V3'] = '1'
    lab.run('ethtool', '-K', 'enp0s3', 'tx', 'off')
    with ExitStack() as stack:
        server, peer = [stack.enter_context(lab.namespace()) for _ in range(2)]
        lab.configure(server, peer)
        lab.attach_windows(server, 'enp0s3')
        lab.run('ip', '-n', server, 'addr', 'add', '2001:db8:18:2::9/128', 'dev', 'uplink', 'nodad')
        cases = json.loads(Path('cases.json').read_text())
        for addr in {r['remote'] for r in cases.values()} - {GATEWAY, TUNNEL, '192.0.2.133'}:
            if addr not in (DIRECT, '10.253.0.53', '192.88.99.11') and ipaddress.ip_address(addr) not in ipaddress.ip_network('198.51.100.0/24'):
                raise ValueError('non-lab address')
            lab.run('ip', '-n', server, 'addr', 'add', addr + '/32', 'dev', 'uplink')
        for row in cases.values():
            addr = row['answer']
            if re.fullmatch(r'192\.88\.99\.(?:3[0-7]|[4-8][0-9])', addr):
                lab.run('ip', '-n', server, 'addr', 'add', addr + '/32', 'dev', 'uplink')
        invitation = stack.enter_context(lab.start_server(server, Path.cwd(), GATEWAY, require_ipv6=False))
        other, sibling = [stack.enter_context(lab.namespace()) for _ in range(2)]
        lab.configure(other, sibling)
        lab.run("ip", "link", "add", "link", "enp0s3", "name", "standby", "netns", other, "type", "ipvlan", "mode", "l2")
        lab.run("ip", "-n", other, "addr", "add", "192.0.2.133/30", "dev", "standby")
        lab.run("ip", "-n", other, "link", "set", "standby", "up")
        lab.run("ip", "netns", "exec", other, "iptables", "-I", "FORWARD", "-i", "standby", "-j", "DROP")
        backup = Path.cwd() / "backup"
        backup.mkdir()
        reserve = stack.enter_context(lab.start_server(other, backup, '192.0.2.133', require_ipv6=False,
                                                       control_ports=(26110, 26119)))
        alternate, endpoint = [stack.enter_context(lab.namespace()) for _ in range(2)]
        lab.configure(alternate, endpoint)
        lab.run('ip', 'link', 'add', 'link253', 'netns', server, 'type', 'veth', 'peer', 'name', 'link253', 'netns', alternate)
        for ns, addr in ((server, '192.0.2.193'), (alternate, '192.0.2.194')):
            lab.run('ip', '-n', ns, 'addr', 'add', addr + '/30', 'dev', 'link253')
            lab.run('ip', '-n', ns, 'link', 'set', 'link253', 'up')
        lab.run('ip', '-n', alternate, 'addr', 'add', GATEWAY + '/32', 'dev', 'link253')
        lab.run('ip', 'netns', 'exec', alternate, 'iptables', '-t', 'nat', '-A', 'PREROUTING',
                '-i', 'link253', '-s', '192.0.2.193', '-d', '192.0.2.194', '-p', 'udp', '--dport', '26210:26219',
                '-j', 'DNAT', '--to-destination', GATEWAY)
        folder = Path.cwd() / 'alternate'
        folder.mkdir()
        rotated = stack.enter_context(lab.start_server(alternate, folder, GATEWAY, require_ipv6=False,
                                                       control_ports=(26210, 26219)))
        for ns, target in [(server, 'direct'), (peer, 'peer'), (sibling, 'peer'), (endpoint, 'peer')]:
            proc = subprocess.Popen(['ip', 'netns', 'exec', ns, 'python3', '-Bu', 'udp_server.py', target],
                                    stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
            stack.callback(proc.terminate)
            if not select.select([proc.stdout], [], [], 10)[0] or proc.stdout.readline().strip() != b'BOUND':
                raise RuntimeError('responder unavailable')
        print('READY', invitation.decode('ascii'), reserve.decode('ascii'), rotated.decode('ascii'), flush=True)
        sys.stdin.readline()
    print('STOPPED', flush=True)


if __name__ == '__main__':
    if len(sys.argv) == 1:
        main()
    else:
        respond(sys.argv[1] == 'peer')
