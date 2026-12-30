import argparse
import hashlib
import ipaddress
import json
import re
import select
import socket
import sys
import time


def valid_sum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(int.from_bytes(data[i:i+2], 'big') for i in range(0, len(data), 2))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total == 65535


def decode(frame):
    if len(frame) < 34 or frame[12:14] != b'\x08\x00':
        return None
    ip = frame[14:]
    header = (ip[0] & 15) * 4
    size = int.from_bytes(ip[2:4], 'big')
    if ip[0] >> 4 != 4 or ip[9] not in (6, 17) or not 20 <= header <= size <= len(ip):
        return None
    ip = ip[:size]
    offset = int.from_bytes(ip[6:8], 'big') & 8191
    src, dst = (str(ipaddress.IPv4Address(ip[p:p+4])) for p in (12, 16))
    ports = [int.from_bytes(ip[p:p+2], 'big') for p in (header, header+2)] if not offset else [0, 0]
    data = False
    if ip[9] == 6 and not offset and header + 20 <= size:
        length = (ip[header+12] >> 4) * 4
        data = 20 <= length < size - header
    return dict(src=src, dst=dst, proto=ip[9], dataOnly=data, ipId=int.from_bytes(ip[4:6], 'big'),
                offset=offset, sport=ports[0], dport=ports[1], ttl=ip[8], size=size,
                ipValid=valid_sum(ip[:header]), more=bool(ip[6] & 32), header=header,
                body=hashlib.sha256(ip[header:]).hexdigest())


def collect(sock, request, control=None):
    name = request['id']
    if not re.fullmatch('[A-Za-z0-9-]{1,96}', name):
        raise ValueError('bad ID')
    specs = request.get('batch') or [request]
    if len(specs) not in (1, 64):
        raise ValueError('bad series size')
    matches = {}
    for spec in specs:
        match = spec['match']
        for key in ('src', 'dst'):
            ipaddress.IPv4Address(match[key])
        suffix = () if match.get('outer') else ('ipId',) if 'ipId' in match else ('sport', 'dport')
        if match['proto'] not in (6, 17) or not all(0 <= match[k] <= 65535 for k in suffix):
            raise ValueError('bad wire identity')
        key = tuple(match[k] for k in ('src', 'dst', 'proto') + suffix)
        if key in matches or not re.fullmatch('[A-Za-z0-9-]{1,96}', spec['id']):
            raise ValueError('ambiguous wire identity')
        matches[key] = spec
    packets = {s['id']: [] for s in specs}
    payloads = {s['id']: [] for s in specs}
    if len(packets) != len(specs):
        raise ValueError('duplicate ID')
    queries = []
    switches = []
    duration = request['windowMs']
    if not 1 <= duration <= (100000 if len(specs) == 64 else 45000 if name == 'domain-late' else 30000):
        raise ValueError('invalid observation window')
    print('READY ' + name, flush=True)
    stop = time.monotonic() + duration / 1000
    while time.monotonic() < stop:
        readers = [sock] if control is None else [sock, control]
        ready = select.select(readers, [], [], max(0, stop - time.monotonic()))[0]
        if not ready:
            break
        if control is not None and control in ready:
            if control.readline().strip() != 'DONE ' + name:
                raise ValueError('aborted window')
            control = None
            stop = min(stop, time.monotonic() + 0.25)
        if sock not in ready:
            continue
        frame, address = sock.recvfrom(65535 + 14)
        row = decode(frame)
        if not row:
            continue
        if (name == 'dns-late-resolver' and row['proto'] == 17 and row['dport'] == 42530
                and row['src'] == '192.0.2.130' and row['dst'] == '10.253.0.53'
                and not row['offset'] and address[2] != socket.PACKET_OUTGOING):
            message = frame[14 + row['header'] + 8:14 + row['size']]
            for stage in ('before', 'after'):
                if message == f'M253|{name}|{stage}'.encode():
                    switches.append(dict(stage=stage, atNs=time.monotonic_ns()))
                    if len(switches) > 2:
                        raise ValueError('duplicate resolver marker')
        if len(specs) == 1 and row['proto'] == 17 and row['dport'] == 53 and not row['offset'] and (
                row['src'] == '192.0.2.130' and row['dst'] == request['match']['src'] and
                row['size'] >= row['header'] + 20 and address[2] != socket.PACKET_OUTGOING):
            pos = 14 + row['header'] + 8
            queries.append(dict(port=row['sport'], dnsId=int.from_bytes(frame[pos:pos+2], 'big'),
                                target=row['dst'], atNs=time.monotonic_ns()))
            if len(queries) > 128:
                raise ValueError('unbounded DNS traffic')
        spec = matches.get(tuple(row[k] for k in ('src', 'dst', 'proto', 'ipId')))
        if not spec:
            spec = matches.get(tuple(row[k] for k in ('src', 'dst', 'proto', 'sport', 'dport')))
        if not spec and 26010 <= row['sport'] <= 26019:
            spec = matches.get((row['src'], row['dst'], row['proto']))
        if spec and all(row[k] == v for k, v in spec['match'].items() if k != 'outer'):
            if not row['offset'] and row['sport'] == 53 and row['size'] >= row['header'] + 10:
                dns = 14 + row['header'] + 8
                row['dnsId'] = int.from_bytes(frame[dns:dns+2], 'big')
            bucket = packets[spec['id']]
            payloads[spec['id']].append(frame[14+row['header']:14+row['size']])
            bucket.append(dict(row, atNs=time.monotonic_ns(), outgoing=address[2] == socket.PACKET_OUTGOING))
            if len(bucket) > 64:
                raise ValueError('ambiguous observation')
    for identifier, frames in packets.items():
        if not frames or frames[0]['proto'] != 17:
            continue
        if request.get('match', {}).get('outer'):
            for packet, payload in zip(frames, payloads[identifier]):
                pseudo = socket.inet_aton(packet['src']) + socket.inet_aton(packet['dst']) + b'\0\x11'
                packet['udpValid'] = len(payload) >= 8 and len(payload) == int.from_bytes(payload[4:6], 'big') and (
                    payload[6:8] == bytes(2) or valid_sum(pseudo + len(payload).to_bytes(2, 'big') + payload))
            continue
        body = bytearray()
        valid = True
        for packet, payload in sorted(zip(frames, payloads[identifier]), key=lambda x: x[0]['offset']):
            valid &= len(body) == packet['offset'] * 8
            body.extend(payload)
        first = frames[0]
        pseudo = socket.inet_aton(first['src']) + socket.inet_aton(first['dst']) + b'\0\x11'
        valid &= 8 <= len(body) <= 65535 and int.from_bytes(body[4:6], 'big') == len(body)
        valid = valid and valid_sum(pseudo + len(body).to_bytes(2, 'big') + body)
        for packet in frames:
            packet['udpValid'] = valid
    if control is not None:
        raise TimeoutError('guest did not finish in the wire window')
    if 'batch' in request:
        return dict(id=name, batch=packets)
    result = dict(id=name, packets=packets[name], queries=queries)
    if name == 'dns-late-resolver':
        result['switches'] = switches
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('interface')
    args = parser.parse_args()
    for line in sys.stdin:
        request = json.loads(line)
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as sock:
            sock.bind((args.interface, 0x0003))
            print('WIRE ' + json.dumps(collect(sock, request, sys.stdin)), flush=True)


if __name__ == '__main__':
    main()
