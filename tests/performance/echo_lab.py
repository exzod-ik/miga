import dualstack_lab as lab
import os, socket, time, subprocess, sys, select
from pathlib import Path
from contextlib import ExitStack
direct = '192.88.99.10'
if len(sys.argv)==4:
    address, expected, proto = sys.argv[1:]
    s=socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.bind((address,42519))
    if proto=='udp':
        while True:
            data,source=s.recvfrom(65535)
            if source[0]==expected:
                s.sendto(data,source)
    s.listen(256)
    sockets=[s]
    while True:
        for c in select.select(sockets,[],[])[0]:
            if c==s:
                conn,who=s.accept()
                if who[0]!=expected:
                    conn.close()
                    continue
                conn.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                sockets.append(conn)
            else:
                try:
                    data=c.recv(65536)
                    if data:
                        c.sendall(data)
                        continue
                except OSError:
                    pass
                sockets.remove(c)
                c.close()
os.umask(0o077)
os.environ['MIGA_TEST_V3']='1' if sys.argv[1]=='3.0' else '0'
with ExitStack() as stack:
    server,peer=[stack.enter_context(lab.namespace()) for _ in range(2)]
    lab.configure(server,peer)
    lab.attach_windows(server,'enp0s3')
    lab.run('ip','-n',server,'addr','add',direct+'/32','dev','uplink')
    root=Path.cwd()
    invite=stack.enter_context(lab.start_server(server,root,'192.0.2.129',require_ipv6=False))
    responders=[]
    for ns,ip,expect in [(server,direct,'192.0.2.130'),(peer,lab.ECHO4,'192.0.2.1')]:
        for proto in ['tcp','udp']:
            p=subprocess.Popen(['ip','netns','exec',ns,'python3','-B','echo_lab.py',ip,expect,proto])
            responders.append(p)
            stack.callback(p.terminate)
    time.sleep(1)
    if any(p.poll() is not None for p in responders):
        raise RuntimeError("Echo startup failed")
    print('READY',invite.decode('ascii'),flush=True)
    sys.stdin.readline()
print('STOPPED',flush=True)
