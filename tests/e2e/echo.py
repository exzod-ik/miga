import argparse
import ipaddress
import socketserver
import threading


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            while data := self.request.recv(8192):
                self.request.sendall(data)
        except (TimeoutError, ConnectionError):
            return


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, socket = self.request
        socket.sendto(data, self.client_address)


class TcpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    endpoint = str(args.address), args.port
    with TcpServer(endpoint, TcpEcho) as tcp, socketserver.UDPServer(endpoint, UdpEcho) as udp:
        thread = threading.Thread(target=udp.serve_forever)
        thread.start()
        try:
            print("TCP and UDP echo ready", flush=True)
            tcp.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            udp.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
