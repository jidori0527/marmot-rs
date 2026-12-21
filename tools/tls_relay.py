#!/usr/bin/env python3
"""TCP/TLS fallback relay: length-prefixed UDP datagrams to the local tsubasa
UDP listener.  A client's QUIC-look session is carried unchanged inside TLS;
this only replaces the wire between the phone and the node.

Frame: u16 big-endian length + payload.  One TLS connection owns one UDP
socket connected to 127.0.0.1:15300, so replies go back on the same stream.
"""
import os
import socket
import ssl
import struct
import threading

LISTEN = ("0.0.0.0", int(os.environ.get("RELAY_PORT", "443")))
UPSTREAM = ("127.0.0.1", int(os.environ.get("UPSTREAM_PORT", "15300")))
CERT = os.environ.get("RELAY_CERT", "/relay/cert.pem")
KEY = os.environ.get("RELAY_KEY", "/relay/key.pem")


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        b = sock.recv(n - len(buf))
        if not b:
            raise EOFError
        buf.extend(b)
    return bytes(buf)


def serve_client(conn):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.connect(UPSTREAM)
    stop = threading.Event()

    def downlink():
        try:
            while not stop.is_set():
                data, _ = udp.recvfrom(65535)
                conn.sendall(struct.pack("!H", len(data)) + data)
        except Exception:
            stop.set()
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

    t = threading.Thread(target=downlink, daemon=True)
    t.start()
    try:
        while not stop.is_set():
            hdr = recv_exact(conn, 2)
            n = struct.unpack("!H", hdr)[0]
            data = recv_exact(conn, n)
            udp.send(data)
    except Exception:
        pass
    finally:
        stop.set()
        try:
            udp.close()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
        t.join(timeout=1)


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(LISTEN)
    ls.listen(64)
    print(f"tls relay listening {LISTEN} -> udp {UPSTREAM}", flush=True)
    while True:
        raw, addr = ls.accept()
        try:
            conn = ctx.wrap_socket(raw, server_side=True)
        except Exception as e:
            print("tls handshake failed", addr, e, flush=True)
            try:
                raw.close()
            except Exception:
                pass
            continue
        threading.Thread(target=serve_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
