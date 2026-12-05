"""Accepts one TLS connection, saves its ClientHello as JSON and a hex dump, and closes."""
import json
import socket
import struct
import sys

from tlsnames import GROUPS, POST_QUANTUM, SIGNATURES, VERSIONS, is_grease, names


def read_exact(conn, count):
    data = b""
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise ConnectionError("connection closed early")
        data += chunk
    return data


def read_client_hello(conn):
    body = b""
    while True:
        kind, _, length = struct.unpack("!BHH", read_exact(conn, 5))
        if kind != 22:
            raise ValueError(f"expected a handshake record, got type {kind}")
        body += read_exact(conn, length)
        if len(body) >= 4:
            need = 4 + int.from_bytes(body[1:4], "big")
            if len(body) >= need:
                return body[:need]


def u16_list(data):
    return [int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data) - 1, 2)]


def parse_client_hello(msg):
    if msg[0] != 1:
        raise ValueError("not a ClientHello")
    pos = 4 + 2 + 32
    pos += 1 + msg[pos]
    pos += 2 + int.from_bytes(msg[pos:pos + 2], "big")
    pos += 1 + msg[pos]
    end = pos + 2 + int.from_bytes(msg[pos:pos + 2], "big")
    pos += 2
    out = {"groups": [], "key_shares": [], "signatures": [], "versions": []}
    while pos + 4 <= end:
        ext, size = struct.unpack("!HH", msg[pos:pos + 4])
        data = msg[pos + 4:pos + 4 + size]
        pos += 4 + size
        if ext == 10:
            out["groups"] = u16_list(data[2:])
        elif ext == 13:
            out["signatures"] = u16_list(data[2:])
        elif ext == 43:
            out["versions"] = u16_list(data[1:])
        elif ext == 51:
            at = 2
            while at + 4 <= len(data):
                group, share = struct.unpack("!HH", data[at:at + 4])
                out["key_shares"].append(group)
                at += 4 + share
    return out


def describe(hello):
    shares = [g for g in hello["key_shares"] if not is_grease(g)]
    pq_shares = [GROUPS.get(g, hex(g)) for g in shares if g in POST_QUANTUM]
    pq_groups = [GROUPS.get(g, hex(g)) for g in hello["groups"] if g in POST_QUANTUM]
    return {
        "versions": names(VERSIONS, hello["versions"]),
        "groups": names(GROUPS, hello["groups"]),
        "key_shares": names(GROUPS, shares),
        "signatures": names(SIGNATURES, hello["signatures"]),
        "pq_groups": pq_groups,
        "pq_key_shares": pq_shares,
    }


def main():
    port, out_path = int(sys.argv[1]), sys.argv[2]
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(4)
    server.settimeout(float(sys.argv[3]) if len(sys.argv) > 3 else 120)
    print("listening", flush=True)
    conn, _ = server.accept()
    conn.settimeout(15)
    try:
        hello = read_client_hello(conn)
        result = describe(parse_client_hello(hello))
    finally:
        conn.close()
        server.close()
    with open(out_path, "w") as handle:
        json.dump(result, handle)
    record = b"\x16\x03\x01" + len(hello).to_bytes(2, "big") + hello
    with open(out_path + ".hex", "w") as handle:
        for at in range(0, len(record), 16):
            handle.write(f"{at:06x} " + " ".join(f"{b:02x}" for b in record[at:at + 16]) + "\n")


if __name__ == "__main__":
    main()
