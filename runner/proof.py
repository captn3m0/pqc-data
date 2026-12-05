"""Runs proof recipes and merges their results into proofs/index.json."""
import datetime
import glob
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile

from tlsnames import GROUPS

HERE = os.path.dirname(os.path.abspath(__file__))
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
PQ_GROUPS = [0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202]
CLASSICAL_GROUPS = [0x001D, 0x0017, 0x0018]
ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 70: "protocol_version", 80: "internal_error", 109: "missing_extension", 112: "unrecognized_name"}
KINDS = ("tls-server", "ssh-server", "tls-client")
TARGET_RE = re.compile(r"^[a-z0-9.-]+:\d{1,5}$")
IMAGE_RE = re.compile(r"^[a-z0-9./_-]+(:[A-Za-z0-9._-]+)?$")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_recipe(path):
    recipe = {}
    with open(path) as handle:
        for line in handle:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, _, value = line.partition(":")
            recipe[key.strip()] = value.strip()
    expected = os.path.splitext(os.path.basename(path))[0]
    if recipe.get("id") != expected:
        raise ValueError(f"{path}: id must match the file name")
    if recipe.get("kind") not in KINDS:
        raise ValueError(f"{path}: kind must be one of {KINDS}")
    if recipe["kind"] == "tls-client":
        if not IMAGE_RE.match(recipe.get("image", "")) or not recipe.get("command"):
            raise ValueError(f"{path}: tls-client needs image and command")
    elif not TARGET_RE.match(recipe.get("target", "")):
        raise ValueError(f"{path}: target must be host:port")
    return recipe


def read_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("connection closed")
        data += chunk
    return data


def vec(data, size):
    return len(data).to_bytes(size, "big") + data


def client_hello(host, groups):
    name = host.encode()
    extensions = [
        (0, vec(b"\x00" + vec(name, 2), 2)),
        (10, vec(b"".join(g.to_bytes(2, "big") for g in groups), 2)),
        (13, vec(bytes.fromhex("0403050306030804080508060807090409050906"), 2)),
        (43, vec(b"\x03\x04", 1)),
        (51, vec(b"", 2)),
    ]
    ext = b"".join(struct.pack("!H", kind) + vec(body, 2) for kind, body in extensions)
    body = b"\x03\x03" + os.urandom(32) + vec(os.urandom(32), 1) + vec(bytes.fromhex("130113021303"), 2) + b"\x01\x00" + vec(ext, 2)
    return b"\x16\x03\x01" + vec(b"\x01" + vec(body, 3), 2)


def selected_group(host, port, groups):
    """Offers the groups with no key share; the server must name the one it picks."""
    with socket.create_connection((host, port), timeout=15) as sock:
        sock.sendall(client_hello(host, groups))
        try:
            kind, _, length = struct.unpack("!BHH", read_exact(sock, 5))
            data = read_exact(sock, length)
        except (ConnectionError, socket.timeout):
            return None, "connection closed"
    if kind == 21:
        return None, "alert: " + ALERTS.get(data[1], str(data[1]))
    if kind != 22 or data[0] != 2:
        return None, f"unexpected record type {kind}"
    pos = 4 + 2
    retry = data[pos:pos + 32] == HRR_RANDOM
    pos += 32
    pos += 1 + data[pos]
    pos += 3
    end = pos + 2 + int.from_bytes(data[pos:pos + 2], "big")
    pos += 2
    while pos + 4 <= end:
        ext, size = struct.unpack("!HH", data[pos:pos + 4])
        if ext == 51:
            return int.from_bytes(data[pos + 4:pos + 6], "big"), "retry request" if retry else "server hello"
        pos += 4 + size
    return None, "no key share in reply (TLS 1.3 not negotiated)"


def certificate_chain(host, port):
    shown = subprocess.run(
        ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"],
        input=b"", capture_output=True, timeout=40,
    ).stdout.decode(errors="replace")
    rows = []
    for pem in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", shown, re.S):
        text = subprocess.run(["openssl", "x509", "-noout", "-text", "-nameopt", "RFC2253"], input=pem.encode(), capture_output=True, timeout=20).stdout.decode(errors="replace")
        subject = re.search(r"Subject: (.*)", text)
        signed = re.search(r"Signature Algorithm: (.*)", text)
        key = re.search(r"Public Key Algorithm: (.*)", text)
        size = re.search(r"Public-Key: \((\d+) bit\)", text)
        curve = re.search(r"NIST CURVE: (.*)", text)
        detail = curve.group(1) if curve else (size.group(1) + " bit" if size else "")
        rows.append((subject.group(1).strip() if subject else "?", f"{key.group(1).strip() if key else '?'} {detail}".strip(), signed.group(1).strip() if signed else "?"))
    return rows


def run_tls_server(recipe):
    host, port = recipe["target"].rsplit(":", 1)
    port = int(port)
    raw, accepted = [], []
    for group in PQ_GROUPS:
        got, how = selected_group(host, port, [group])
        raw.append(f"offer {GROUPS[group]} only -> {GROUPS.get(got, got) if got else how}")
        if got == group:
            accepted.append(GROUPS[group])
    preferred, how = selected_group(host, port, [PQ_GROUPS[0]] + CLASSICAL_GROUPS)
    raw.append(f"offer X25519MLKEM768, x25519, secp256r1, secp384r1 -> {GROUPS.get(preferred, preferred) if preferred else how}")
    classical, how_classical = selected_group(host, port, CLASSICAL_GROUPS)
    raw.append(f"offer x25519, secp256r1, secp384r1 only -> {GROUPS.get(classical, classical) if classical else how_classical}")
    no_tls13 = preferred is None and classical is None and "protocol_version" in how and "protocol_version" in how_classical
    if preferred is None and classical is None and not no_tls13:
        raise RuntimeError("; ".join(raw))
    if no_tls13:
        summary = [
            ["TLS 1.3 accepted", "no (protocol_version alert)"],
            ["Post-quantum groups accepted", "none; the hybrid groups are defined for TLS 1.3 only"],
        ]
    else:
        summary = [
            ["TLS 1.3 accepted", "yes"],
            ["Post-quantum groups accepted", ", ".join(accepted) or "none"],
            ["Chosen when hybrid and classical are both offered", GROUPS.get(preferred, str(preferred)) if preferred else how],
            ["Accepts a classical-only client", f"yes ({GROUPS.get(classical, classical)})" if classical else f"no ({how_classical})"],
        ]
    for index, (subject, key, signed) in enumerate(certificate_chain(host, port)):
        label = "Leaf certificate" if index == 0 else f"Chain certificate {index}"
        summary.append([label, f"key {key}; signed with {signed}"])
        raw.append(f"certificate {index}: {subject} | key {key} | signature {signed}")
    return summary, "\n".join(raw)


def name_list(data, pos):
    size = int.from_bytes(data[pos:pos + 4], "big")
    return data[pos + 4:pos + 4 + size].decode().split(","), pos + 4 + size


def run_ssh_server(recipe):
    host, port = recipe["target"].rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=15) as sock:
        reader = sock.makefile("rb")
        banner = reader.readline().decode(errors="replace").strip()
        while not banner.startswith("SSH-"):
            banner = reader.readline().decode(errors="replace").strip()
        sock.sendall(b"SSH-2.0-pqc_directory_proof\r\n")
        length = int.from_bytes(reader.read(4), "big")
        packet = reader.read(length)
    payload = packet[1:]
    if payload[0] != 20:
        raise RuntimeError(f"expected KEXINIT, got message {payload[0]}")
    kex, pos = name_list(payload, 17)
    host_keys, _ = name_list(payload, pos)
    kex = [k for k in kex if not k.startswith(("ext-info", "kex-strict"))]
    pq = [k for k in kex if re.search(r"mlkem|sntrup|kyber|frodo", k)]
    pq_keys = [k for k in host_keys if re.search(r"mldsa|slhdsa|falcon|sphincs", k)]
    summary = [
        ["Post-quantum key exchange offered", ", ".join(pq) or "none"],
        ["Post-quantum host key types offered", ", ".join(pq_keys) or "none"],
        ["Classical key exchange offered", ", ".join(k for k in kex if k not in pq) or "none"],
        ["Host key algorithms", ", ".join(host_keys)],
    ]
    raw = f"banner: {banner}\nkex_algorithms: {','.join(kex)}\nserver_host_key_algorithms: {','.join(host_keys)}"
    return summary, raw


def run_tls_client(recipe):
    engine = os.environ.get("PROOF_CONTAINER", "docker")
    image = recipe["image"]
    subprocess.run([engine, "pull", "-q", image], check=True, capture_output=True, timeout=600)
    digest = subprocess.run([engine, "image", "inspect", "--format", "{{index .RepoDigests 0}}", image], capture_output=True, text=True, timeout=60).stdout.strip()
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "hello.json")
        capture = subprocess.Popen([sys.executable, os.path.join(HERE, "capture.py"), "8443", out, "180"], stdout=subprocess.PIPE, text=True)
        capture.stdout.readline()
        client = subprocess.run(
            [engine, "run", "--rm", "--add-host", "capture:host-gateway", "--entrypoint", "sh", image, "-c", recipe["command"]],
            capture_output=True, text=True, timeout=300,
        )
        try:
            capture.wait(timeout=20)
        except subprocess.TimeoutExpired:
            capture.kill()
            raise RuntimeError("the client made no TLS connection: " + (client.stderr or client.stdout)[-400:])
        with open(out) as handle:
            hello = json.load(handle)
    summary = [
        ["Image", digest or image],
        ["Post-quantum key share sent", ", ".join(hello["pq_key_shares"]) or "none"],
        ["Post-quantum groups offered", ", ".join(hello["pq_groups"]) or "none"],
        ["All groups offered", ", ".join(hello["groups"])],
        ["Key shares sent", ", ".join(hello["key_shares"]) or "none"],
        ["Signature algorithms accepted", ", ".join(hello["signatures"])],
    ]
    raw = json.dumps(hello, indent=1)
    return summary, raw


RUNNERS = {"tls-server": run_tls_server, "ssh-server": run_ssh_server, "tls-client": run_tls_client}


def run(path, out_dir):
    recipe = load_recipe(path)
    shown = recipe.get("command") or f"python3 runner/proof.py run recipes/{recipe['id']}.yml"
    if recipe["kind"] == "tls-client":
        shown = f"{recipe['image']}: {recipe['command']}"
    result = {
        "id": recipe["id"], "title": recipe.get("title", recipe["id"]), "kind": recipe["kind"],
        "target": recipe.get("target") or recipe.get("image"), "command": shown, "checked": now(),
    }
    try:
        result["summary"], result["raw"] = RUNNERS[recipe["kind"]](recipe)
        result["status"] = "ok"
    except Exception as error:
        result.update(status="error", summary=[], raw=f"{type(error).__name__}: {error}"[:2000])
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, recipe["id"] + ".json"), "w") as handle:
        json.dump(result, handle, indent=1)
    print(recipe["id"], result["status"])


def index(results_dir, index_path):
    try:
        with open(index_path) as handle:
            merged = json.load(handle)
    except FileNotFoundError:
        merged = {}
    for path in sorted(glob.glob(os.path.join(results_dir, "**", "*.json"), recursive=True)):
        with open(path) as handle:
            new = json.load(handle)
        old = merged.get(new["id"])
        if new["status"] != "ok" and old and old.get("status") == "ok":
            continue
        same = old and old.get("status") == new["status"] and old.get("summary") == new["summary"]
        new["changed"] = old["changed"] if same else new["checked"]
        merged[new["id"]] = new
    known = {os.path.splitext(os.path.basename(p))[0] for p in glob.glob(os.path.join(HERE, "..", "recipes", "*.yml"))}
    merged = {key: value for key, value in sorted(merged.items()) if key in known}
    with open(index_path, "w") as handle:
        json.dump(merged, handle, indent=1)
        handle.write("\n")
    print(f"{len(merged)} proofs in {index_path}")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "run":
        run(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == "index":
        index(sys.argv[2], sys.argv[3])
    else:
        sys.exit("usage: proof.py run <recipe.yml> <out-dir> | proof.py index <results-dir> <index.json>")
