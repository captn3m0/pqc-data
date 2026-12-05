"""Runs proof recipes with standard tools and merges results into proofs/index.json."""
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.environ.get("PROOF_CONTAINER", "docker")
TESTSSL = "ghcr.io/testssl/testssl.sh:3.2"
SSH_AUDIT = "docker.io/positronsecurity/ssh-audit:latest"
TSHARK = "docker.io/library/alpine:latest"
KINDS = ("tls-server", "ssh-server", "tls-client")
TARGET_RE = re.compile(r"^[a-z0-9.-]+:\d{1,5}$")
IMAGE_RE = re.compile(r"^[a-z0-9./_-]+(:[A-Za-z0-9._-]+)?$")
PQ_SSH = re.compile(r"mlkem|sntrup|kyber|frodo|mldsa|slhdsa|falcon|sphincs")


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


def container(args, timeout, **kwargs):
    return subprocess.run([ENGINE, "run", "--rm", *args], capture_output=True, text=True, timeout=timeout, **kwargs)


def digest(image):
    subprocess.run([ENGINE, "pull", "-q", image], check=True, capture_output=True, timeout=600)
    found = subprocess.run([ENGINE, "image", "inspect", "--format", "{{index .RepoDigests 0}}", image], capture_output=True, text=True, timeout=60)
    return found.stdout.strip() or image


def run_tls_server(recipe, work):
    """Runs testssl.sh for protocols, forward secrecy and server defaults."""
    options = ["--quiet", "--color", "0", "--protocols", "--fs", "--server-defaults"]
    done = container(["-v", f"{work}:/out", TESTSSL, *options, "--jsonfile-pretty", "/out/report.json", recipe["target"]], 900)
    path = os.path.join(work, "report.json")
    if not os.path.exists(path):
        raise RuntimeError("testssl.sh wrote no report: " + (done.stderr or done.stdout)[-600:])
    with open(path) as handle:
        report = json.load(handle)
    scan = report["scanResult"][0]
    found = {}
    for section in scan.values():
        if isinstance(section, list):
            for item in section:
                found.setdefault(item["id"], item["finding"])
    if not found:
        raise RuntimeError("testssl.sh reported no findings: " + json.dumps(scan)[:400])
    summary = [
        ["TLS 1.3", found.get("TLS1_3", "not reported")],
        ["Post-quantum key agreement (KEMs) offered", found.get("FS_KEMs", "not reported")],
        ["Classical curves offered", found.get("FS_ECDHE_curves", "none reported")],
        ["TLS 1.3 signature algorithms", found.get("FS_TLS13_sig_algs", "not reported")],
    ]
    for key in sorted(found):
        if key.startswith("cert_signatureAlgorithm"):
            which = key.replace("cert_signatureAlgorithm", "").strip() or "<hostCert#1>"
            size = found.get(key.replace("cert_signatureAlgorithm", "cert_keySize"), "?")
            summary.append([f"Certificate {which.strip('<>')}", f"key {size}; signed with {found[key]}"])
    raw = "\n".join(f"{key}: {value}" for key, value in found.items() if key.startswith(("TLS1", "SSLv", "FS_", "cert_signatureAlgorithm", "cert_keySize", "cert_caIssuers", "cert_chain_of_trust")))
    command = f"testssl.sh {' '.join(options)} {recipe['target']}"
    return summary, raw, command, f"testssl.sh {report.get('version', '')}".strip(), ("json", json.dumps(report, indent=1))


def run_ssh_server(recipe, work):
    """Runs ssh-audit and reads its JSON report."""
    host, port = recipe["target"].rsplit(":", 1)
    done = container([SSH_AUDIT, "-j", "-p", port, host], 300)
    try:
        report = json.loads(done.stdout)
    except ValueError:
        raise RuntimeError("ssh-audit gave no JSON: " + (done.stderr or done.stdout)[-600:])
    kex = [k["algorithm"] for k in report.get("kex", []) if not k["algorithm"].startswith(("ext-info", "kex-strict"))]
    keys = [k["algorithm"] for k in report.get("key", [])]
    summary = [
        ["Post-quantum key exchange offered", ", ".join(k for k in kex if PQ_SSH.search(k)) or "none"],
        ["Post-quantum host key types offered", ", ".join(k for k in keys if PQ_SSH.search(k)) or "none"],
        ["Classical key exchange offered", ", ".join(k for k in kex if not PQ_SSH.search(k)) or "none"],
        ["Host key algorithms", ", ".join(keys)],
    ]
    raw = f"banner: {report.get('banner', {}).get('raw', '')}\nkex: {', '.join(kex)}\nkey: {', '.join(keys)}"
    return summary, raw, f"ssh-audit -j -p {port} {host}", digest(SSH_AUDIT).replace("docker.io/positronsecurity/", ""), ("json", json.dumps(report, indent=1))


def run_tls_client(recipe, work):
    """Captures the client's first handshake message and dissects it with tshark."""
    image = digest(recipe["image"])
    out = os.path.join(work, "hello.json")
    capture = subprocess.Popen([sys.executable, os.path.join(HERE, "capture.py"), "8443", out, "180"], stdout=subprocess.PIPE, text=True)
    capture.stdout.readline()
    client = container(["--add-host", "capture:host-gateway", "--entrypoint", "sh", recipe["image"], "-c", recipe["command"]], 300)
    try:
        capture.wait(timeout=20)
    except subprocess.TimeoutExpired:
        capture.kill()
        raise RuntimeError("the client made no TLS connection: " + (client.stderr or client.stdout)[-400:])
    with open(out) as handle:
        hello = json.load(handle)
    script = "apk add -q --no-cache tshark >/dev/null 2>&1; text2pcap -q -T 50000,8443 /w/hello.json.hex /w/hello.pcap >/dev/null 2>&1; tshark --version | head -1; echo ----; tshark -r /w/hello.pcap -d tcp.port==8443,tls -O tls 2>/dev/null"
    dissected = container(["-v", f"{work}:/w", TSHARK, "sh", "-c", script], 300).stdout
    version, _, dissection = dissected.partition("----\n")
    if "Client Hello" not in dissection:
        raise RuntimeError("tshark did not decode a Client Hello: " + dissected[-400:])
    summary = [
        ["Image", image],
        ["Post-quantum key share sent", ", ".join(hello["pq_key_shares"]) or "none"],
        ["Post-quantum groups offered", ", ".join(hello["pq_groups"]) or "none"],
        ["All groups offered", ", ".join(hello["groups"])],
        ["Key shares sent", ", ".join(hello["key_shares"]) or "none"],
        ["Signature algorithms accepted", ", ".join(hello["signatures"])],
    ]
    wanted = re.compile(r"Version: TLS|Supported Group:|Key Share Entry: Group:|Signature Algorithm:|Supported Version:")
    raw = "\n".join(line.strip() for line in dissection.splitlines() if wanted.search(line))
    tool = re.sub(r"\s*\(Git.*", "", version.strip()) or "tshark"
    return summary, raw, f"{recipe['image']}: {recipe['command']}", tool, ("txt", dissection)


RUNNERS = {"tls-server": run_tls_server, "ssh-server": run_ssh_server, "tls-client": run_tls_client}


def run(path, out_dir):
    recipe = load_recipe(path)
    result = {
        "id": recipe["id"], "title": recipe.get("title", recipe["id"]), "kind": recipe["kind"],
        "target": recipe.get("target") or recipe.get("image"), "checked": now(),
    }
    os.makedirs(os.path.join(out_dir, "reports"), exist_ok=True)
    work = tempfile.mkdtemp(prefix="proof-")
    os.chmod(work, 0o777)
    try:
        summary, raw, command, tool, (ext, report) = RUNNERS[recipe["kind"]](recipe, work)
        name = f"{recipe['id']}.{ext}"
        with open(os.path.join(out_dir, "reports", name), "w") as handle:
            handle.write(report)
        result.update(status="ok", summary=summary, raw=raw, command=command, tool=tool, report=f"proofs/reports/{name}")
    except Exception as error:
        result.update(status="error", summary=[], command=recipe.get("command", recipe["kind"]), raw=f"{type(error).__name__}: {error}"[:2000])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with open(os.path.join(out_dir, recipe["id"] + ".json"), "w") as handle:
        json.dump(result, handle, indent=1)
    print(recipe["id"], result["status"])


def index(results_dir, proofs_dir):
    index_path = os.path.join(proofs_dir, "index.json")
    try:
        with open(index_path) as handle:
            merged = json.load(handle)
    except FileNotFoundError:
        merged = {}
    os.makedirs(os.path.join(proofs_dir, "reports"), exist_ok=True)
    for path in sorted(glob.glob(os.path.join(results_dir, "**", "*.json"), recursive=True)):
        if os.path.basename(os.path.dirname(path)) == "reports":
            continue
        with open(path) as handle:
            new = json.load(handle)
        old = merged.get(new["id"])
        if new["status"] != "ok" and old and old.get("status") == "ok":
            continue
        same = old and old.get("status") == new["status"] and old.get("summary") == new["summary"]
        new["changed"] = old["changed"] if same else new["checked"]
        merged[new["id"]] = new
        if new.get("report"):
            source = os.path.join(os.path.dirname(path), "reports", os.path.basename(new["report"]))
            shutil.copyfile(source, os.path.join(proofs_dir, "reports", os.path.basename(new["report"])))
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
        sys.exit("usage: proof.py run <recipe.yml> <out-dir> | proof.py index <results-dir> <proofs-dir>")
