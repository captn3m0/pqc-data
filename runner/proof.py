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
SSH_AUDIT_VERSION = "3.9.0"
SSH_AUDIT = f"docker.io/positronsecurity/ssh-audit:v{SSH_AUDIT_VERSION}"
TSHARK = "docker.io/library/alpine:latest"
KINDS = ("tls-server", "ssh-server", "tls-client")
TARGET_RE = re.compile(r"^[a-z0-9.-]+:\d{1,5}$")
IMAGE_RE = re.compile(r"^[a-z0-9./_-]+(:[A-Za-z0-9._-]+)?$")
PQ = re.compile(r"mlkem|sntrup|kyber|frodo|ml-?dsa|slh-?dsa|falcon|sphincs", re.IGNORECASE)
PROTOCOLS = ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3")
VOLATILE_LINE = re.compile(r"^\s*(Random|GMT Unix Time|Random Bytes|Session ID|Key Exchange|Key Exchange \[…\]): ")


def today():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def short_version(text):
    return re.sub(r"\b(\d+\.\d+)(\.\d+)+\b", r"\1", text).strip()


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


def joined(items):
    return ", ".join(items) or "none"


def protocol_state(finding):
    if finding.startswith("offered"):
        return "offered"
    if finding.startswith("not offered"):
        return "not offered"
    return None


def tls_server_result(report):
    found = {}
    for section in report["scanResult"][0].values():
        if isinstance(section, list):
            for item in section:
                found.setdefault(item["id"], item["finding"])
    states = {name: protocol_state(found.get(name, "")) for name in PROTOCOLS}
    if not states["TLS1_3"]:
        raise RuntimeError(f"testssl.sh could not test TLS 1.3: {found.get('TLS1_3', 'not reported')}")
    kems = sorted(k for k in found.get("FS_KEMs", "").split() if PQ.search(k))
    curves = sorted(found.get("FS_ECDHE_curves", "").split())
    pq_sigs = sorted(s for s in found.get("FS_TLS13_sig_algs", "").split() if PQ.search(s))
    certs = [value for key, value in found.items() if key.startswith(("cert_keySize", "cert_signatureAlgorithm"))]
    key_types = sorted({value.split()[0] for key, value in found.items() if key.startswith("cert_keySize") and value.split()})
    summary = [
        ["TLS 1.3", states["TLS1_3"]],
        ["Post-quantum key agreement (KEMs) offered", joined(kems)],
        ["Classical curves offered", joined(curves)],
        ["Post-quantum TLS 1.3 signature algorithms offered", joined(pq_sigs)],
        ["Post-quantum certificate", joined(sorted({c for c in certs if PQ.search(c)}))],
        ["Certificate key types", joined(key_types)],
    ]
    lines = [f"{name}: {states[name] or found.get(name, 'not reported')}" for name in PROTOCOLS]
    lines += [f"FS_KEMs: {' '.join(kems) or 'none'}", f"FS_ECDHE_curves: {' '.join(curves) or 'none'}"]
    lines += [f"TLS 1.3 post-quantum signature algorithms: {' '.join(pq_sigs) or 'none'}", f"Certificate key types: {' '.join(key_types) or 'none'}"]
    return summary, "\n".join(lines), short_version(f"testssl.sh {report.get('version', '')}")


def run_tls_server(recipe, work):
    """Runs testssl.sh for protocols, forward secrecy and server defaults."""
    options = ["--quiet", "--color", "0", "--protocols", "--fs", "--server-defaults"]
    for attempt in (1, 2):
        path = os.path.join(work, f"report-{attempt}.json")
        done = container(["-v", f"{work}:/out", TESTSSL, *options, "--jsonfile-pretty", f"/out/{os.path.basename(path)}", recipe["target"]], 900)
        if not os.path.exists(path):
            raise RuntimeError("testssl.sh wrote no report: " + (done.stderr or done.stdout)[-600:])
        with open(path) as handle:
            report = json.load(handle)
        try:
            summary, raw, tool = tls_server_result(report)
            break
        except RuntimeError:
            if attempt == 2:
                raise
    command = f"testssl.sh {' '.join(options)} {recipe['target']}"
    return summary, raw, command, tool, None


def clean_banner(software):
    software = re.sub(r"[_-]?(?<![0-9A-Za-z.])(?=[0-9a-f]*\d)[0-9a-f]{6,}(?![0-9A-Za-z.])", "", software or "")
    return re.sub(r"-\d{4,}$", "", software)


def ssh_server_result(report):
    report = dict(report)
    report.pop("additional_notes", None)
    banner = report.get("banner") or {}
    software = clean_banner(banner.get("software"))
    report["banner"] = {"protocol": banner.get("protocol"), "software": software}
    for name in ("kex", "key", "enc", "mac"):
        report[name] = sorted(report.get(name, []), key=lambda item: item["algorithm"])
    report["fingerprints"] = sorted(report.get("fingerprints", []), key=lambda item: (item["hostkey"], item["hash_alg"]))
    kex = [k["algorithm"] for k in report["kex"] if not k["algorithm"].startswith(("ext-info", "kex-strict"))]
    keys = sorted({k["algorithm"] for k in report["key"]})
    summary = [
        ["Post-quantum key exchange offered", joined([k for k in kex if PQ.search(k)])],
        ["Post-quantum host key types offered", joined([k for k in keys if PQ.search(k)])],
        ["Classical key exchange offered", joined([k for k in kex if not PQ.search(k)])],
        ["Host key algorithms", ", ".join(keys)],
    ]
    raw = f"banner: SSH-{banner.get('protocol', '2.0')}-{software}\nkex: {', '.join(kex)}\nkey: {', '.join(keys)}"
    return summary, raw, report


def run_ssh_server(recipe, work):
    """Runs ssh-audit and reads its JSON report."""
    host, port = recipe["target"].rsplit(":", 1)
    done = container([SSH_AUDIT, "--skip-rate-test", "-j", "-p", port, host], 300)
    try:
        report = json.loads(done.stdout)
    except ValueError:
        raise RuntimeError("ssh-audit gave no JSON: " + (done.stderr or done.stdout)[-600:])
    summary, raw, report = ssh_server_result(report)
    command = f"ssh-audit --skip-rate-test -j -p {port} {host}"
    return summary, raw, command, f"ssh-audit {short_version(SSH_AUDIT_VERSION)}", ("json", json.dumps(report, indent=1, sort_keys=True) + "\n")


def clean_dissection(text):
    lines = [re.sub(r"\(GREASE\) \(\w+\)", "(GREASE)", line) for line in text.splitlines() if not VOLATILE_LINE.match(line)]
    return "\n".join(lines) + "\n"


def run_tls_client(recipe, work):
    """Captures the client's first handshake message and dissects it with tshark."""
    subprocess.run([ENGINE, "pull", "-q", recipe["image"]], check=True, capture_output=True, timeout=600)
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
        ["Post-quantum key share sent", joined(hello["pq_key_shares"])],
        ["Post-quantum groups offered", joined(hello["pq_groups"])],
        ["All groups offered", ", ".join(hello["groups"])],
        ["Key shares sent", joined(hello["key_shares"])],
        ["Signature algorithms accepted", ", ".join(hello["signatures"])],
    ]
    wanted = re.compile(r"Version: TLS|Supported Group:|Key Share Entry: Group:|Signature Algorithm:|Supported Version:")
    raw = "\n".join(line.strip() for line in dissection.splitlines() if wanted.search(line))
    tool = short_version(re.sub(r"\s*\(Git.*|\s*\(Wireshark\)", "", version.strip())) or "tshark"
    return summary, raw, f"{recipe['image']}: {recipe['command']}", tool, ("txt", clean_dissection(dissection))


RUNNERS = {"tls-server": run_tls_server, "ssh-server": run_ssh_server, "tls-client": run_tls_client}


def run(path, out_dir):
    recipe = load_recipe(path)
    result = {"id": recipe["id"], "title": recipe.get("title", recipe["id"]), "kind": recipe["kind"], "target": recipe.get("target") or recipe.get("image")}
    os.makedirs(os.path.join(out_dir, "reports"), exist_ok=True)
    work = tempfile.mkdtemp(prefix="proof-")
    os.chmod(work, 0o777)
    try:
        summary, raw, command, tool, report = RUNNERS[recipe["kind"]](recipe, work)
        result.update(status="ok", summary=summary, raw=raw, command=command, tool=tool)
        if report:
            name = f"{recipe['id']}.{report[0]}"
            with open(os.path.join(out_dir, "reports", name), "w") as handle:
                handle.write(report[1])
            result["report"] = f"proofs/reports/{name}"
    except Exception as error:
        result.update(status="error", summary=[], command=recipe.get("command", recipe["kind"]), raw=f"{type(error).__name__}: {error}"[:2000])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    with open(os.path.join(out_dir, recipe["id"] + ".json"), "w") as handle:
        json.dump(result, handle, indent=1)
    print(recipe["id"], result["status"])


def merge(old, new, day):
    if old:
        old.pop("checked", None)
        old["changed"] = old.get("changed", day)[:10]
    if new["status"] != "ok" and old and old.get("status") == "ok":
        old.setdefault("failing_since", day)
        return old
    if old and old.get("status") == new["status"] == "error":
        return old
    same = old and old.get("status") == new["status"] and old.get("summary") == new["summary"]
    new["changed"] = old["changed"] if same else day
    return new


def index(results_dir, proofs_dir):
    index_path = os.path.join(proofs_dir, "index.json")
    reports_dir = os.path.join(proofs_dir, "reports")
    try:
        with open(index_path) as handle:
            merged = json.load(handle)
    except FileNotFoundError:
        merged = {}
    os.makedirs(reports_dir, exist_ok=True)
    day = today()
    for path in sorted(glob.glob(os.path.join(results_dir, "**", "*.json"), recursive=True)):
        if os.path.basename(os.path.dirname(path)) == "reports":
            continue
        with open(path) as handle:
            new = json.load(handle)
        merged[new["id"]] = entry = merge(merged.get(new["id"]), new, day)
        if entry is new and new.get("report"):
            source = os.path.join(os.path.dirname(path), "reports", os.path.basename(new["report"]))
            shutil.copyfile(source, os.path.join(reports_dir, os.path.basename(new["report"])))
    known = {os.path.splitext(os.path.basename(p))[0] for p in glob.glob(os.path.join(HERE, "..", "recipes", "*.yml"))}
    merged = {key: value for key, value in sorted(merged.items()) if key in known}
    for entry in merged.values():
        entry.pop("checked", None)
        entry["changed"] = entry.get("changed", day)[:10]
    used = {os.path.basename(e["report"]) for e in merged.values() if e.get("report")}
    for name in os.listdir(reports_dir):
        if name not in used:
            os.remove(os.path.join(reports_dir, name))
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
