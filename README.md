# pqc-data

Generated proofs for [PQC Directory](https://github.com/captn3m0/pqc-tracking).
A proof is a recorded observation of what a server or client does on the wire.

## Layout

- `recipes/` has one small file per proof.
- `runner/` has the scripts that run the tools. Python standard library only.
- `proofs/reports/` holds the full report from each tool.
- `proofs/index.json` is the output the site reads. Do not edit it by hand.

## Recipe kinds

| Kind | Fields | What it records |
|---|---|---|
| `tls-server` | `target: host:port` | A [testssl.sh](https://testssl.sh/) report: protocols, key agreement groups and certificates. |
| `ssh-server` | `target: host:port` | An [ssh-audit](https://github.com/jtesta/ssh-audit) report: key exchange and host key algorithms. |
| `tls-client` | `image`, `command` | A Wireshark (`tshark`) dissection of the first handshake message a client in a container image sends. |
| `manual` | `target` | A capture made by hand for a client that cannot run in a container, such as a hosted service's outbound connections. Not refreshed by the schedule. |

For `tls-client`, the command must make one TLS connection to
`https://capture:8443/`. The capture endpoint records the ClientHello
and closes the connection, so the client will report an error.

The full report from each tool is kept in `proofs/reports/`. The index
holds a short summary taken from it, the tool name and the command.

## Running locally

```
uv run python runner/proof.py run recipes/github-ssh.yml results
PROOF_CONTAINER=podman uv run python runner/proof.py run recipes/curl-latest.yml results
uv run python runner/proof.py index results proofs
```

## Schedule

`.github/workflows/proofs.yml` runs every recipe daily as a matrix,
and on demand. A `repository_dispatch` event of type `release` also
starts a run, for wiring up release notifications.

A recipe that fails keeps its last good result. When a result changes,
the workflow calls the site's build hook, if `NETLIFY_BUILD_HOOK` is set
as a repository secret.

## Adding a proof

Add a file to `recipes/` named `<id>.yml` and open a pull request. Only
public endpoints and public images are accepted.
