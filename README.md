# pqc-data

Generated proofs for [PQC Directory](https://github.com/captn3m0/pqc-tracking).
A proof is a recorded observation of what a server or client does on the wire.

## Layout

- `recipes/` has one small file per proof.
- `runner/` has the scripts that run them. Python standard library only.
- `proofs/index.json` is the output the site reads. Do not edit it by hand.

## Recipe kinds

| Kind | Fields | What it records |
|---|---|---|
| `tls-server` | `target: host:port` | Which key agreement groups the server accepts and prefers, and its certificate chain algorithms. |
| `ssh-server` | `target: host:port` | The key exchange and host key algorithms the server offers. |
| `tls-client` | `image`, `command` | The groups and signature algorithms a client in a container image offers. |

For `tls-client`, the command must make one TLS connection to
`https://capture:8443/`. The capture endpoint records the ClientHello
and closes the connection, so the client will report an error.

A `tls-server` proof makes seven short connections per run. It sends no
key share, so the server names the group it would choose and the
handshake stops there.

## Running locally

```
uv run python runner/proof.py run recipes/github-ssh.yml results
PROOF_CONTAINER=podman uv run python runner/proof.py run recipes/curl-latest.yml results
uv run python runner/proof.py index results proofs/index.json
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
