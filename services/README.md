# RehearseOps Virtax Extension Services (`T1-B`)

Two minimal static Go binaries (`CGO_ENABLED=0`, single dependency `golang.org/x/net`, zero `protoc` required) implementing both Virtax extension APIs:

| Service | Virtax Type | Contract | What It Does |
| :--- | :--- | :--- | :--- |
| `rehearseops-broker` | `[[cluster.host_services]]` | Calls `/virtax.cluster.Hosted/WhoIs` over `--worker=` | Issues short-lived HMAC-SHA256 `prod` leases to authorized machines (`200 OK`); denies `rehearseops.ephemeral=true` / `rehearseops.managed=true` clones with `403 EPHEMERAL_CLONE_DENIED` (optional `?mode=sandbox` returns mock tokens). |
| `rehearseops-scrub` | `[[cluster.guest_services]]` | Serves `/virtax.init.Guest/Configure` & `/Hook` on Unix socket | On `HOOK_AFTER_START_FROM_POINT`, immediately deletes inherited parent lease files (`scrub_paths`) and writes an atomic receipt JSON (`receipt_path`). |

## Build & Test

```bash
cd services
go test -v ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o build/rehearseops-broker ./cmd/rehearseops-broker
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o build/rehearseops-scrub ./cmd/rehearseops-scrub
```

## Cluster Configuration (`cluster.toml`)

```toml
[[cluster.host_services]]
name = "rehearseops-broker"
at = "169.254.170.2"
image = "127.0.0.1:5000/rehearseops-broker:latest"

[[cluster.guest_services]]
name = "rehearseops-scrub"
image = "127.0.0.1:5000/rehearseops-scrub:latest"
command = ["/rehearseops-scrub"]
hooks = ["after-start-from-point"]
```

For production, pass `BROKER_SIGNING_KEY` via a Virtax secret store reference (`{ store = "sto_…", name = "broker-key" }`); if omitted, the broker generates a random in-memory CSPRNG key on startup.

For local testing without an external registry, build `Containerfile.broker` and `Containerfile.scrub` into OCI layouts with `podman` + `skopeo` and serve them on `127.0.0.1:5000` with `local_registry.py`.
