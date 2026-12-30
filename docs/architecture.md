# RehearseOps Architecture

## System Flow

```mermaid
flowchart LR
    P["Production MicroVM\n(egress=True, live RAM + DB)"] -->|"1. machine.capture(wait=True)"| PT["Point\n(CoW RAM + Disks)"]
    G["Admission Guard\n(cluster.pool + totals + alive workers)"] -.->|"refuse if >= 85%"| PT
    PT -->|"2. disk.copy (boot + data disks)"| DC["Ephemeral CoW Disk Copies"]
    DC -->|"3. network.create + NetDevice(egress=False)"| CL["Air-Gapped Shadow Clone"]
    CL -->|"4. Parallel Empirical Air-Gap\n(ext HTTP, TCP, DNS, prod IP, loopback)"| AG{"Isolated?"}
    AG -->|"Breach → ABORT"| TD["Guaranteed Teardown\n(machine → disks → network)"]
    AG -->|"5/5 Verified"| PR["5. Baseline Probes\n(HTTP, SQL, fs SHA-256, /proc/net/tcp)"]
    PR -->|"verify mode"| TD
    PR -->|"canary mode"| CMD["6. Candidate Upgrade / Migration"]
    CMD --> POST["7. Post Probes + Diff Engine\n(fs, SQL, ports, HTTP Δ%)"]
    POST --> TD
    TD --> SG["8. Canonical JSON + SHA-256\n+ Ed25519 Signature"]
    SG --> DB["SQLite (WAL) + Content-Addressed\nProof Bundle (.json, .sig, .md, .html)"]
    DB --> UI["Local Dashboard\n(127.0.0.1:8787, zero JS, zero CDN)"]
```

## Five Hard Systems Properties

1. **Crash-Safe State Machine & Label-Scoped Orphan Reaper (`state_machine.py`, `reaper.py`)**
   - Every run writes checkpointed states into SQLite WAL (`INIT → ... → TEARING_DOWN → PROOF_SIGNED → DONE`).
   - Every ephemeral resource ID is persisted in `run_resources` *immediately* upon creation and tagged in Virtax with:
     - `rehearseops.managed=true`
     - `rehearseops.ephemeral=true`
     - `rehearseops.run=<run_id>`
     - `rehearseops.target=<target>`
   - `finally:` always removes resources in strict dependency order: **`machine → disks → network`**.
   - `rehearseops reap` refuses to touch any resource missing *both* `managed=true` and `ephemeral=true`, and skips actively locked PIDs. Production machines, disks, networks, and non-ephemeral Points are never touched.

2. **Empirical eBPF Air-Gap Proof (`airgap.py`)**
   - Every NIC on the source `Point` is re-bound onto a freshly created isolated Virtax `Network` with `egress=False`.
   - Before any baseline probe, canary command, or offsite decryption key upload runs, parallel probes execute *inside* the clone testing external HTTP, external TCP, DNS (`:53`), the **source production machine's private IP**, and loopback (`127.0.0.1`).
   - Uses `python3` when present, falling back to `nc`/`nslookup`, `bash` `/dev/tcp`, and `perl` `Socket` so stock images (e.g. `postgres:16-bookworm`) are empirically verified with zero `apt-get` or internet egress.
   - If any forbidden target is unexpectedly reachable, `AirgapBreach` fires immediately — aborting before the canary command or secret injection executes and tearing down the clone.

3. **Pool & Capacity Admission Guard (`guards.py`)**
   - Checks `Cluster.pool`, `Cluster.totals`, and alive `Worker` nodes (filtering `isinstance(m, virtax.Worker)` so ingress nodes are not miscounted) before allocating clone resources.
   - Refuses drills cleanly if any pool volume exceeds `pool_max_used_pct` or falls below `pool_min_free_bytes`.

4. **Agentless Probes & Before/After Upgrade Diff (`probes.py`, `diff_engine.py`)**
   - Uses `client.inside.exec` and `client.fs` directly — no SSH keys or custom agents baked into production images.
   - Compares baseline vs post-change filesystem SHA-256 hashes, listening TCP ports (`/proc/net/tcp` + `/proc/net/tcp6`), SQL schema/version query output, HTTP latency regression %, and probe regressions.

5. **Tamper-Evident Offline-Verifiable Proof Bundles (`proofs.py`)**
   - Serializes canonical sorted-key UTF-8 JSON (`bundle.json`), computes `proof_id = sha256(bundle.json)`, signs with Ed25519 (`bundle.sig`, private key `0600`), and generates `report.md` + `report.html`.
   - `rehearseops verify-proof <bundle> --pubkey <pub>` verifies integrity completely offline without Virtax access.

## Optional Fork-Safe Identity & Secret Isolation (`services/`, `secret_isolation.py`)

Uses **both** Virtax extension APIs to stop clones from inheriting or requesting production secrets:

1. **Host Service (`services/rehearseops-broker`):** Runs on workers at a link-local overlay IP (e.g., `169.254.170.2:80`) and calls Virtax's `Hosted.WhoIs(remoteIP)` RPC over `--worker=`. Machines carrying `rehearseops.ephemeral=true` or `rehearseops.managed=true` receive `403 EPHEMERAL_CLONE_DENIED` (sandbox mode `?mode=sandbox` returns mock tokens only); authorized prod machines receive short-lived HMAC-SHA256 leases.
2. **Guest Service (`services/rehearseops-scrub`):** Implements `virtax.init.Guest` (`Configure` + `Hook`) over its Unix socket and registers `hooks = ["after-start-from-point"]`. The instant Virtax boots a clone from a `Point`, `virtax-init` calls `Hook(HOOK_AFTER_START_FROM_POINT)`, wiping configured `scrub_paths` (e.g. `/run/rehearseops/lease.json`) and writing an atomic JSON receipt with the clone's new `machine_id`.
3. **Fail-closed check (`secret_isolation.py`):** Right after `airgap` passes (before probes or canary commands), RehearseOps queries `broker_url`, checks every `forbidden_paths` entry is absent, and validates `expect_scrub_receipt`. Any leak or missing scrub raises `SecretLeakError`, aborts immediately, destroys the clone, and records evidence in the signed bundle.

## Optional Offsite Cold-DR Mode (`offsite.py`)

When invoked with `rehearseops verify --source offsite`, RehearseOps skips `machine.capture` and instead:

1. Stages the backup artifact on the runner (`pg_dump_file`, `pg_dump_encrypted`, or `restic_repo` via `restic dump`) and checks its SHA-256 digest before allocating VM resources. The restore VM never receives cloud/S3 credentials.
2. Creates a boot disk from the configured base OCI image, boots a fresh empty microVM with `egress=False` from packet #1, and verifies 5/5 eBPF air-gap checks *before* uploading backup data or decryption material.
3. For `pg_dump_encrypted`, uploads ciphertext via `fs.write()`, writes the passphrase from `password_env` to a `0600` temp file inside the guest (never in process `argv`), decrypts with `openssl enc -d -aes-256-cbc -pbkdf2 -pass file:...`, runs `restore_cmd`, and shreds key/ciphertext/plaintext inside a shell `EXIT` trap.
4. Runs configured probes, records `Cold-DR vs Point-Clone RTO` against the latest passing `point` run, tears down cleanly, and signs the bundle with `source_mode: "offsite"` and `offsite_metadata`.

## Single-Host vs Multi-Host Caveat

- A `Point` on the **same server** protects against bad upgrades, broken schema migrations, accidental config edits, and logical database corruption.
- It does **not** protect against physical host failure, dead NVMe storage, or site loss. Always pair RehearseOps with immutable 3-2-1 offsite backups (and verify them via `--source offsite`).

## Backend Adapter Seam

All Virtax calls live behind the `ClusterAdapter` protocol in `src/rehearseops/virtax_adapter.py` (with `FakeVirtaxAdapter` in `src/rehearseops/fake.py` for offline CI tests), keeping future adapters (e.g., Proxmox VE / PBS) clean and decoupled.
