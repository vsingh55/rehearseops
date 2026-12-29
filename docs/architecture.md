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
   - Before any baseline probe or canary command runs, parallel probes execute *inside* the clone testing external HTTP, external TCP, DNS (`:53`), the **source production machine's private IP**, and loopback (`127.0.0.1`).
   - If any forbidden target is unexpectedly reachable, `AirgapBreach` fires immediately — aborting before the canary command executes and tearing down the clone.

3. **Pool & Capacity Admission Guard (`guards.py`)**
   - Checks `Cluster.pool`, `Cluster.totals`, and alive `Worker` nodes (filtering `isinstance(m, virtax.Worker)` so ingress nodes are not miscounted) before allocating clone resources.
   - Refuses drills cleanly if any pool volume exceeds `pool_max_used_pct` or falls below `pool_min_free_bytes`.

4. **Agentless Probes & Before/After Upgrade Diff (`probes.py`, `diff_engine.py`)**
   - Uses `client.inside.exec` and `client.fs` directly — no SSH keys or custom agents baked into production images.
   - Compares baseline vs post-change filesystem SHA-256 hashes, listening TCP ports (`/proc/net/tcp` + `/proc/net/tcp6`), SQL schema/version query output, HTTP latency regression %, and probe regressions.

5. **Tamper-Evident Offline-Verifiable Proof Bundles (`proofs.py`)**
   - Serializes canonical sorted-key UTF-8 JSON (`bundle.json`), computes `proof_id = sha256(bundle.json)`, signs with Ed25519 (`bundle.sig`, private key `0600`), and generates `report.md` + `report.html`.
   - `rehearseops verify-proof <bundle> --pubkey <pub>` verifies integrity completely offline without Virtax access.

## Single-Host vs Multi-Host Caveat

- A `Point` on the **same server** protects against bad upgrades, broken schema migrations, accidental config edits, and logical database corruption.
- It does **not** protect against physical host failure, dead NVMe storage, or site loss. Always pair RehearseOps with immutable 3-2-1 offsite backups.

## Backend Adapter Seam

All Virtax calls live behind the `ClusterAdapter` protocol in `src/rehearseops/virtax_adapter.py` (with `FakeVirtaxAdapter` in `src/rehearseops/fake.py` for offline CI tests), keeping future adapters (e.g., Proxmox VE / PBS) clean and decoupled.
