# Policy Configuration Reference (`rehearseops.yaml`)

RehearseOps validates every policy file strictly with Pydantic v2 (`rehearseops config-validate -c rehearseops.yaml`).

## Top-Level Structure

```yaml
db_path: data/rehearseops.db

cluster:
  api_env: VIRTAX_API
  key_env: VIRTAX_API_KEY
  pool_max_used_pct: 85.0
  pool_min_free_bytes: 2147483648
  min_worker_memory_headroom_bytes: 0
  max_concurrent_drills: 1
  label_prefix: rehearseops

signing:
  key_path: data/keys/rehearseops.key
  public_key_path: data/keys/rehearseops.pub
  proofs_dir: proofs

notifications:
  discord_webhook_env: DISCORD_WEBHOOK_URL
  webhook_url_env: null
  notify_on_pass: false
  notify_on_fail: true

targets:
  - name: demo-pg
    machine: rehearseops-demo-prod   # friendly name or mch_... ID
    kind: postgres                   # postgres | http | custom
    retention:
      keep_last: 5
      keep_daily: 7
      keep_weekly: 4
      protect_tags: [pinned, pre-release]
    airgap:
      verify_enabled: true
      probe_urls: ["http://1.1.1.1/"]
      forbidden_tcp: ["1.1.1.1:443"]
      dns_server: "1.1.1.1"
      dns_name: "example.com"
      check_source_machine_ip: true
      check_loopback: true
      timeout_s: 2.0
    probes: []
    canary:
      watch_paths: ["/app"]
      watch_ports: true
      sql_schema_check: "SELECT version FROM schema_version WHERE id = 1;"
      sql_user: demo
      sql_database: demo
      http_latency_probe_name: "api-items"
      http_regression_max_pct: 50.0
      command_timeout_s: 120.0
    # Optional fork-safe secret isolation (HostService + GuestService; see services/README.md)
    secret_isolation:
      verify_enabled: true
      broker_url: "http://169.254.170.2/lease"
      expect_denied_status: 403
      expect_denied_error: "EPHEMERAL_CLONE_DENIED"
      forbidden_paths: ["/run/rehearseops/lease.json"]
      expect_scrub_receipt: "/run/rehearseops/scrub-receipt.json"
      timeout_s: 5.0
    # Optional cold-DR section used only with `rehearseops verify --source offsite`
    offsite:
      kind: pg_dump_encrypted        # pg_dump_file | pg_dump_encrypted | restic_repo
      image: "docker.io/library/postgres:16-bookworm"
      cpus: 2
      memory_mib: 2048
      backup_path: data/demo-backup.enc
      expected_sha256: null          # optional 64-hex pin verified before VM boot
      password_env: REHEARSEOPS_BACKUP_PASSWORD
      remote_backup_path: /tmp/demo-backup.enc
      bootstrap_files:
        /app/offsite_restore.sh: demo/offsite_restore.sh
      restore_cmd: ["/app/offsite_restore.sh"]
      restore_timeout_s: 180.0
```

### `offsite` Source Kinds

| `kind` | Required Fields | Notes |
| :--- | :--- | :--- |
| `pg_dump_file` | `backup_path`, `restore_cmd` | Plain local SQL dump uploaded into fresh `egress=False` VM |
| `pg_dump_encrypted` | `backup_path`, `password_env`, `restore_cmd` | AES-256-CBC/PBKDF2 ciphertext decrypted in-guest via `0600` temp file (`EXIT`-trapped cleanup) |
| `restic_repo` | `restic_repo`, `restic_dump_path`, `password_env`, `restore_cmd` | Runner executes `restic snapshots`/`restic dump` (restore VM never holds repo credentials) |

See [`demo/rehearseops.demo.yaml`](../demo/rehearseops.demo.yaml) and [`demo/rehearseops.offsite.yaml`](../demo/rehearseops.offsite.yaml) for full working policies.

| `kind` | Key Fields | How It Runs |
| :--- | :--- | :--- |
| `exec` | `command[]`, `expected_exit_code`, `stdout_contains`, `stdout_regex`, `timeout_s` | `client.inside.exec` |
| `http` | `url`, `expected_status`, `body_contains`, `timeout_s` | Python `urllib` inside clone (no exposed ports needed) |
| `postgres_query` | `sql`, `dsn` \| (`user` + `database`), `expected_value`, `min_int_value`, `timeout_s` | `psql -t -A -v ON_ERROR_STOP=1` inside clone |
| `fs_exists` | `path` | Agentless `client.fs.read` |
| `fs_sha256` | `path`, `expected_sha256` | Agentless `client.fs.read` + SHA-256 comparison |
| `port_listening` | `port`, `timeout_s` | Parses `/proc/net/tcp` + `/proc/net/tcp6` (works without `ss`/`netstat`) |

See [`demo/rehearseops.demo.yaml`](../demo/rehearseops.demo.yaml) for a full working policy.
