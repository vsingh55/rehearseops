"""Boot the live demo Postgres 16 + HTTP API microVM on a real Virtax cluster.

Supports two modes:
  1. Default (zero registry push needed!): boots stock `docker.io/library/postgres:16-bookworm`,
     uploads `demo/app/*` via Virtax's `fs.write()` API, installs `python3`, seeds 10,000 rows,
     and launches the HTTP API inside the microVM.
  2. Custom image (`--image <ref>`): boots a prebuilt `demo/app/Dockerfile` image.

NOTE: The demo prod machine is intentionally started with `egress=True` so RehearseOps can
empirically prove its shadow clone overrides egress to `False` via eBPF!
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

import virtax

DEMO_APP_DIR = Path(__file__).parent / "app"


async def _exec(client: virtax.AsyncClient, mch_id: str, cmd: list[str]) -> tuple[int, str, str]:
    handle = await client.inside.exec(mch_id, cmd)
    out = bytearray()
    err = bytearray()
    code = -1
    async with handle:
        await handle.end()
        async for ev in handle:
            if isinstance(ev, virtax.Output):
                out.extend(ev.bytes)
            elif isinstance(ev, virtax.Errors):
                err.extend(ev.bytes)
            elif isinstance(ev, virtax.Exited):
                code = int(ev.code)
    return code, out.decode("utf-8", errors="replace"), err.decode("utf-8", errors="replace")


async def _wait_for_health(client: virtax.AsyncClient, mch_id: str) -> None:
    for _ in range(60):
        code, _, _ = await _exec(
            client,
            mch_id,
            [
                "python3",
                "-c",
                (
                    "import urllib.request; "
                    "r=urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2); "
                    "assert r.status == 200"
                ),
            ],
        )
        if code == 0:
            return
        await asyncio.sleep(1.0)
    raise SystemExit("Timed out waiting for demo /health")


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="", help="Optional prebuilt OCI image ref")
    parser.add_argument("--name", default="rehearseops-demo-prod")
    args = parser.parse_args()

    async with virtax.AsyncClient() as client:
        net = await client.network.create(
            name="rehearseops-demo-prod-net",
            labels={"rehearseops.demo": "true"},
        )
        if args.image:
            boot = await client.image.oci(args.image, name="rehearseops-demo-boot")
            result = await client.machine.create(
                boot,
                name=args.name,
                cpus=2,
                memory=2 * virtax.GiB,
                devices=[virtax.NetDevice(name="eth0", network=net.id, egress=True)],
                labels={"rehearseops.demo": "true", "role": "prod"},
                wait=True,
            )
            machine = getattr(result, "machine", result)
            print(f"Created demo prod machine: {machine.name} ({machine.id}) on {net.id}")
            await _wait_for_health(client, machine.id)
            print("Demo workload healthy and seeded with 10,000 rows!")
            return

        # Default zero-registry mode: stock postgres:16-bookworm + fs.write
        boot = await client.image.oci(
            "docker.io/library/postgres:16-bookworm",
            name="rehearseops-demo-pg-boot",
        )
        result = await client.machine.create(
            boot,
            name=args.name,
            cpus=2,
            memory=2 * virtax.GiB,
            command=["sh", "-c", "sleep infinity"],
            devices=[virtax.NetDevice(name="eth0", network=net.id, egress=True)],
            labels={"rehearseops.demo": "true", "role": "prod"},
            wait=True,
        )
        machine = getattr(result, "machine", result)
        print(f"Created demo prod machine: {machine.name} ({machine.id}) on {net.id}")

        print("Installing python3 inside guest...")
        code, out, err = await _exec(
            client,
            machine.id,
            [
                "sh",
                "-c",
                "apt-get update -qq && DEBIAN_FRONTEND=noninteractive "
                "apt-get install -y -qq --no-install-recommends python3 >/dev/null",
            ],
        )
        if code != 0:
            raise SystemExit(f"python3 install failed ({code}): {out}\n{err}")

        print("Uploading demo app & SQL migrations via Virtax fs.write()...")
        await client.fs.mkdir(machine.id, "/app")
        for filename in (
            "app.py",
            "entrypoint.sh",
            "init.sql",
            "migrate_v2_good.sql",
            "migrate_v2_bad.sql",
        ):
            payload = (DEMO_APP_DIR / filename).read_bytes()
            mode = 0o755 if filename.endswith(".sh") else 0o644
            await client.fs.write(machine.id, f"/app/{filename}", payload, mode=mode)

        await client.fs.write(
            machine.id,
            "/etc/rehearseops-marker",
            b"rehearseops-demo-marker-v1\n",
            mode=0o644,
        )

        print("Starting PostgreSQL 16 + seeding 10,000 rows + launching HTTP API...")
        start_cmd = "setsid /app/entrypoint.sh </dev/null >/tmp/demo-api.log 2>&1 &"
        code, out, err = await _exec(client, machine.id, ["sh", "-c", start_cmd])
        if code != 0:
            raise SystemExit(f"Failed to launch entrypoint ({code}): {out}\n{err}")

        await _wait_for_health(client, machine.id)
        print("Demo workload healthy and seeded with 10,000 rows!")


if __name__ == "__main__":
    asyncio.run(main())
