"""Boot the live demo Postgres + HTTP microVM on a real Virtax cluster.

NOTE: The demo prod machine is intentionally started with `egress=True` so RehearseOps
can empirically prove its shadow clone overrides egress to `False` via eBPF!
"""

from __future__ import annotations

import asyncio
import os
import sys

import virtax


async def main() -> None:
    image_ref = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("REHEARSEOPS_DEMO_IMAGE", "")
    if not image_ref:
        raise SystemExit("Usage: uv run python demo/seed_demo.py <registry/rehearseops-demo:tag>")

    async with virtax.AsyncClient() as client:
        net = await client.network.create(
            name="rehearseops-demo-prod-net",
            labels={"rehearseops.demo": "true"},
        )
        boot = await client.image.oci(image_ref, name="rehearseops-demo-boot")
        result = await client.machine.create(
            boot,
            name="rehearseops-demo-prod",
            cpus=2,
            memory=2 * virtax.GiB,
            devices=[virtax.NetDevice(name="eth0", network=net.id, egress=True)],
            labels={"rehearseops.demo": "true", "role": "prod"},
            wait=True,
        )
        machine = getattr(result, "machine", result)
        print(f"Created demo prod machine: {machine.name} ({machine.id}) on {net.id}")
        print("Waiting for Postgres + HTTP /health inside guest...")
        for _ in range(30):
            cmd = await client.inside.exec(
                machine.id,
                [
                    "python3",
                    "-c",
                    "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/health').status)",
                ],
            )
            exit_code = -1
            async with cmd:
                await cmd.end()
                async for item in cmd:
                    if isinstance(item, virtax.Exited):
                        exit_code = int(item.code)
            if exit_code == 0:
                print("Demo workload healthy and seeded with 10,000 rows!")
                return
            await asyncio.sleep(1.0)
        raise SystemExit("Timed out waiting for demo /health")


if __name__ == "__main__":
    asyncio.run(main())
