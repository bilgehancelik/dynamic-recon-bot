"""
modules/active_scanner.py - Fallback Active TCP Port Scanner

This module performs highly concurrent asynchronous TCP connections to target IPs
to check for open ports. Used as a fallback when Shodan API is unavailable.
"""

import asyncio
from typing import Optional

# A list of common top ports to scan
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080, 8443
]


async def check_port(ip: str, port: int, timeout: float = 1.5) -> Optional[int]:
    """Attempts to connect to a specific port on the target IP."""
    try:
        # Use asyncio.wait_for to enforce timeout on the open_connection call
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), # It will attempt a three way handshake (syn, syn-ack, ack).
            timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return port
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return None
    except Exception:
        return None


async def scan_ip_active(
    ip: str,
    ports: list = TOP_PORTS,
    concurrency: int = 50,
    timeout: float = 1.5,
    semaphore: Optional[asyncio.Semaphore] = None
) -> dict:
    """Scans a single IP address for open ports from the provided list concurrently."""
    sem = semaphore or asyncio.Semaphore(concurrency)

    async def sem_check_port(port):
        async with sem:
            return await check_port(ip, port, timeout=timeout)

    tasks = [sem_check_port(p) for p in ports]
    results = await asyncio.gather(*tasks)

    open_ports = [port for port in results if port is not None]

    return {
        "ip": ip,
        "ports": sorted(open_ports),
        "services": [], # Fallback scanner does not perform service banner grabbing
        "vulns": [],    # Fallback scanner does not check CVEs
        "source": "active"
    }


async def run_active_scans(
    ips: set,
    ports: list = TOP_PORTS,
    concurrency: int = 200,
    timeout: float = 1.5
) -> dict:
    """Scans all (ip, port) pairs concurrently under a single global semaphore."""
    print(f"\n[*] Starting Fallback Active Port Scan on {len(ips)} IPs for Top {len(ports)} ports (concurrency: {concurrency})...")

    semaphore = asyncio.Semaphore(concurrency)
    ordered_ips = list(ips)
    targets = [(ip, port) for ip in ordered_ips for port in ports]

    async def sem_probe(ip: str, port: int):
        async with semaphore:
            return await check_port(ip, port, timeout=timeout)

    probe_results = await asyncio.gather(*(sem_probe(ip, port) for ip, port in targets))

    open_ports_by_ip = {ip: [] for ip in ordered_ips}
    for (ip, _), open_port in zip(targets, probe_results):
        if open_port is not None:
            open_ports_by_ip[ip].append(open_port)

    results = {
        ip: {
            "ip": ip,
            "ports": sorted(open_ports),
            "services": [],
            "vulns": [],
            "source": "active"
        }
        for ip, open_ports in open_ports_by_ip.items()
    }

    print("[+] Active bulk scan completed.")
    return results
