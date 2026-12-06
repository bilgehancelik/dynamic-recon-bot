"""
modules/resolver.py - Asynchronous DNS Resolution Module

This module performs true concurrent, asynchronous DNS lookups using dnspython's
async resolver without blocking the event loop or thread pool.
"""

import asyncio
import random
import string
from typing import Optional

import dns.asyncresolver
import dns.exception


def _create_resolver(timeout: float = 5.0, nameservers: Optional[list] = None) -> dns.asyncresolver.Resolver:
    """Creates a configured dnspython async resolver."""
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout
    if nameservers:
        resolver.nameservers = nameservers
    return resolver


async def resolve_subdomain(
    subdomain: str,
    semaphore: asyncio.Semaphore,
    silent: bool = False,
    timeout: float = 5.0,
    resolver: Optional[dns.asyncresolver.Resolver] = None
) -> tuple:
    """Resolves a single subdomain to its IPv4 (A) addresses asynchronously."""
    dns_resolver = resolver or _create_resolver(timeout=timeout)
    async with semaphore:
        try:
            answer = await dns_resolver.resolve(subdomain, "A")
            ips = {rdata.address for rdata in answer}
            return (subdomain, ips)
        except dns.exception.Timeout:
            if not silent:
                print(f"Error: DNS lookup timed out for domain: {subdomain}")
            return (subdomain, set())
        except dns.exception.DNSException:
            if not silent:
                print(f"Error: Could not resolve domain: {subdomain}")
            return (subdomain, set())


async def resolve_subdomains_concurrently(
    subdomains: list,
    max_concurrency: int = 100,
    timeout: float = 5.0,
    nameservers: Optional[list] = None
) -> dict:
    """Resolves a list of subdomains concurrently and returns {subdomain: {ips}}."""
    semaphore = asyncio.Semaphore(max_concurrency)
    resolver = _create_resolver(timeout=timeout, nameservers=nameservers)

    tasks = [
        resolve_subdomain(subdomain, semaphore, timeout=timeout, resolver=resolver)
        for subdomain in subdomains
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    resolved_map = {}
    for res in results:
        if isinstance(res, Exception):
            continue
        subdomain, ips = res
        if ips:
            resolved_map[subdomain] = ips

    return resolved_map


async def check_wildcard(
    domain: str,
    timeout: float = 5.0,
    nameservers: Optional[list] = None
) -> set:
    """
    Detects if the domain has a wildcard DNS record by resolving a random subdomain.
    Returns the set of wildcard IP addresses (empty if no wildcard is detected).
    """
    random_sub = ''.join(random.choices(string.ascii_lowercase + string.digits, k=12))
    test_domain = f"{random_sub}.{domain}"

    semaphore = asyncio.Semaphore(1)
    resolver = _create_resolver(timeout=timeout, nameservers=nameservers)
    _, ips = await resolve_subdomain(test_domain, semaphore, silent=True, timeout=timeout, resolver=resolver)

    return ips
