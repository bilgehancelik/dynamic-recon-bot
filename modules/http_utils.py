"""
modules/http_utils.py - Shared HTTP Retry Utility

Retries transient HTTP failures (429, 5xx, transport errors) with exponential backoff.
"""

import asyncio
import httpx

RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})


async def get_with_retry(
    client: httpx.AsyncClient,
    url: str,
    attempts: int = 3,
    backoff: float = 1.0,
    **kwargs
) -> httpx.Response:
    """Performs an async GET request with exponential backoff on transient errors."""
    for attempt in range(1, attempts + 1):
        is_last_attempt = attempt == attempts
        try:
            response = await client.get(url, **kwargs)
        except httpx.TransportError:
            if is_last_attempt:
                raise
        else:
            if is_last_attempt or response.status_code not in RETRYABLE_STATUS_CODES:
                return response
        await asyncio.sleep(backoff * (2 ** (attempt - 1)))
    raise AssertionError("unreachable")
