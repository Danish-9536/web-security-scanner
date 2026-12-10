"""Concurrent status checks for a list of URLs."""

import asyncio

from .audit import AuditError, _check_destination, _request, normalize_target


async def scan_urls(urls, max_concurrent_requests=5):
    if max_concurrent_requests < 1:
        raise ValueError("Concurrency must be positive.")
    semaphore = asyncio.Semaphore(max_concurrent_requests)

    async def check(value):
        async with semaphore:
            try:
                url = normalize_target(value)
                return {"url": value, "status": await asyncio.to_thread(_status, url)}
            except AuditError as exc:
                return {"url": value, "status": None, "error": str(exc)}

    return await asyncio.gather(*(check(url) for url in urls))


def _status(url):
    _check_destination(url)
    return _request(url, "GET", 10, 0)["status"]


def run_async_scan(urls, max_concurrent_requests=5):
    return asyncio.run(scan_urls(urls, max_concurrent_requests))
