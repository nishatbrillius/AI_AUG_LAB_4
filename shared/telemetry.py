import time
from typing import Callable

from prometheus_client import Counter, Histogram

REQUESTS = Counter(
    "http_requests_total",
    "Total HTTP requests",
    ["service", "method", "path", "status"],
)

LATENCY = Histogram(
    "http_request_duration_seconds",
    "HTTP request latency (seconds)",
    ["service", "method", "path"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 8, 13),
)

SCAN_OPS = Counter(
    "infra_scan_total",
    "Total infrastructure scan operations",
    ["service", "file", "severity"],
)

DIAGNOSE_OPS = Counter(
    "infra_diagnose_total",
    "Total AI diagnosis operations",
    ["service", "file"],
)

FIX_OPS = Counter(
    "infra_fix_total",
    "Total AI fix generation operations",
    ["service", "file"],
)

VALIDATE_OPS = Counter(
    "infra_validate_total",
    "Total validation operations",
    ["service", "file", "result"],
)

CI_REVIEW_OPS = Counter(
    "infra_ci_review_total",
    "Total CI review operations",
    ["service", "result"],
)

BUGS_FOUND = Counter(
    "infra_bugs_found_total",
    "Total bugs found by scans",
    ["service", "severity"],
)

TOKEN_ESTIMATE = Counter(
    "infra_token_estimate_total",
    "Estimated token usage for AI operations",
    ["service", "direction"],
)


def prom_middleware(service_name: str):
    async def middleware(request, call_next: Callable):
        path = request.url.path
        method = request.method
        start = time.perf_counter()
        status = "500"
        try:
            response = await call_next(request)
            status = str(response.status_code)
            return response
        finally:
            dur = time.perf_counter() - start
            REQUESTS.labels(service=service_name, method=method, path=path, status=status).inc()
            LATENCY.labels(service=service_name, method=method, path=path).observe(dur)

    return middleware
