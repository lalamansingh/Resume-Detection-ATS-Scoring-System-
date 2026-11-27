"""Resume Guard REST API (FastAPI).

Run:  RG_API_KEYS=change-me uvicorn api.app:app --host 0.0.0.0 --port 8000

Endpoints
  GET  /health                 liveness (no auth)
  POST /v1/scan                multipart: resume                       -> security report
  POST /v1/analyze             multipart: resume, job_description | job_description_file
                                                                     -> security report + ATS score
  POST /v1/analyze-text        JSON {resume_text, job_description}    -> same, for plain text

Security controls
  * API key auth (X-API-Key header), constant-time comparison. Required unless
    RG_ALLOW_ANONYMOUS=1 (local development only). Enforced by a pure ASGI
    middleware BEFORE any request body is read, so unauthenticated clients
    cannot make the server parse/buffer multipart uploads.
  * Rate limits: per client IP for every /v1 request (RG_IP_RATE_LIMIT_PER_MIN,
    default 4x RG_RATE_LIMIT_PER_MIN), per IP for failed auth attempts
    (RG_AUTH_FAIL_LIMIT_PER_MIN, default 20), per API key (RG_RATE_LIMIT_PER_MIN,
    default 30); global concurrency limit (RG_MAX_CONCURRENT, default 4).
  * Request body size enforced while streaming at the ASGI layer (works for
    chunked requests without Content-Length), plus Content-Length pre-check;
    per-upload limit; extension + magic-byte validation.
  * No persistence, no temp files (multipart parts are kept in memory up to the
    request limit instead of spooling to disk); logs contain only ids, sizes,
    verdicts.
  * Errors never include stack traces, file contents or paths; validation
    errors do NOT echo the submitted input back (FastAPI's default does).
  * Security headers on every response, `Cache-Control: no-store`.
  * CORS closed by default (RG_CORS_ORIGINS to allow specific origins).
  * OpenAPI docs disabled unless RG_ENABLE_DOCS=1.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Optional

from fastapi import Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.datastructures import MutableHeaders
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.formparsers import MultiPartParser
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from resume_guard import __version__, analyze_resume, scan_resume
from resume_guard import config as rg_config
from resume_guard.errors import InputError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("resume_guard.api")


def _env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


API_KEYS = [k.strip() for k in os.environ.get("RG_API_KEYS", "").split(",") if k.strip()]
ALLOW_ANONYMOUS = _env_bool("RG_ALLOW_ANONYMOUS")
RATE_LIMIT_PER_MIN = int(os.environ.get("RG_RATE_LIMIT_PER_MIN", "30"))
IP_RATE_LIMIT_PER_MIN = int(os.environ.get("RG_IP_RATE_LIMIT_PER_MIN", str(RATE_LIMIT_PER_MIN * 4)))
AUTH_FAIL_LIMIT_PER_MIN = int(os.environ.get("RG_AUTH_FAIL_LIMIT_PER_MIN", "20"))
MAX_CONCURRENT = int(os.environ.get("RG_MAX_CONCURRENT", "4"))
TRUST_PROXY = _env_bool("RG_TRUST_PROXY")
ENABLE_DOCS = _env_bool("RG_ENABLE_DOCS")
CORS_ORIGINS = [o.strip() for o in os.environ.get("RG_CORS_ORIGINS", "").split(",") if o.strip()]

if not API_KEYS and not ALLOW_ANONYMOUS:
    logger.warning("No RG_API_KEYS configured and RG_ALLOW_ANONYMOUS is off: all /v1 requests will be rejected.")

# two files + form overhead
MAX_REQUEST_BYTES = rg_config.MAX_UPLOAD_BYTES * 2 + rg_config.MAX_JD_CHARS * 4 + 64 * 1024

# "No temp files": Starlette's MultiPartParser stores each file part in a
# SpooledTemporaryFile that rolls over to a real file on disk once it exceeds
# `spool_max_size` (1 MB by default in starlette 1.x). Raise it above the whole
# request limit so parts always stay in memory; the body-size guard in
# _GuardMiddleware guarantees no part can ever exceed MAX_REQUEST_BYTES.
# (Class attribute -> process-wide; this service is the only form consumer.)
MultiPartParser.spool_max_size = max(MultiPartParser.spool_max_size, MAX_REQUEST_BYTES + 1)

# Limits passed by FastAPI to `request.form(...)`: at most 2 files (resume +
# JD file), a handful of text fields, and non-file fields capped at the JD size.
FORM_LIMITS = {"max_files": 2, "max_fields": 8, "max_part_size": rg_config.MAX_JD_CHARS * 4 + 1024}

app = FastAPI(
    title="Resume Guard API",
    version=__version__,
    docs_url="/docs" if ENABLE_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if ENABLE_DOCS else None,
    form_limits=FORM_LIMITS,
)


# --------------------------------------------------------------------------- #
# Errors (never leak internals or user content)
# --------------------------------------------------------------------------- #

def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


@app.exception_handler(InputError)
async def input_error_handler(request: Request, exc: InputError):
    msg = exc.public_message
    status = 413 if "too large" in msg.lower() else (415 if "unsupported file type" in msg.lower() or "content is not" in msg.lower() else 400)
    return _error(status, "invalid_input", msg)


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    fields = sorted({".".join(str(p) for p in e.get("loc", []) if p != "body") or "body" for e in exc.errors()})
    return _error(422, "validation_error", "Invalid or missing fields: " + ", ".join(fields))


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(request: Request, exc: StarletteHTTPException):
    detail = exc.detail if isinstance(exc.detail, str) else "Request failed."
    return _error(exc.status_code, "http_error", detail)


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception):
    logger.error("unhandled error on %s: %s", request.url.path, type(exc).__name__)
    return _error(500, "internal_error", "The request could not be processed.")


# --------------------------------------------------------------------------- #
# Auth, rate limit, body-size guard (pure ASGI middleware), concurrency
# --------------------------------------------------------------------------- #

class _RateLimiter:
    def __init__(self, per_minute: int):
        self.per_minute = per_minute
        self.hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_gc = time.monotonic()

    def _window(self, key: str, now: float) -> Deque[float]:
        q = self.hits[key]
        while q and now - q[0] > 60:
            q.popleft()
        return q

    def _gc(self, now: float) -> None:
        if now - self._last_gc > 300:
            for k in [k for k, v in self.hits.items() if not v or now - v[-1] > 60]:
                del self.hits[k]
            self._last_gc = now

    def limited(self, key: str) -> bool:
        """True if `key` is over its budget (does not record a hit)."""
        return len(self._window(key, time.monotonic())) >= self.per_minute

    def record(self, key: str) -> None:
        now = time.monotonic()
        self._window(key, now).append(now)
        self._gc(now)

    def allow(self, key: str) -> bool:
        if self.limited(key):
            return False
        self.record(key)
        return True


rate_limiter = _RateLimiter(RATE_LIMIT_PER_MIN)               # per API key (or per IP when anonymous)
ip_limiter = _RateLimiter(IP_RATE_LIMIT_PER_MIN)              # every /v1 request, per IP
auth_fail_limiter = _RateLimiter(AUTH_FAIL_LIMIT_PER_MIN)     # failed auth attempts, per IP
_semaphore: Optional[asyncio.Semaphore] = None

_CLIENT_STATE_KEY = "rg_client"


def _scope_header(scope: Scope, name: bytes) -> Optional[str]:
    for k, v in scope.get("headers") or []:
        if k.lower() == name:
            return v.decode("latin-1")
    return None


def _scope_client_ip(scope: Scope) -> str:
    if TRUST_PROXY:
        xff = _scope_header(scope, b"x-forwarded-for") or ""
        if xff:
            return xff.split(",")[0].strip()
    client = scope.get("client")
    return client[0] if client else "unknown"


def _client_ip(request: Request) -> str:
    return _scope_client_ip(request.scope)


class _Reject(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message


def _reject_response(exc: _Reject) -> JSONResponse:
    resp = _error(exc.status, exc.code, exc.message)
    if exc.status == 401:
        resp.headers["WWW-Authenticate"] = "ApiKey"
    if exc.status == 429:
        resp.headers["Retry-After"] = "60"
    return resp


@app.exception_handler(_Reject)
async def reject_handler(request: Request, exc: _Reject):
    return _reject_response(exc)


def _authenticate(scope: Scope) -> str:
    """Rate-limit + authenticate a /v1 request from headers only (no body access).

    Returns the client identity or raises _Reject.
    """
    ip = _scope_client_ip(scope)
    # Per-IP limits apply to every request, authenticated or not, so key
    # brute forcing is throttled (checked before the key is even looked at).
    if auth_fail_limiter.limited(ip) or not ip_limiter.allow(ip):
        raise _Reject(429, "rate_limited", "Too many requests. Try again in a minute.")
    key = _scope_header(scope, b"x-api-key") or ""
    if API_KEYS:
        kb = key.encode()
        # evaluate every comparison (no short-circuit) to keep timing uniform
        ok = False
        for k in API_KEYS:
            ok |= hmac.compare_digest(kb, k.encode())
        if not key or not ok:
            auth_fail_limiter.record(ip)
            raise _Reject(401, "unauthorized", "Missing or invalid API key.")
        client = "key:" + hmac.new(b"rg", kb, "sha256").hexdigest()[:16]
    elif ALLOW_ANONYMOUS:
        client = "ip:" + ip
    else:
        raise _Reject(503, "not_configured", "API keys are not configured on this server.")
    if not rate_limiter.allow(client):
        raise _Reject(429, "rate_limited", "Too many requests. Try again in a minute.")
    return client


class _BodyTooLarge(Exception):
    pass


_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-resource-policy", b"same-origin"),
]


class _GuardMiddleware:
    """Pure ASGI middleware (so it can wrap `receive`).

    * adds security headers to every response;
    * rejects oversize requests by Content-Length up front;
    * for /v1/* authenticates and rate-limits from headers BEFORE any body is read;
    * counts streamed body bytes (chunked requests included) and aborts with
      413 once they exceed MAX_REQUEST_BYTES.
    """

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        started = False
        overflow = False

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                for k, v in _SECURITY_HEADERS:
                    headers[k.decode()] = v.decode()
                if not (ENABLE_DOCS and path in ("/docs", "/openapi.json")):
                    headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
                if _env_bool("RG_HSTS"):
                    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            await send(message)

        async def send_wrapper(message: Message) -> None:
            # once the body limit is hit, the app's own output (typically a
            # generic 400 "error parsing the body") is discarded
            if overflow:
                return
            await send_with_headers(message)

        async def respond(resp: JSONResponse) -> None:
            await resp(scope, receive, send_with_headers)

        cl = _scope_header(scope, b"content-length")
        if cl is not None:
            try:
                too_big = int(cl) > MAX_REQUEST_BYTES
            except ValueError:
                await respond(_error(400, "bad_request", "Invalid Content-Length header."))
                return
            if too_big:
                await respond(_error(413, "payload_too_large", "Request body is too large."))
                return

        if path.startswith("/v1/") or path == "/v1":
            try:
                client = _authenticate(scope)
            except _Reject as exc:
                await respond(_reject_response(exc))
                return
            scope.setdefault("state", {})[_CLIENT_STATE_KEY] = client

        limit = MAX_REQUEST_BYTES
        received = 0

        async def receive_wrapper() -> Message:
            nonlocal received, overflow
            if overflow:
                raise _BodyTooLarge()
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    overflow = True
                    raise _BodyTooLarge()
            return message

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except Exception:
            if not overflow:
                raise
        if overflow and not started:
            await respond(_error(413, "payload_too_large", "Request body is too large."))


async def require_client(request: Request) -> str:
    """Identity established by _GuardMiddleware (auth + rate limit already done)."""
    client = request.scope.get("state", {}).get(_CLIENT_STATE_KEY)
    if client is None:  # middleware not in the stack (should not happen) -> fail closed
        client = _authenticate(request.scope)
        request.scope.setdefault("state", {})[_CLIENT_STATE_KEY] = client
    return client


app.add_middleware(_GuardMiddleware)
# CORS is added after (= outside) the guard so preflight requests are answered
# without needing an API key.
if CORS_ORIGINS:
    app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_methods=["GET", "POST"],
                       allow_headers=["X-API-Key", "Content-Type"], allow_credentials=False, max_age=600)

async def _run_limited(fn, *args, **kwargs):
    global _semaphore
    if _semaphore is None:
        _semaphore = asyncio.Semaphore(MAX_CONCURRENT)
    try:
        await asyncio.wait_for(_semaphore.acquire(), timeout=15)
    except asyncio.TimeoutError:
        raise _Reject(503, "busy", "Server is busy. Try again shortly.")
    try:
        return await run_in_threadpool(fn, *args, **kwargs)
    finally:
        _semaphore.release()


async def _read_upload(upload: UploadFile, what: str) -> bytes:
    """Read at most MAX_UPLOAD_BYTES (+1 to detect overflow) without buffering more."""
    limit = rg_config.MAX_UPLOAD_BYTES
    chunks, size = [], 0
    while True:
        chunk = await upload.read(64 * 1024)
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            raise InputError(f"The {what} file is too large (limit {limit // (1024 * 1024)} MB).")
        chunks.append(chunk)
    await upload.close()
    return b"".join(chunks)


def _safe_name(name: Optional[str]) -> str:
    # only the extension matters; never use the client-supplied path
    base = os.path.basename((name or "").replace("\\", "/"))
    ext = os.path.splitext(base)[1].lower()[:6]
    return "upload" + ext


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #

@app.get("/health")
async def health():
    return {"status": "ok", "version": __version__}


@app.post("/v1/scan")
async def scan(resume: UploadFile = File(...), _client: str = Depends(require_client)):
    data = await _read_upload(resume, "resume")
    return await _run_limited(scan_resume, data, _safe_name(resume.filename))


@app.post("/v1/analyze")
async def analyze(
    resume: UploadFile = File(...),
    job_description: Optional[str] = Form(None, max_length=rg_config.MAX_JD_CHARS),
    job_description_file: Optional[UploadFile] = File(None),
    _client: str = Depends(require_client),
):
    data = await _read_upload(resume, "resume")
    jd_bytes, jd_name = None, None
    if not (job_description and job_description.strip()) and job_description_file is not None:
        jd_bytes = await _read_upload(job_description_file, "job description")
        jd_name = _safe_name(job_description_file.filename)
    return await _run_limited(analyze_resume, data, _safe_name(resume.filename),
                              job_description=job_description, jd_file_bytes=jd_bytes, jd_filename=jd_name)


class TextAnalyzeRequest(BaseModel):
    resume_text: str = Field(..., min_length=1, max_length=rg_config.MAX_TEXT_CHARS)
    job_description: str = Field(..., min_length=1, max_length=rg_config.MAX_JD_CHARS)


@app.post("/v1/analyze-text")
async def analyze_text(body: TextAnalyzeRequest, _client: str = Depends(require_client)):
    data = body.resume_text.encode("utf-8")
    if len(data) > rg_config.MAX_UPLOAD_BYTES:
        raise InputError("Resume text is too large.")
    return await _run_limited(analyze_resume, data, "resume.txt", job_description=body.job_description)
