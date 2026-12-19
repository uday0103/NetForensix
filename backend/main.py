from collections import Counter, defaultdict
from datetime import datetime, timezone
from io import BytesIO
from typing import Any
from urllib.parse import unquote, urlparse
import os
import hashlib
import json
import urllib.error
import urllib.request

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from scapy.all import DNS, DNSQR, IP, IPv6, TCP, UDP, Raw, rdpcap
from backend.detection_rules import detect_dns_tunneling, detect_horizontal_sweeps

app = FastAPI(title="NetForensix Analysis API", version="0.6.0", docs_url=None, redoc_url=None, openapi_url=None)
allowed_origins = [origin.strip() for origin in os.getenv("ALLOWED_ORIGINS", "https://net-forensix.vercel.app").split(",") if origin.strip()]
for origin in allowed_origins:
    parsed_origin = urlparse(origin)
    if parsed_origin.scheme != "https" or not parsed_origin.netloc or parsed_origin.path not in ("", "/") or parsed_origin.query or parsed_origin.fragment or parsed_origin.username or parsed_origin.password or parsed_origin.netloc == "*":
        raise RuntimeError("ALLOWED_ORIGINS must contain exact HTTPS origins only; wildcard and path entries are not permitted.")
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    return response


app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "X-Upload-Filename"],
)
MAX_BYTES = 50 * 1024 * 1024
ANALYZE_RATE_LIMIT = int(os.getenv('ANALYZE_RATE_LIMIT', '12'))
ANALYZE_RATE_WINDOW = int(os.getenv('ANALYZE_RATE_WINDOW', '60'))
if not 1 <= ANALYZE_RATE_LIMIT <= 100 or not 1 <= ANALYZE_RATE_WINDOW <= 3600:
    raise RuntimeError("Invalid analysis rate limit configuration")


SUPABASE_URL = os.getenv('SUPABASE_URL') or os.getenv('VITE_SUPABASE_URL', '')
SUPABASE_KEY = os.getenv('SUPABASE_PUBLISHABLE_KEY') or os.getenv('VITE_SUPABASE_PUBLISHABLE_KEY', '')


def validate_supabase_configuration() -> None:
    parsed = urlparse(SUPABASE_URL)
    if parsed.scheme != 'https' or not parsed.netloc or parsed.username or parsed.password:
        raise HTTPException(503, 'Authentication verification is not securely configured on the API.')
    if not SUPABASE_KEY:
        raise HTTPException(503, 'Authentication verification is not configured on the API.')


def enforce_analysis_rate_limit(client_ip: str, access_token: str) -> None:
    """Atomic, shared per-user/IP rate limit stored in Supabase."""
    client_key = hashlib.sha256((client_ip or "unknown").encode("utf-8")).hexdigest()
    payload = json.dumps({
        "p_client_key": client_key,
        "p_limit": ANALYZE_RATE_LIMIT,
        "p_window_seconds": ANALYZE_RATE_WINDOW,
    }).encode("utf-8")
    rpc_request = urllib.request.Request(
        SUPABASE_URL.rstrip("/") + "/rest/v1/rpc/consume_analysis_rate_limit",
        data=payload,
        headers={
            "apikey": SUPABASE_KEY,
            "Authorization": "Bearer " + access_token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(rpc_request, timeout=8) as response:
            allowed = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise HTTPException(401, "Supabase session is invalid or expired.")
        raise HTTPException(503, "Rate-limit service is temporarily unavailable.")
    except (urllib.error.URLError, TimeoutError, ValueError, UnicodeDecodeError):
        raise HTTPException(503, "Rate-limit service is temporarily unavailable.")
    if allowed is not True:
        if allowed is False:
            raise HTTPException(429, "Analysis rate limit reached. Wait before retrying.")
        raise HTTPException(503, "Rate-limit service returned an invalid response.")


def require_role(user: dict[str, Any], allowed_roles: set[str]) -> str:
    """Read roles only from Supabase app_metadata, which users cannot edit themselves."""
    app_metadata = user.get("app_metadata") or {}
    role = app_metadata.get("role", "analyst") if isinstance(app_metadata, dict) else "analyst"
    if not isinstance(role, str) or role not in allowed_roles:
        raise HTTPException(403, "Your account does not have permission to perform this action.")
    return role


def require_authenticated_user(request: Request) -> dict[str, Any]:
    authorization = request.headers.get('authorization', '')
    if not authorization.lower().startswith('bearer '):
        raise HTTPException(401, 'A valid Supabase access token is required.')
    validate_supabase_configuration()
    token = authorization.split(' ', 1)[1].strip()
    if not token or len(token) > 8192:
        raise HTTPException(401, 'Supabase session is invalid or expired.')
    auth_request = urllib.request.Request(
        SUPABASE_URL.rstrip('/') + '/auth/v1/user',
        headers={'apikey': SUPABASE_KEY, 'Authorization': 'Bearer ' + token},
        method='GET'
    )
    try:
        with urllib.request.urlopen(auth_request, timeout=8) as response:
            import json
            user = json.loads(response.read().decode('utf-8'))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise HTTPException(401, 'Supabase session is invalid or expired.')
        raise HTTPException(503, 'Authentication provider is temporarily unavailable.')
    except (urllib.error.URLError, TimeoutError):
        raise HTTPException(503, 'Authentication provider is temporarily unavailable.')
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(503, 'Authentication provider returned an invalid response.')
    if not isinstance(user, dict) or not user.get('id'):
        raise HTTPException(401, 'Supabase session is invalid or expired.')
    return user

@app.get("/api/health", include_in_schema=False)
@app.get("/health")
def health():
    return {"status": "ok", "service": "netforensix-analysis", "version": app.version}

@app.post("/api/analyze", include_in_schema=False)
@app.post("/analyze")
async def analyze_pcap(request: Request) -> dict[str, Any]:
    user = require_authenticated_user(request)
    require_role(user, {"analyst", "admin"})
    client_host = request.client.host if request.client else 'unknown'
    access_token = request.headers.get('authorization', '').split(' ', 1)[1].strip()
    enforce_analysis_rate_limit(client_host, access_token)

    # Accept the PCAP as the raw request body. This avoids Starlette's optional
    # multipart parser dependency while retaining bounded, streaming reads.
    filename_header = request.headers.get("x-upload-filename", "")
    filename = unquote(filename_header).strip()
    if not filename.lower().endswith((".pcap", ".pcapng")):
        raise HTTPException(400, "Only .pcap and .pcapng files are supported.")

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_BYTES:
                raise HTTPException(413, "Capture exceeds the 50 MB analysis limit.")
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length header.")

    upload = bytearray()
    async for chunk in request.stream():
        upload.extend(chunk)
        if len(upload) > MAX_BYTES:
            raise HTTPException(413, "Capture exceeds the 50 MB analysis limit.")
    content = bytes(upload)
    if not content:
        raise HTTPException(400, "The uploaded capture is empty.")
    try:
        packets = rdpcap(BytesIO(content))
    except Exception:
        raise HTTPException(422, "Unable to parse this capture. Check that it is a valid PCAP/PCAPNG file.")

    protocols = Counter()
    src_ips = Counter()
    dst_ips = Counter()
    conversations = Counter()
    dns_queries = Counter()
    syn_targets = defaultdict(set)
    syn_hosts_by_source_port = defaultdict(set)
    http_requests = []
    timestamps = []
    for packet in packets:
        if hasattr(packet, "time"):
            try: timestamps.append(float(packet.time))
            except (TypeError, ValueError): pass
        if IP in packet:
            src, dst = packet[IP].src, packet[IP].dst
        elif IPv6 in packet:
            src, dst = packet[IPv6].src, packet[IPv6].dst
        else:
            src = dst = None
        if src: src_ips[src] += 1
        if dst: dst_ips[dst] += 1
        if TCP in packet:
            protocols["TCP"] += 1
            tcp = packet[TCP]
            if src and dst:
                conversations[f"{src}:{tcp.sport} → {dst}:{tcp.dport}"] += 1
            if src and dst and int(tcp.flags) & 0x02 and not (int(tcp.flags) & 0x10):
                syn_targets[src].add(f"{dst}:{tcp.dport}")
                syn_hosts_by_source_port[(src, tcp.dport)].add(dst)
            if Raw in packet and (tcp.dport in (80, 8080, 8000) or tcp.sport in (80, 8080, 8000)):
                try:
                    payload = bytes(packet[Raw].load).decode("utf-8", "replace")
                    first = payload.splitlines()[0][:300] if payload else ""
                    if first.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
                        http_requests.append({"source_ip": src, "destination_ip": dst, "request": first})
                except Exception: pass
        elif UDP in packet:
            protocols["UDP"] += 1
            udp = packet[UDP]
            if udp.sport == 53 or udp.dport == 53:
                protocols["DNS"] += 1
        elif packet.haslayer("ICMP") or packet.haslayer("ICMPv6"):
            protocols["ICMP"] += 1
        else:
            protocols["OTHER"] += 1
        if DNS in packet and packet[DNS].qd and DNSQR in packet:
            try:
                qname = packet[DNSQR].qname.decode("utf-8", "replace").rstrip(".")
                if qname: dns_queries[qname] += 1
            except Exception: pass

    findings = []
    for source, targets in syn_targets.items():
        if len(targets) >= 5:
            findings.append({
                "rule_id": "NET-PORT-SWEEP-001",
                "severity": "high",
                "title": "Possible TCP port sweep",
                "description": f"{source} sent initial TCP SYN packets to {len(targets)} distinct destination ports.",
                "source_ip": source,
                "evidence": {"distinct_targets": sorted(targets), "target_count": len(targets)},
                "confidence": 0.85,
                "destination_ip": sorted(targets)[0].split(":")[0],
                "mitre_tactic": "Discovery",
                "mitre_technique": "T1046",
            })
    findings.extend(detect_horizontal_sweeps(syn_hosts_by_source_port))

    if len(dns_queries) >= 20:
        findings.append({
            "rule_id": "NET-DNS-VOLUME-001",
            "severity": "medium",
            "title": "High DNS query diversity",
            "description": f"Capture contains {len(dns_queries)} distinct DNS query names.",
            "evidence": {"distinct_query_count": len(dns_queries)},
            "confidence": 0.6,
            "mitre_tactic": "Command and Control",
            "mitre_technique": "T1071.004",
        })

    # Heuristic indicator for unusually long DNS labels; validate against the environment baseline.
    long_dns_names = [name for name in dns_queries if any(len(label) >= 45 for label in name.split("."))]
    if len(long_dns_names) >= 5:
        findings.append({
            "rule_id": "NET-DNS-LONG-LABEL-001",
            "severity": "medium",
            "title": "Unusually long DNS labels observed",
            "description": f"{len(long_dns_names)} distinct DNS names contain labels of 45 or more characters; this can occur in tunneling, tracking, or legitimate applications.",
            "evidence": {"matching_names": long_dns_names[:20], "matching_name_count": len(long_dns_names)},
            "confidence": 0.55,
            "mitre_tactic": "Command and Control",
            "mitre_technique": "T1071.004",
        })

    findings.extend(detect_dns_tunneling(dns_queries))

    # HTTP request metadata is not proof of exploitation; flag sensitive administrative paths for review.
    sensitive_http = [item for item in http_requests if any(path in item["request"].lower() for path in ("/admin", "/wp-admin", "/.env", "/phpmyadmin", "../"))]
    if sensitive_http:
        findings.append({
            "rule_id": "NET-HTTP-SENSITIVE-PATH-001",
            "severity": "low",
            "title": "Sensitive HTTP path requested",
            "description": f"{len(sensitive_http)} HTTP request(s) targeted administrative or commonly probed paths.",
            "evidence": {"requests": sensitive_http[:20], "request_count": len(sensitive_http)},
            "confidence": 0.5,
            "mitre_tactic": "Reconnaissance",
            "mitre_technique": "T1595.003",
        })

    return {
        "filename": filename,
        "packet_count": len(packets),
        "capture_bytes": len(content),
        "capture_start": datetime.fromtimestamp(min(timestamps), timezone.utc).isoformat() if timestamps else None,
        "capture_end": datetime.fromtimestamp(max(timestamps), timezone.utc).isoformat() if timestamps else None,
        "protocol_summary": dict(protocols.most_common()),
        "top_source_ips": [{"ip": ip, "packets": count} for ip, count in src_ips.most_common(10)],
        "top_destination_ips": [{"ip": ip, "packets": count} for ip, count in dst_ips.most_common(10)],
        "top_conversations": [{"conversation": flow, "packets": count} for flow, count in conversations.most_common(15)],
        "dns_queries": [{"domain": domain, "queries": count} for domain, count in dns_queries.most_common(25)],
        "http_requests": http_requests[:25],
        "findings": findings,
        "analysis_note": "Rule-based triage output. Findings require analyst validation; absence of findings does not establish that traffic is benign.",
    }
