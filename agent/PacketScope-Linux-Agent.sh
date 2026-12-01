#!/usr/bin/env bash
# ==============================================================================
# PacketScope Authorized Capture Agent — Linux / Switch SPAN / Gateway Sensor
# Version: 1.0.0
# Metadata-only (zero packet payload collection). Supports promiscuous SPAN/mirror
# NICs, Linux routers/gateways, and VoIP/SBC edge hosts using TShark + Python 3.
# ==============================================================================
set -euo pipefail

AGENT_VERSION="1.0.0"
SERVER_URL="${PACKETSCOPE_SERVER_URL:-}"
SENSOR_TOKEN="${PACKETSCOPE_SENSOR_TOKEN:-}"
INTERFACE="${PACKETSCOPE_INTERFACE:-}"
PROMISCUOUS="1"
BATCH_SIZE="${PACKETSCOPE_BATCH_SIZE:-100}"
FLUSH_SECONDS="${PACKETSCOPE_FLUSH_SECONDS:-5}"
HEARTBEAT_SECONDS="${PACKETSCOPE_HEARTBEAT_SECONDS:-20}"
DATA_DIR="${PACKETSCOPE_DATA_DIR:-/var/lib/packetscope}"

usage() {
  cat <<'EOF'
Usage: PacketScope-Linux-Agent.sh --server-url <URL> --token <ps_live_...> [options]

Options:
  --server-url <url>     PacketScope server origin (e.g. https://packetscope.example.com)
  --token <token>        One-time sensor bearer token (ps_live_...)
  --interface <iface>    Capture interface or SPAN NIC (e.g. eth0, ens192, br-lan).
                         Auto-selects the first active non-loopback NIC if omitted.
  --no-promisc           Disable promiscuous mode (enabled by default for SPAN ports)
  --batch-size <n>       Events per ingest batch (default: 100)
  --flush-sec <n>        Max seconds between flushes (default: 5)
  --data-dir <path>      Offline queue directory (default: /var/lib/packetscope)
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server-url) SERVER_URL="${2:-}"; shift 2 ;;
    --token) SENSOR_TOKEN="${2:-}"; shift 2 ;;
    --interface) INTERFACE="${2:-}"; shift 2 ;;
    --no-promisc) PROMISCUOUS="0"; shift 1 ;;
    --batch-size) BATCH_SIZE="${2:-100}"; shift 2 ;;
    --flush-sec) FLUSH_SECONDS="${2:-5}"; shift 2 ;;
    --data-dir) DATA_DIR="${2:-/var/lib/packetscope}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[PacketScope] Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

SERVER_URL="${SERVER_URL%/}"
if [[ -z "$SERVER_URL" || "$SERVER_URL" == *"YOUR-DEPLOYED-PACKETSCOPE-URL"* ]]; then
  echo "[PacketScope] ERROR: --server-url is required." >&2
  exit 1
fi
if [[ -z "$SENSOR_TOKEN" ]]; then
  echo "[PacketScope] ERROR: --token is required." >&2
  exit 1
fi

for cmd in tshark python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[PacketScope] ERROR: '$cmd' is required. Install Wireshark/tshark and python3." >&2
    exit 1
  fi
done

mkdir -p "$DATA_DIR"
QUEUE_FILE="$DATA_DIR/queue.jsonl"
touch "$QUEUE_FILE"

if [[ -z "$INTERFACE" ]]; then
  INTERFACE="$(ip -o link show up 2>/dev/null | awk -F': ' '$2 != "lo" {print $2; exit}' | cut -d'@' -f1 || true)"
  if [[ -z "$INTERFACE" ]]; then
    INTERFACE="$(tshark -D 2>/dev/null | awk -F'. ' '!/lo/ {print $2; exit}' | awk '{print $1}' || true)"
  fi
fi

if [[ -z "$INTERFACE" ]]; then
  echo "[PacketScope] ERROR: Could not auto-detect an active network interface. Pass --interface <name>." >&2
  exit 1
fi

echo "[PacketScope] Linux/SPAN Agent v${AGENT_VERSION} starting on interface '${INTERFACE}' (promisc=${PROMISCUOUS})"
echo "[PacketScope] Authorized metadata monitoring only. Packet payloads are never captured."

# Discover local interfaces for inventory check-in via Python stdlib (no shell interpolation risks)
IFACES_JSON="$(python3 - <<'PY'
import json, subprocess
items = []
try:
    out = subprocess.check_output(["ip", "-j", "addr", "show"], text=True, stderr=subprocess.DEVNULL)
    for row in json.loads(out):
        name = row.get("ifname")
        if not name or name == "lo":
            continue
        ips = [a.get("local") for a in row.get("addr_info", []) if a.get("family") in ("inet", "inet6") and a.get("local")]
        items.append({
            "interfaceName": name,
            "interfaceType": row.get("link_type") or "ethernet",
            "macAddress": row.get("address") or None,
            "ipAddress": ips[0] if ips else None,
            "isActive": "UP" in (row.get("flags") or []),
        })
except Exception:
    pass
print(json.dumps(items))
PY
)"

TSHARK_ARGS=(
  -l -n -Q
  -i "$INTERFACE"
  -T fields
  -E "separator=\t"
  -E "occurrence=f"
  -e frame.time_epoch
  -e ip.src -e ip.dst
  -e ipv6.src -e ipv6.dst
  -e tcp.srcport -e tcp.dstport
  -e udp.srcport -e udp.dstport
  -e icmp.type -e icmpv6.type
  -e frame.len
  -e _ws.col.Protocol
  -e dns.qry.name -e dns.a -e dns.aaaa
  -e tls.handshake.extensions_server_name -e tls.handshake.extensions_alpn_str
  -e http.host
  -e stun.type -e stun.type.class -e stun.type.method -e stun.attribute
  -e sip.Method -e sip.Status-Code -e sdp.media.media -e sip.Call-ID
  -e dtls.handshake.type
  -e rtp.seq -e rtp.p_type -e rtp.ssrc
)

if [[ "$PROMISCUOUS" != "1" ]]; then
  TSHARK_ARGS=(-p "${TSHARK_ARGS[@]}")
fi

export PS_SERVER_URL="$SERVER_URL"
export PS_SENSOR_TOKEN="$SENSOR_TOKEN"
export PS_INTERFACE="$INTERFACE"
export PS_AGENT_VERSION="$AGENT_VERSION"
export PS_BATCH_SIZE="$BATCH_SIZE"
export PS_FLUSH_SECONDS="$FLUSH_SECONDS"
export PS_HEARTBEAT_SECONDS="$HEARTBEAT_SECONDS"
export PS_QUEUE_FILE="$QUEUE_FILE"
export PS_IFACES_JSON="$IFACES_JSON"

# Pipe TShark TSV metadata directly into Python so arbitrary packet metadata never touches bash evaluation
tshark "${TSHARK_ARGS[@]}" | python3 -u - <<'PY'
import hashlib, json, os, socket, sys, time, urllib.error, urllib.request, uuid
from datetime import datetime, timezone

SERVER_URL = os.environ["PS_SERVER_URL"].rstrip("/")
TOKEN = os.environ["PS_SENSOR_TOKEN"]
IFACE = os.environ["PS_INTERFACE"]
AGENT_VERSION = os.environ["PS_AGENT_VERSION"]
BATCH_SIZE = max(10, int(os.environ.get("PS_BATCH_SIZE", "100")))
FLUSH_SEC = max(1, int(os.environ.get("PS_FLUSH_SECONDS", "5")))
HB_SEC = max(5, int(os.environ.get("PS_HEARTBEAT_SECONDS", "20")))
QUEUE_FILE = os.environ["PS_QUEUE_FILE"]
IFACES = json.loads(os.environ.get("PS_IFACES_JSON") or "[]")
HOSTNAME = socket.gethostname()

stats = {"observed": 0, "parsed": 0, "submitted": 0, "accepted": 0}
batch = []
last_flush = time.time()
last_hb = 0.0

def post_json(path, payload):
    req = urllib.request.Request(
        f"{SERVER_URL}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {TOKEN}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8") or "{}")

def send_heartbeat(capture_running=True, last_error=None):
    try:
        post_json("/api/agent/check-in", {
            "hostname": HOSTNAME,
            "osVersion": f"Linux ({os.uname().sysname} {os.uname().release})",
            "agentVersion": AGENT_VERSION,
            "activeInterface": IFACE,
            "captureRunning": capture_running,
            "interfaceAvailable": True,
            "packetsObserved": stats["observed"],
            "recordsParsed": stats["parsed"],
            "recordsSubmitted": stats["submitted"],
            "recordsAccepted": stats["accepted"],
            "lastError": last_error,
            "interfaces": IFACES,
        })
    except Exception as exc:
        print(f"[PacketScope] Heartbeat failed: {exc}", file=sys.stderr)

def queue_offline(events):
    with open(QUEUE_FILE, "a", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")

def replay_offline():
    if not os.path.exists(QUEUE_FILE) or os.path.getsize(QUEUE_FILE) == 0:
        return
    try:
        with open(QUEUE_FILE, "r", encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
        if not lines:
            return
        chunk = [json.loads(ln) for ln in lines[:BATCH_SIZE]]
        res = post_json("/api/agent/ingest", {"events": chunk})
        stats["submitted"] += len(chunk)
        stats["accepted"] += int(res.get("accepted", 0))
        with open(QUEUE_FILE, "w", encoding="utf-8") as fh:
            for rem in lines[BATCH_SIZE:]:
                fh.write(rem + "\n")
    except Exception:
        pass

def flush_batch():
    global batch, last_flush
    if not batch:
        last_flush = time.time()
        return
    to_send = batch
    batch = []
    last_flush = time.time()
    try:
        res = post_json("/api/agent/ingest", {"events": to_send})
        stats["submitted"] += len(to_send)
        stats["accepted"] += int(res.get("accepted", 0))
        replay_offline()
    except Exception as exc:
        print(f"[PacketScope] Ingest failed ({exc}); buffering {len(to_send)} events offline.", file=sys.stderr)
        queue_offline(to_send)

def clean_int(val):
    return int(val) if val and val.isdigit() else None

send_heartbeat(True)
last_hb = time.time()

try:
    for line in sys.stdin:
        line = line.rstrip("\r\n")
        if not line:
            continue
        cols = line.split("\t")
        if len(cols) < 31:
            cols.extend([""] * (31 - len(cols)))
        stats["observed"] += 1

        (
            epoch_s, ip4_s, ip4_d, ip6_s, ip6_d,
            tcp_sp, tcp_dp, udp_sp, udp_dp,
            icmp_t, icmp6_t, frame_len, ws_proto,
            dns_qry, dns_a, dns_aaaa,
            tls_sni, tls_alpn, http_host,
            stun_type, stun_cls, stun_method, stun_attr,
            sip_method, sip_status, sdp_media, sip_call_id,
            dtls_hs, rtp_seq, rtp_pt, rtp_ssrc
        ) = [c.strip() for c in cols[:31]]

        src_ip = (ip4_s or ip6_s).split("/")[0]
        dst_ip = (ip4_d or ip6_d).split("/")[0]
        if not src_ip or not dst_ip:
            continue

        try:
            obs_dt = datetime.fromtimestamp(float(epoch_s), tz=timezone.utc) if epoch_s else datetime.now(timezone.utc)
        except Exception:
            obs_dt = datetime.now(timezone.utc)

        transport = "OTHER"
        src_port = None
        dst_port = None
        if tcp_sp or tcp_dp:
            transport = "TCP"
            src_port = clean_int(tcp_sp)
            dst_port = clean_int(tcp_dp)
        elif udp_sp or udp_dp:
            transport = "UDP"
            src_port = clean_int(udp_sp)
            dst_port = clean_int(udp_dp)
        elif icmp_t or icmp6_t:
            transport = "ICMP"

        dns_answers = [ip.strip() for ip in (dns_a + "," + dns_aaaa).split(",") if ip.strip()][:16]
        call_hash = hashlib.sha256(sip_call_id.encode("utf-8")).hexdigest()[:16] if sip_call_id else None
        proto_up = ws_proto.upper()
        rtp_seq_i = clean_int(rtp_seq)
        rtp_pt_i = clean_int(rtp_pt)

        event = {
            "eventUid": uuid.uuid4().hex,
            "observedAt": obs_dt.isoformat().replace("+00:00", "Z"),
            "srcIp": src_ip,
            "dstIp": dst_ip,
            "srcPort": src_port,
            "dstPort": dst_port,
            "transport": transport,
            "dissectorProtocol": ws_proto or transport,
            "packetLength": clean_int(frame_len) or 0,
            "dnsQuery": dns_qry or None,
            "dnsAnswers": dns_answers or None,
            "tlsSni": tls_sni or None,
            "tlsAlpn": tls_alpn or None,
            "httpHost": http_host or None,
            "stunType": stun_type or None,
            "stunClass": stun_cls or None,
            "stunMethod": stun_method or None,
            "stunAttributes": stun_attr or None,
            "sipMethod": sip_method.upper() if sip_method and sip_method.isalpha() else None,
            "sipStatusCode": sip_status if sip_status and len(sip_status) == 3 and sip_status.isdigit() else None,
            "sdpMedia": sdp_media or None,
            "sipCallIdHash": call_hash,
            "dtlsHandshake": bool(dtls_hs or proto_up.startswith("DTLS")),
            "rtpDetected": bool(rtp_ssrc or rtp_seq_i is not None or proto_up in ("RTP", "SRTP", "RTCP")),
            "rtpSeq": rtp_seq_i,
            "rtpSsrc": rtp_ssrc or None,
            "rtpPayloadType": rtp_pt_i,
        }
        batch.append(event)
        stats["parsed"] += 1

        now = time.time()
        if len(batch) >= BATCH_SIZE or (now - last_flush) >= FLUSH_SEC:
            flush_batch()
        if (now - last_hb) >= HB_SEC:
            send_heartbeat(True)
            last_hb = now
finally:
    flush_batch()
    send_heartbeat(False)
PY
