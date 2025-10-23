import os
import json
import base64
import psutil
import asyncio
import logging
import signal
import subprocess
from logging.config import dictConfig
from pathlib import Path
from datetime import datetime, timedelta, UTC
from zoneinfo import ZoneInfo
from threading import Thread, Event, Lock
from collections import deque, defaultdict

from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.wsgi import WSGIMiddleware

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

import pyshark
from dash import Dash, html, dcc, Input, Output, State, dash_table
import plotly.express as px

# =========================
# PATHS & CONFIG
# =========================
ROOT = Path(__file__).parent
SESS_DIR = ROOT / "sessions"; SESS_DIR.mkdir(exist_ok=True)
SAVED_DIR = SESS_DIR / "saved"; SAVED_DIR.mkdir(exist_ok=True)
LOG_DIR = ROOT / "logs"; LOG_DIR.mkdir(exist_ok=True)

TSHARK = os.environ.get("TSHARK_CMD", "tshark")
LOCAL_TZ = ZoneInfo("Asia/Ho_Chi_Minh")

# =========================
# LOGGING (lọc /_dash-update-component)
# =========================
class SuppressDashAccess(logging.Filter):
    def filter(self, record):
        return "/_dash-update-component" not in record.getMessage()

dictConfig({
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {"no_dash": {"()": "__main__.SuppressDashAccess"}},
    "formatters": {"std": {"format": "%(asctime)s %(levelname)s [%(name)s] %(message)s",
                           "datefmt": "%Y-%m-%d %H:%M:%S"}},
    "handlers": {
        "app_file": {"class": "logging.FileHandler", "level": "INFO", "formatter": "std",
                     "filename": str(LOG_DIR / "app.log"), "encoding": "utf-8", "mode": "a",
                     "filters": ["no_dash"]},
        "console":  {"class": "logging.StreamHandler", "level": "INFO", "formatter": "std",
                     "filters": ["no_dash"]},
    },
    "loggers": {
        "uvicorn":        {"handlers": ["app_file","console"], "level": "INFO", "propagate": False},
        "uvicorn.error":  {"handlers": ["app_file","console"], "level": "INFO", "propagate": False},
        "uvicorn.access": {"handlers": ["app_file","console"], "level": "INFO", "propagate": False},
        "werkzeug":       {"handlers": ["app_file","console"], "level": "INFO", "propagate": False},
    },
    "root": {"handlers": ["app_file","console"], "level": "INFO"},
})
logger = logging.getLogger("netcap")
logger.info("Starting NetCapture v3.5")

# =========================
# AUTH BASIC
# =========================
ADMIN_USER, ADMIN_PASS = "admin", "123456aA@"

def _check_basic_auth(request: Request) -> bool:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Basic "):
        return False
    try:
        user, pwd = base64.b64decode(auth.split(" ", 1)[1]).decode().split(":", 1)
        return (user == ADMIN_USER and pwd == ADMIN_PASS)
    except Exception:
        return False

async def auth_middleware(request: Request, call_next):
    if request.url.path.startswith("/health"):
        return await call_next(request)
    if not _check_basic_auth(request):
        return Response(status_code=401, headers={"WWW-Authenticate": "Basic realm=netcap"}, content=b"Unauthorized")
    return await call_next(request)

# =========================
# FASTAPI
# =========================
app = FastAPI(title="NetCapture")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])
app.middleware("http")(auth_middleware)

# =========================
# UTILS
# =========================
def list_interfaces():
    # Theo yêu cầu: KHÔNG dùng "tshark -D" nữa, dùng tên của OS (Ethernet, Wi-Fi,...)
    return sorted(psutil.net_if_addrs().keys())

def fmt_local_time_from_epoch(epoch_str: str) -> str:
    # Epoch -> "HH:MM:SS.mmm" (Asia/Ho_Chi_Minh)
    try:
        ts = float(epoch_str)
        return datetime.fromtimestamp(ts, tz=LOCAL_TZ).strftime("%H:%M:%S.%f")[:-3]
    except Exception:
        return epoch_str

def dequote(x: str | None) -> str:
    if not x:
        return ""
    x = x.strip()
    return x[1:-1] if len(x) >= 2 and x[0] == '"' and x[-1] == '"' else x

def pcap_path(sid: str) -> Path: return SESS_DIR / f"{sid}.pcap"
def analysis_path(sid: str) -> Path: return SESS_DIR / f"{sid}.analysis.json"

# =========================
# MODEL
# =========================
class CaptureSession:
    def __init__(self, sid: str, iface: str, bpf: str | None, duration: int | None, maxmb: int | None):
        self.id = sid
        self.iface = iface
        self.bpf = bpf
        self.duration = duration
        self.maxmb = maxmb
        self.start_time = datetime.now(UTC).isoformat()
        self.end_time = None
        self.status = "starting"
        self.pcap = str(pcap_path(sid))
        self.proc: subprocess.Popen | None = None
        self.stop_event = Event()
        self.lock = Lock()
        self.rows = deque(maxlen=10000)  # live rows
        self.last_no = 0
        self.analysis = None
        self.saved = False
        self.tshark_out = LOG_DIR / f"tshark_{sid}.out"
        self.tshark_err = LOG_DIR / f"tshark_{sid}.err"
        self.err_text = ""

    def to_dict(self):
        return {
            "id": self.id, "iface": self.iface, "status": self.status,
            "start_time": self.start_time, "end_time": self.end_time,
            "pcap": self.pcap, "bpf_filter": self.bpf,
            "duration_sec": self.duration, "max_file_mb": self.maxmb,
            "saved": self.saved
        }

SESSIONS: dict[str, CaptureSession] = {}

# =========================
# TSHARK realtime + ghi pcap
# =========================
FIELDS = [
    "frame.number","frame.time_epoch",
    "eth.src","eth.dst","ip.src","ip.dst","ipv6.src","ipv6.dst",
    "_ws.col.Protocol","frame.len","_ws.col.Info"
]

def build_tshark_cmd(s: CaptureSession):
    cmd = [TSHARK, "-i", s.iface,
           "-l", "-P",
           "-T", "fields", "-E", "header=y", "-E", "separator=\t", "-E", "quote=d"]
    for f in FIELDS:
        cmd += ["-e", f]
    if s.maxmb:
        cmd += ["-a", f"filesize:{s.maxmb}"]
    if s.duration:
        cmd += ["-a", f"duration:{s.duration}"]
    if s.bpf:
        cmd += ["-f", s.bpf]
    cmd += ["-w", s.pcap]
    return cmd

def reader_loop(s: CaptureSession):
    header_seen = False
    try:
        with open(s.tshark_out, "ab") as f_out, open(s.tshark_err, "ab") as f_err:
            proc = subprocess.Popen(
                build_tshark_cmd(s),
                stdout=subprocess.PIPE, stderr=f_err,
                bufsize=1, universal_newlines=True, encoding="utf-8", errors="replace",
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
            )
            s.proc = proc
            s.status = "running"
            logger.info(f"tshark started sid={s.id} pid={proc.pid} iface={s.iface}")

            if proc.stdout is None:
                raise RuntimeError("tshark stdout None")

            got_any = False
            for line in proc.stdout:
                if s.stop_event.is_set():
                    break
                f_out.write(line.encode("utf-8", "ignore"))
                if not header_seen:
                    header_seen = True
                    continue

                parts_raw = line.rstrip("\n").split("\t")
                parts = [dequote(p) for p in parts_raw]

                try:
                    frame_no = int(parts[0]) if parts and parts[0].isdigit() else None
                    epoch    = parts[1] if len(parts) > 1 else ""
                    eth_src  = parts[2] if len(parts) > 2 else ""
                    eth_dst  = parts[3] if len(parts) > 3 else ""
                    ip_src   = parts[4] if len(parts) > 4 else ""
                    ip_dst   = parts[5] if len(parts) > 5 else ""
                    ip6_src  = parts[6] if len(parts) > 6 else ""
                    ip6_dst  = parts[7] if len(parts) > 7 else ""
                    proto    = parts[8] if len(parts) > 8 else ""
                    length   = parts[9] if len(parts) > 9 else ""
                    info     = parts[10] if len(parts) > 10 else ""

                    src = ip_src or ip6_src or eth_src
                    dst = ip_dst or ip6_dst or eth_dst
                    timestr = fmt_local_time_from_epoch(epoch)

                    with s.lock:
                        s.last_no = frame_no or (s.last_no + 1)
                        s.rows.append({
                            "no": s.last_no, "time": timestr,
                            "source": src, "destination": dst,
                            "protocol": proto, "length": length, "info": info
                        })
                        got_any = True
                except Exception:
                    continue

            if not got_any:
                try:
                    s.err_text = Path(s.tshark_err).read_text(encoding="utf-8", errors="ignore")[-2000:]
                except Exception:
                    s.err_text = "No packets received. Check interface/permissions/BPF."

    except Exception as e:
        logger.exception(f"reader_loop error sid={s.id}: {e}")
        s.err_text = f"{e}"
    finally:
        s.status = "finished"
        s.end_time = datetime.now(UTC).isoformat()
        logger.info(f"tshark ended sid={s.id}")

        # Phân tích sau khi dừng (PyShark cần event loop riêng trong thread)
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            cap = pyshark.FileCapture(str(s.pcap), keep_packets=False, eventloop=loop)
            top_src = defaultdict(int); top_dst = defaultdict(int)
            proto_count = defaultdict(int); dns_queries = defaultdict(int)
            pair_times: dict[tuple[str,str], list[float]] = defaultdict(list)

            for pkt in cap:
                try:
                    ts = float(pkt.sniff_timestamp)
                    if "IP" in pkt:
                        src, dst = pkt.ip.src, pkt.ip.dst
                    elif "IPV6" in pkt:
                        src, dst = pkt.ipv6.src, pkt.ipv6.dst
                    else:
                        continue
                    top_src[src] += 1; top_dst[dst] += 1
                    proto = getattr(pkt, "highest_layer", "UNK"); proto_count[proto] += 1
                    if hasattr(pkt, "dns"):
                        q = getattr(pkt.dns, "qry_name", None)
                        if q: dns_queries[q] += 1
                    pair_times[(src, dst)].append(ts)
                except Exception:
                    continue

            cap.close(); loop.close()
            import statistics
            beacons = []
            for (src, dst), times in pair_times.items():
                if len(times) < 5:
                    continue
                times.sort()
                deltas = [round(times[i+1]-times[i], 2) for i in range(len(times)-1)]
                avg = sum(deltas)/len(deltas); stdev = statistics.pstdev(deltas)
                if stdev < max(1.0, 0.1*avg) and avg < 3600:
                    beacons.append({
                        "src": src, "dst": dst, "count": len(times),
                        "avg_interval_sec": round(avg,2), "stdev_interval_sec": round(stdev,2)
                    })

            s.analysis = {
                "top_src": sorted(top_src.items(), key=lambda x:-x[1])[:10],
                "top_dst": sorted(top_dst.items(), key=lambda x:-x[1])[:10],
                "protocols": sorted(proto_count.items(), key=lambda x:-x[1])[:10],
                "dns_top": sorted(dns_queries.items(), key=lambda x:-x[1])[:20],
                "beacons": beacons
            }
            with analysis_path(s.id).open("w", encoding="utf-8") as f:
                json.dump(s.analysis, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.exception(f"analyze error sid={s.id}: {e}")

# =========================
# OPS
# =========================
def start_session(iface: str, bpf: str | None, duration: int | None, maxmb: int | None) -> str:
    sid = datetime.now(UTC).strftime("%Y%m%d%H%M%S")
    s = CaptureSession(sid, iface, bpf, duration, maxmb)
    SESSIONS[sid] = s
    Thread(target=reader_loop, args=(s,), daemon=True).start()
    return sid

def stop_session(sid: str):
    s = SESSIONS.get(sid)
    if not s:
        raise KeyError("not found")
    if s.proc and s.proc.poll() is None:
        s.stop_event.set()
        try:
            s.proc.send_signal(signal.CTRL_BREAK_EVENT)
        except Exception:
            pass
        try:
            s.proc.terminate()
        except Exception:
            pass
        try:
            s.proc.wait(timeout=2)
        except Exception:
            try:
                s.proc.kill()
            except Exception:
                pass
    s.status = "stopping"

def save_session(sid: str, name: str | None = None) -> Path:
    s = SESSIONS.get(sid)
    if not s:
        raise KeyError("not found")
    p = Path(s.pcap)
    if not p.exists():
        raise FileNotFoundError("pcap not found")
    safe = (name or f"{s.id}.pcap").replace("/", "_").replace("\\", "_")
    dest = SAVED_DIR / safe
    p.replace(dest)
    s.pcap = str(dest)
    s.saved = True
    return dest

def cleanup(retention_days=7, max_total_gb=10):
    now = datetime.now(UTC)
    files = sorted([p for p in SESS_DIR.glob("*.pcap")], key=lambda p:p.stat().st_mtime)
    for f in files:
        mt = datetime.fromtimestamp(f.stat().st_mtime, tz=UTC)
        if now - mt > timedelta(days=retention_days):
            try:
                analysis_path(f.stem).unlink(missing_ok=True)
                f.unlink(missing_ok=True)
            except Exception:
                pass
    def total_gb():
        return sum(p.stat().st_size for p in SESS_DIR.glob("*.pcap"))/(1024**3)
    files = sorted([p for p in SESS_DIR.glob("*.pcap")], key=lambda p:p.stat().st_mtime)
    while total_gb() > max_total_gb and files:
        f = files.pop(0)
        try:
            analysis_path(f.stem).unlink(missing_ok=True)
            f.unlink(missing_ok=True)
        except Exception:
            pass

# =========================
# SCHEDULE 08:00–08:10
# =========================
scheduler = BackgroundScheduler(timezone=LOCAL_TZ)
def job_capture_8h():
    ifs = list_interfaces()
    if not ifs:
        logger.warning("No interfaces for scheduled capture")
        return
    start_session(ifs[0], bpf=None, duration=600, maxmb=None)
scheduler.add_job(job_capture_8h, CronTrigger(hour=8, minute=0))
scheduler.add_job(cleanup, "interval", hours=1)
scheduler.start()

# =========================
# API
# =========================
@app.get("/health")
def health():
    return {"ok": True}

@app.get("/api/interfaces")
def api_ifaces():
    return {"interfaces": list_interfaces()}

@app.post("/api/start")
async def api_start(req: Request):
    b = await req.json()
    iface = b.get("iface")
    if not iface:
        raise HTTPException(400, "iface is required")
    sid = start_session(iface, b.get("bpf_filter"), b.get("duration_sec"), b.get("max_file_mb"))
    return {"session_id": sid}

@app.post("/api/stop/{sid}")
def api_stop(sid: str):
    stop_session(sid)
    return {"msg": "stopping"}

@app.post("/api/save/{sid}")
async def api_save(sid: str, req: Request):
    b = await req.json() if req.headers.get("content-type","").startswith("application/json") else {}
    name = b.get("name")
    p = save_session(sid, name)
    return {"saved_to": str(p)}

@app.get("/api/sessions")
def api_sessions():
    for s in SESSIONS.values():
        if s.status in ("running","stopping") and s.proc and s.proc.poll() is not None:
            s.status = "finished"
            if not s.end_time:
                s.end_time = datetime.now(UTC).isoformat()
    # newest first
    return [s.to_dict() for s in sorted(SESSIONS.values(), key=lambda x: x.start_time, reverse=True)]

@app.get("/api/session/{sid}/pcap")
def api_pcap(sid: str):
    s = SESSIONS.get(sid)
    if not s:
        raise HTTPException(404)
    p = Path(s.pcap)
    if not p.exists():
        raise HTTPException(404, "pcap not found")
    return FileResponse(str(p), filename=p.name)

@app.get("/api/session/{sid}/stream")
def api_stream_rows(sid: str, after_no: int = 0, limit: int = 1000):
    s = SESSIONS.get(sid)
    if not s:
        raise HTTPException(404)
    with s.lock:
        rows = [r for r in list(s.rows) if r["no"] > after_no] if after_no else list(s.rows)
    return rows[-limit:]

@app.get("/api/session/{sid}/analysis")
def api_analysis(sid: str):
    s = SESSIONS.get(sid)
    if not s:
        raise HTTPException(404)
    if s.analysis:
        return s.analysis
    ap = analysis_path(sid)
    if ap.exists():
        try:
            s.analysis = json.loads(ap.read_text(encoding="utf-8"))
            return s.analysis
        except Exception:
            pass
    if s.status in ("running","stopping"):
        raise HTTPException(400, "Session đang chạy. Dừng để phân tích.")
    raise HTTPException(404, "no analysis")

# =========================
# DASH (Sessions + Live không phân trang)
# =========================
dash_app = Dash(
    __name__,
    title="NetCapture",
    requests_pathname_prefix="/dash/",
    suppress_callback_exceptions=True
)
app.mount("/dash", WSGIMiddleware(dash_app.server))

def dash_layout():
    btn_start = {"backgroundColor":"#16a34a","color":"white","border":"none","padding":"10px 14px",
                 "borderRadius":"10px","fontWeight":"700"}
    btn_stop  = {"backgroundColor":"#dc2626","color":"white","border":"none","padding":"10px 14px",
                 "borderRadius":"10px","fontWeight":"700","marginLeft":"8px"}
    card = {"border":"1px solid #e5e7eb","borderRadius":"12px","padding":"14px",
            "marginBottom":"14px","boxShadow":"0 1px 3px rgba(0,0,0,.08)"}

    return html.Div([
        html.H2("NetCapture — Realtime Packet Capture"),
        html.Div("Đăng nhập: admin / 123456aA@", style={"color":"#64748b","marginBottom":"10px"}),

        # Controls (Start/Stop) + chọn interface
        html.Div([
            html.Div([
                html.Label("Interface"),
                dcc.Dropdown(id="iface", options=[{"label":i,"value":i} for i in list_interfaces()],
                             value=(list_interfaces()[0] if list_interfaces() else None)),
            ], style={"width":"26%","display":"inline-block"}),
            html.Div([
                html.Label("BPF filter (tùy chọn)"),
                dcc.Input(id="bpf", placeholder="vd: tcp or udp or port 53", style={"width":"100%"}),
            ], style={"width":"36%","display":"inline-block","paddingLeft":"10px"}),
            html.Div([
                html.Label("Duration (sec)"),
                dcc.Input(id="duration", type="number", value=300, min=10, max=3600, step=10, style={"width":"100%"}),
            ], style={"width":"14%","display":"inline-block","paddingLeft":"10px"}),
            html.Div([
                html.Label("Max file (MB)"),
                dcc.Input(id="maxmb", type="number", placeholder="VD 100", style={"width":"100%"}),
            ], style={"width":"14%","display":"inline-block","paddingLeft":"10px"}),

            html.Div([
                html.Button("Start", id="btn-start", n_clicks=0, style=btn_start),
                html.Button("Stop",  id="btn-stop",  n_clicks=0, style=btn_stop, disabled=True),
            ], style={"marginTop":"8px"})
        ], style=card),

        # Sessions + Save Selected (tải PCAP nằm trong bảng)
        html.Div([
            html.H4("Sessions"),
            dcc.Interval(id="tick-sess", interval=1000, n_intervals=0),
            dash_table.DataTable(
                id="tbl-sess",
                columns=[
                    {"name":"id","id":"id"},
                    {"name":"iface","id":"iface"},
                    {"name":"status","id":"status"},
                    {"name":"start_time","id":"start_time"},
                    {"name":"end_time","id":"end_time"},
                    {"name":"pcap","id":"pcap","presentation":"markdown"},
                ],
                data=[],
                row_selectable="single",
                selected_rows=[],
                page_action="none",
                markdown_options={"link_target":"_blank"},
                style_table={"overflowX":"auto","maxHeight":"240px","overflowY":"auto"},
                style_cell={"textAlign":"left","fontFamily":"Consolas, monospace","fontSize":"13px","padding":"4px"}
            ),
            html.Div([
                html.Button("Save Selected", id="btn-save-sel", n_clicks=0,
                            style={"backgroundColor":"#2563eb","color":"white","border":"none",
                                   "padding":"8px 12px","borderRadius":"10px","fontWeight":"700"}),
            ], style={"marginTop":"8px"}),
            html.Div(id="sess-msg", style={"marginTop":"6px","color":"#2563eb"})
        ], style=card),

        # Live (Không phân trang, gói mới nhất ở TRÊN CÙNG)
        html.Div([
            html.H4("Live Packets"),
            dcc.Interval(id="tick-live", interval=1000, n_intervals=0),
            dash_table.DataTable(
                id="tbl-live",
                columns=[{"name":c,"id":c} for c in ("no","time","source","destination","protocol","length","info")],
                data=[],
                page_action="none",
                style_table={"maxHeight":"600px","overflowY":"auto","border":"1px solid #ddd"},
                style_cell={
                    "textAlign":"left",
                    "fontFamily":"Consolas, monospace",
                    "fontSize":"13px",
                    "padding":"4px",
                    "whiteSpace":"normal"
                },
                style_header={"backgroundColor":"#f1f5f9","fontWeight":"700"}
            )
        ], style=card),

        # Analysis (sau khi dừng)
        html.Div([
            html.H4("Analysis (sau khi dừng)"),
            html.Div([
                dcc.Graph(id="chart-src", style={"display":"inline-block","width":"33%"}),
                dcc.Graph(id="chart-dst", style={"display":"inline-block","width":"33%"}),
                dcc.Graph(id="chart-proto", style={"display":"inline-block","width":"33%"}),
            ]),
            html.Div([
                html.H4("Top DNS"),
                dash_table.DataTable(
                    id="tbl-dns",
                    columns=[{"name":"Domain","id":"domain"}, {"name":"Count","id":"count"}],
                    data=[], page_action="none",
                    style_table={"maxHeight":"260px","overflowY":"auto"})
            ], style={"marginTop":"8px"}),
            html.Div([
                html.H4("Beacon suspects"),
                dash_table.DataTable(
                    id="tbl-beacon",
                    columns=[{"name":c,"id":c} for c in ("src","dst","count","avg_interval_sec","stdev_interval_sec")],
                    data=[], page_action="none",
                    style_table={"maxHeight":"260px","overflowY":"auto"})
            ], style={"marginTop":"8px"})
        ], style=card),
    ], style={"padding":"14px"})

dash_app.layout = dash_layout

# ---------- Callbacks ----------
@dash_app.callback(
    Output("tbl-sess","data"),
    Output("tbl-sess","selected_rows"),
    Input("tick-sess","n_intervals"),
    State("tbl-sess","selected_rows"),
)
def cb_refresh_sessions(_n, selected_rows):
    data = []
    for s in SESSIONS.values():
        if s.status in ("running","stopping") and s.proc and s.proc.poll() is not None:
            s.status = "finished"
            if not s.end_time:
                s.end_time = datetime.now(UTC).isoformat()
        item = s.to_dict()
        fname = os.path.basename(s.pcap)
        item["pcap"] = f"[{fname}](/api/session/{s.id}/pcap)"
        data.append(item)
    data.sort(key=lambda x: x["start_time"] or "", reverse=True)
    if not selected_rows and data:
        selected_rows = [0]  # auto chọn session mới nhất
    return data, selected_rows or []

@dash_app.callback(
    Output("sess-msg","children"),
    Input("btn-start","n_clicks"),
    State("iface","value"), State("bpf","value"),
    State("duration","value"), State("maxmb","value")
)
def cb_start(n, iface, bpf, duration, maxmb):
    if not n:
        return ""
    try:
        sid = start_session(iface, bpf, duration, maxmb)
        return f"Started session {sid}. Chọn session để xem Live."
    except Exception as e:
        logger.exception(e); return f"Start failed: {e}"

@dash_app.callback(
    Output("btn-stop","children"),
    Input("btn-stop","n_clicks"),
    State("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def cb_stop(n, sel, rows):
    if not n:
        return "Stop"
    if not rows or not sel:
        return "Stop"
    sid = rows[sel[0]]["id"]
    try:
        stop_session(sid); return "Stopped!"
    except Exception as e:
        logger.exception(e); return f"Err: {e}"

@dash_app.callback(
    Output("btn-save-sel","children"),
    Input("btn-save-sel","n_clicks"),
    State("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def cb_save_sel(n, sel, rows):
    if not n:
        return "Save Selected"
    if not rows or not sel:
        return "Save Selected"
    sid = rows[sel[0]]["id"]
    try:
        save_session(sid, None); return "Saved!"
    except Exception as e:
        logger.exception(e); return f"Err: {e}"

@dash_app.callback(
    Output("tbl-live","data"),
    Input("tick-live","n_intervals"),
    State("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def cb_live(_n, sel, rows):
    if not rows or not sel:
        return []
    sid = rows[sel[0]]["id"]
    s = SESSIONS.get(sid)
    if not s:
        return []
    with s.lock:
        recent = list(s.rows)[-1000:]   # 1000 gói gần nhất
    # gói mới nhất hiển thị TRÊN CÙNG
    return recent[::-1]

@dash_app.callback(
    Output("btn-start","disabled"),
    Output("btn-stop","disabled"),
    Output("btn-save-sel","disabled"),
    Input("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def cb_buttons(sel, rows):
    if not rows or not sel:
        return False, True, True
    sid = rows[sel[0]]["id"]; s = SESSIONS.get(sid)
    if not s:
        return False, True, True
    running = (s.status == "running")
    start_dis = running
    stop_dis  = not running
    has_data = False
    try:
        if len(s.rows) > 0:
            has_data = True
        else:
            p = Path(s.pcap); has_data = (p.exists() and p.stat().st_size > 24)
    except Exception:
        has_data = False
    save_dis = not ((s.status == "finished") and has_data and not s.saved)
    return start_dis, stop_dis, save_dis

@dash_app.callback(
    Output("chart-src","figure"),
    Output("chart-dst","figure"),
    Output("chart-proto","figure"),
    Output("tbl-dns","data"),
    Output("tbl-beacon","data"),
    Input("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def cb_analysis(sel, rows):
    fig_empty = px.bar(title="(Chọn 1 session đã FINISHED)")
    if not rows or not sel:
        return fig_empty, fig_empty, fig_empty, [], []
    sid = rows[sel[0]]["id"]; s = SESSIONS.get(sid)
    if not s or s.status != "finished" or not s.analysis:
        return fig_empty, fig_empty, fig_empty, [], []
    data = s.analysis
    src = data.get("top_src", []); dst = data.get("top_dst", [])
    pro = data.get("protocols", []); dns = data.get("dns_top", [])
    bec = data.get("beacons", [])
    fig1 = px.bar(x=[k for k,_ in src], y=[v for _,v in src], title="Top Source IP")
    fig2 = px.bar(x=[k for k,_ in dst], y=[v for _,v in dst], title="Top Destination IP")
    fig3 = px.bar(x=[k for k,_ in pro], y=[v for _,v in pro], title="Top Protocols")
    dns_rows = [{"domain": d[0], "count": d[1]} for d in dns]
    return fig1, fig2, fig3, dns_rows, bec

# Redirect root → /dash/
@app.get("/")
def root():
    return RedirectResponse("/dash/")

# BOOT
def main():
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info", log_config=None)

if __name__ == "__main__":
    main()
