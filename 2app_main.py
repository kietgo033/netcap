import os
import csv
import json
import base64
import psutil
import signal
import shutil
import logging
import subprocess
from logging.config import dictConfig
from pathlib import Path
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from threading import Thread, Event, Lock
from collections import deque, defaultdict

from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse, RedirectResponse, PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.wsgi import WSGIMiddleware

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

import pyshark

# =========================
# CẤU HÌNH & THƯ MỤC
# =========================
ROOT = Path(__file__).parent
SESS_DIR = ROOT / "sessions"
SESS_DIR.mkdir(exist_ok=True)
LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(exist_ok=True)

TSHARK = os.environ.get("TSHARK_CMD", "tshark")
LOCAL_TZ = ZoneInfo("Asia/Ho_Chi_Minh")

# =========================
# LOGGING (ghi logs/app.log, append)
# =========================
dictConfig({
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "std": {"format": "%(asctime)s %(levelname)s [%(name)s] %(message)s",
                "datefmt": "%Y-%m-%d %H:%M:%S"}
    },
    "handlers": {
        "app_file": {
            "class": "logging.FileHandler",
            "level": "INFO",
            "formatter": "std",
            "filename": str(LOG_DIR / "app.log"),
            "encoding": "utf-8",
            "mode": "a",
        },
        "console": {
            "class": "logging.StreamHandler",
            "level": "INFO",
            "formatter": "std",
        },
    },
    "loggers": {
        "uvicorn":        {"handlers": ["app_file", "console"], "level": "INFO", "propagate": False},
        "uvicorn.error":  {"handlers": ["app_file", "console"], "level": "INFO", "propagate": False},
        "uvicorn.access": {"handlers": ["app_file", "console"], "level": "INFO", "propagate": False},
        "werkzeug":       {"handlers": ["app_file", "console"], "level": "INFO", "propagate": False},
    },
    "root": {"handlers": ["app_file", "console"], "level": "INFO"},
})
logger = logging.getLogger("netcap")
logger.info("Starting NetCapture v2 (FastAPI + Dash)")

# =========================
# AUTH BASIC (hardcode)
# =========================
ADMIN_USER = "admin"
ADMIN_PASS = "123456aA@"

def _check_basic_auth(request: Request) -> bool:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Basic "):
        return False
    try:
        raw = base64.b64decode(auth.split(" ", 1)[1]).decode("utf-8")
        user, pwd = raw.split(":", 1)
        return (user == ADMIN_USER and pwd == ADMIN_PASS)
    except Exception:
        return False

# Middleware chặn tất cả trừ /health
async def auth_middleware(request: Request, call_next):
    if request.url.path.startswith("/health"):
        return await call_next(request)
    if not _check_basic_auth(request):
        return Response(status_code=401, headers={"WWW-Authenticate": "Basic realm=netcap"}, content=b"Unauthorized")
    return await call_next(request)

# =========================
# FASTAPI APP
# =========================
app = FastAPI(title="NetCapture (FastAPI + Dash)")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
)
app.middleware("http")(auth_middleware)

# =========================
# TIỆN ÍCH
# =========================
def list_interfaces():
    return list(psutil.net_if_addrs().keys())

def fmt_local_time_from_epoch(epoch_str: str) -> str:
    try:
        ts = float(epoch_str)
        dt = datetime.fromtimestamp(ts, tz=LOCAL_TZ)
        return dt.strftime("%H:%M:%S.%f")[:-3]  # HH:MM:SS.mmm
    except Exception:
        return epoch_str

def pcap_path(sid: str) -> Path:
    return SESS_DIR / f"{sid}.pcap"

def meta_path(sid: str) -> Path:
    return SESS_DIR / f"{sid}.meta.json"

def analysis_path(sid: str) -> Path:
    return SESS_DIR / f"{sid}.analysis.json"

# =========================
# SESSION MODEL (in-memory)
# =========================
class CaptureSession:
    def __init__(self, sid: str, iface: str, bpf: str | None, duration: int | None, maxmb: int | None):
        self.id = sid
        self.iface = iface
        self.bpf = bpf
        self.duration = duration
        self.maxmb = maxmb
        self.start_time = datetime.utcnow().isoformat()
        self.end_time = None
        self.status = "starting"
        self.pcap = str(pcap_path(sid))
        self.proc: subprocess.Popen | None = None
        self.reader_thread: Thread | None = None
        self.stop_event = Event()
        self.lock = Lock()
        # live rows (No., Time, Source, Destination, Protocol, Length, Info)
        self.rows = deque(maxlen=5000)  # giữ tối đa 5000 dòng realtime
        self.last_no = 0
        self.analysis = None
        # stdout/stderr log riêng cho tshark:
        self.tshark_out = LOG_DIR / f"tshark_{sid}.out"
        self.tshark_err = LOG_DIR / f"tshark_{sid}.err"

    def to_dict(self):
        return {
            "id": self.id, "iface": self.iface, "status": self.status,
            "start_time": self.start_time, "end_time": self.end_time,
            "pcap": self.pcap, "bpf_filter": self.bpf,
            "duration_sec": self.duration, "max_file_mb": self.maxmb
        }

sessions: dict[str, CaptureSession] = {}

# =========================
# REALTIME STREAM: chạy 1 tiến trình tshark, vừa in field vừa ghi pcap
# =========================
FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "_ws.col.Protocol",
    "frame.len",
    "_ws.col.Info",
]

def build_tshark_cmd(s: CaptureSession):
    cmd = [TSHARK, "-i", s.iface,
           "-l",              # line-buffered stdout -> realtime
           "-P",              # print packets even when writing to file
           "-T", "fields",    # in field mode
           "-E", "header=y",
           "-E", "separator=\t",
           "-E", "quote=d"]
    for f in FIELDS:
        cmd += ["-e", f]
    # auto stop theo duration/filesize nếu cấu hình
    if s.maxmb:
        cmd += ["-a", f"filesize:{s.maxmb}"]
    if s.duration:
        cmd += ["-a", f"duration:{s.duration}"]
    if s.bpf:
        cmd += ["-f", s.bpf]
    # ghi pcap
    cmd += ["-w", s.pcap]
    return cmd

def reader_loop(s: CaptureSession):
    header_seen = False
    try:
        with open(s.tshark_out, "ab") as f_out, open(s.tshark_err, "ab") as f_err:
            proc = subprocess.Popen(
                build_tshark_cmd(s),
                stdout=subprocess.PIPE, stderr=f_err, bufsize=1, universal_newlines=True, encoding="utf-8", errors="replace"
            )
            s.proc = proc
            s.status = "running"
            logger.info(f"tshark started sid={s.id} pid={proc.pid} iface={s.iface}")

            # ghi thêm stdout vào file out để debug nếu muốn
            if proc.stdout is None:
                raise RuntimeError("tshark stdout is None")

            for line in proc.stdout:
                if s.stop_event.is_set():
                    break
                f_out.write(line.encode("utf-8", "ignore"))
                if not header_seen:
                    # bỏ dòng header
                    header_seen = True
                    continue
                parts = line.rstrip("\n").split("\t")
                # mapping fields theo thứ tự FIELDS
                try:
                    frame_no = int(parts[0]) if parts and parts[0].isdigit() else None
                    epoch = parts[1] if len(parts) > 1 else ""
                    eth_src = parts[2] if len(parts) > 2 else ""
                    eth_dst = parts[3] if len(parts) > 3 else ""
                    ip_src  = parts[4] if len(parts) > 4 else ""
                    ip_dst  = parts[5] if len(parts) > 5 else ""
                    ip6_src = parts[6] if len(parts) > 6 else ""
                    ip6_dst = parts[7] if len(parts) > 7 else ""
                    proto   = parts[8] if len(parts) > 8 else ""
                    length  = parts[9] if len(parts) > 9 else ""
                    info    = parts[10] if len(parts) > 10 else ""

                    src = ip_src or ip6_src or eth_src
                    dst = ip_dst or ip6_dst or eth_dst
                    timestr = fmt_local_time_from_epoch(epoch)

                    with s.lock:
                        s.last_no = frame_no or (s.last_no + 1)
                        s.rows.append({
                            "no": s.last_no,
                            "time": timestr,
                            "source": src,
                            "destination": dst,
                            "protocol": proto,
                            "length": length,
                            "info": info
                        })
                except Exception:
                    continue

            # kết thúc
            try:
                proc.terminate()
            except Exception:
                pass
    except Exception as e:
        logger.exception(f"reader_loop error sid={s.id}: {e}")
    finally:
        s.status = "finished"
        s.end_time = datetime.utcnow().isoformat()
        logger.info(f"tshark ended sid={s.id}")
        # phân tích sau khi dừng
        try:
            s.analysis = analyze_pcap(Path(s.pcap))
            with analysis_path(s.id).open("w", encoding="utf-8") as f:
                json.dump(s.analysis, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.exception(f"analyze error sid={s.id}: {e}")

# =========================
# PHÂN TÍCH PCAP (sau khi dừng)
# =========================
def analyze_pcap(pcap: Path) -> dict:
    cap = pyshark.FileCapture(str(pcap), keep_packets=False)
    top_src, top_dst, proto_count, dns_queries = defaultdict(int), defaultdict(int), defaultdict(int), defaultdict(int)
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

            top_src[src] += 1
            top_dst[dst] += 1
            proto = getattr(pkt, "highest_layer", "UNK")
            proto_count[proto] += 1

            if hasattr(pkt, "dns"):
                qname = getattr(pkt.dns, "qry_name", None)
                if qname:
                    dns_queries[qname] += 1

            pair_times[(src, dst)].append(ts)
        except Exception:
            continue
    cap.close()

    # Beacon heuristic
    import statistics
    beacons = []
    for (src, dst), times in pair_times.items():
        if len(times) < 5:
            continue
        times.sort()
        deltas = [round(times[i+1]-times[i], 2) for i in range(len(times)-1)]
        avg = sum(deltas)/len(deltas)
        stdev = statistics.pstdev(deltas)
        if stdev < max(1.0, 0.1*avg) and avg < 3600:
            beacons.append({
                "src": src, "dst": dst,
                "count": len(times),
                "avg_interval_sec": round(avg,2),
                "stdev_interval_sec": round(stdev,2)
            })

    return {
        "top_src": sorted(top_src.items(), key=lambda x:-x[1])[:10],
        "top_dst": sorted(top_dst.items(), key=lambda x:-x[1])[:10],
        "protocols": sorted(proto_count.items(), key=lambda x:-x[1])[:10],
        "dns_top": sorted(dns_queries.items(), key=lambda x:-x[1])[:20],
        "beacons": beacons
    }

# =========================
# LỊCH TỰ ĐỘNG 08:00–08:10
# =========================
scheduler = BackgroundScheduler(timezone=LOCAL_TZ)

def job_capture_8h():
    ifaces = list_interfaces()
    if not ifaces:
        logger.warning("No interfaces for scheduled capture")
        return
    start_session(ifaces[0], bpf=None, duration=600, maxmb=None)

scheduler.add_job(job_capture_8h, CronTrigger(hour=8, minute=0))
scheduler.start()

# =========================
# START/STOP & LƯU/LOAD META
# =========================
def save_meta(s: CaptureSession):
    with meta_path(s.id).open("w", encoding="utf-8") as f:
        json.dump(s.to_dict(), f, ensure_ascii=False, indent=2)

def load_existing():
    for m in SESS_DIR.glob("*.meta.json"):
        try:
            d = json.loads(m.read_text(encoding="utf-8"))
            sid = d["id"]
            s = CaptureSession(
                sid=sid, iface=d.get("iface",""), bpf=d.get("bpf_filter"),
                duration=d.get("duration_sec"), maxmb=d.get("max_file_mb")
            )
            s.start_time = d.get("start_time")
            s.end_time = d.get("end_time")
            s.status = d.get("status","finished")
            s.pcap = d.get("pcap", str(pcap_path(sid)))
            # nối analysis nếu đã có
            ap = analysis_path(sid)
            if ap.exists():
                s.analysis = json.loads(ap.read_text(encoding="utf-8"))
            sessions[sid] = s
        except Exception:
            continue

def start_session(iface: str, bpf: str | None, duration: int | None, maxmb: int | None) -> str:
    sid = datetime.utcnow().strftime("%Y%m%d%H%M%S") + "-" + str(os.getpid())
    s = CaptureSession(sid, iface, bpf, duration, maxmb)
    sessions[sid] = s
    save_meta(s)
    t = Thread(target=reader_loop, args=(s,), daemon=True)
    s.reader_thread = t
    t.start()
    return sid

def stop_session(sid: str):
    s = sessions.get(sid)
    if not s: raise KeyError("not found")
    s.stop_event.set()
    try:
        if s.proc and s.proc.poll() is None:
            # Terminate tshark
            s.proc.terminate()
    except Exception:
        pass
    s.status = "stopping"
    save_meta(s)

# =========================
# CLEANUP PCAP (giờ/lượng)
# =========================
def cleanup(retention_days=7, max_total_gb=10):
    now = datetime.utcnow()
    files = sorted(SESS_DIR.glob("*.pcap"), key=lambda p:p.stat().st_mtime)
    # xóa theo tuổi
    for f in files:
        mt = datetime.utcfromtimestamp(f.stat().st_mtime)
        if now - mt > timedelta(days=retention_days):
            try:
                ap = f.with_suffix(".analysis.json")
                mp = f.with_suffix(".meta.json")
                f.unlink(missing_ok=True)
                ap.unlink(missing_ok=True)
                mp.unlink(missing_ok=True)
            except Exception:
                pass
    # xóa theo tổng dung lượng
    def total_gb():
        return sum(p.stat().st_size for p in SESS_DIR.glob("*.pcap"))/(1024**3)
    files = sorted(SESS_DIR.glob("*.pcap"), key=lambda p:p.stat().st_mtime)
    while total_gb() > max_total_gb and files:
        f = files.pop(0)
        try:
            ap = f.with_suffix(".analysis.json")
            mp = f.with_suffix(".meta.json")
            f.unlink(missing_ok=True)
            ap.unlink(missing_ok=True)
            mp.unlink(missing_ok=True)
        except Exception:
            pass

scheduler.add_job(cleanup, "interval", hours=1)

# =========================
# API (bảo vệ bằng Basic)
# =========================
@app.get("/health")
def health():
    return {"ok": True}

@app.get("/api/interfaces")
def api_interfaces():
    return {"interfaces": list_interfaces()}

@app.post("/api/start")
async def api_start(req: Request):
    body = await req.json()
    iface = body.get("iface")
    if not iface: raise HTTPException(400, "iface is required")
    sid = start_session(iface, body.get("bpf_filter"), body.get("duration_sec"), body.get("max_file_mb"))
    return {"session_id": sid}

@app.post("/api/stop/{sid}")
def api_stop(sid: str):
    s = sessions.get(sid)
    if not s: raise HTTPException(404)
    stop_session(sid)
    return {"msg":"stopping"}

@app.get("/api/sessions")
def api_sessions():
    # cập nhật status finished nếu process đã thoát
    for s in sessions.values():
        if s.status in ("running", "stopping") and s.proc:
            if s.proc.poll() is not None:
                s.status = "finished"
                if not s.end_time:
                    s.end_time = datetime.utcnow().isoformat()
                save_meta(s)
    return [s.to_dict() for s in sessions.values()]

@app.get("/api/session/{sid}/pcap")
def api_pcap(sid: str):
    s = sessions.get(sid)
    if not s: raise HTTPException(404)
    p = Path(s.pcap)
    if not p.exists(): raise HTTPException(404, "pcap not found")
    return FileResponse(str(p), filename=p.name)

@app.get("/api/session/{sid}/stream")
def api_stream_rows(sid: str, after_no: int = 0, limit: int = 500):
    s = sessions.get(sid)
    if not s: raise HTTPException(404)
    with s.lock:
        rows = [r for r in list(s.rows) if r["no"] > after_no]
    return rows[-limit:]

@app.get("/api/session/{sid}/analysis")
def api_analysis(sid: str):
    s = sessions.get(sid)
    if not s: raise HTTPException(404)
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
    # fallback: phân tích ngay
    try:
        s.analysis = analyze_pcap(Path(s.pcap))
        with ap.open("w", encoding="utf-8") as f: json.dump(s.analysis, f, ensure_ascii=False, indent=2)
        return s.analysis
    except Exception as e:
        raise HTTPException(500, str(e))

# =========================
# DASH UI (đẹp hơn, có màu)
# =========================
from dash import Dash, html, dcc, Input, Output, State, dash_table
import plotly.express as px

dash_app = Dash(__name__, title="NetCapture", requests_pathname_prefix="/dash/")
app.mount("/dash", WSGIMiddleware(dash_app.server))

def dash_layout():
    btn_style_start = {"backgroundColor":"#22c55e","color":"white","border":"none",
                       "padding":"8px 12px","borderRadius":"8px","fontWeight":"600"}
    btn_style_stop  = {"backgroundColor":"#ef4444","color":"white","border":"none",
                       "padding":"8px 12px","borderRadius":"8px","fontWeight":"600"}
    card = {"border":"1px solid #ddd","borderRadius":"10px","padding":"12px","marginBottom":"12px","boxShadow":"0 1px 3px rgba(0,0,0,0.08)"}

    return html.Div([
        html.H2("NetCapture — Realtime Packet Capture (FastAPI + Dash)", style={"marginBottom":"4px"}),
        html.Div("Đăng nhập: admin / 123456aA@", style={"color":"#64748b","marginBottom":"12px"}),

        html.Div([
            html.Div([
                html.Label("Interface"),
                dcc.Dropdown(id="iface", options=[{"label":i,"value":i} for i in list_interfaces()],
                             value=(list_interfaces()[0] if list_interfaces() else None)),
            ], style={"width":"24%","display":"inline-block"}),
            html.Div([
                html.Label("BPF filter (tùy chọn)"),
                dcc.Input(id="bpf", placeholder="vd: tcp or udp or port 53", style={"width":"100%"}),
            ], style={"width":"35%","display":"inline-block","paddingLeft":"10px"}),
            html.Div([
                html.Label("Duration (sec)"),
                dcc.Input(id="duration", type="number", value=300, min=10, max=3600, step=10, style={"width":"100%"}),
            ], style={"width":"15%","display":"inline-block","paddingLeft":"10px"}),
            html.Div([
                html.Label("Max file (MB)"),
                dcc.Input(id="maxmb", type="number", placeholder="VD 100", style={"width":"100%"}),
            ], style={"width":"15%","display":"inline-block","paddingLeft":"10px"}),
            html.Div([
                html.Button("Start capture", id="btn-start", n_clicks=0, style=btn_style_start),
                html.Button("Stop selected", id="btn-stop", n_clicks=0, style={**btn_style_stop, "marginLeft":"8px"}),
            ], style={"marginTop":"8px"})
        ], style=card),

        html.Div([
            html.H4("Sessions"),
            dcc.Interval(id="tick-sess", interval=3000, n_intervals=0),
            dash_table.DataTable(
                id="tbl-sess",
                columns=[{"name":c,"id":c} for c in ("id","iface","status","start_time","end_time","pcap")],
                data=[],
                row_selectable="single",
                style_table={"overflowX":"auto","maxHeight":"240px","overflowY":"auto"},
                page_size=10
            ),
            html.Div(id="sess-msg", style={"marginTop":"6px","color":"#2563eb"})
        ], style=card),

        html.Div([
            html.H4("Live Packets (running session)"),
            dcc.Interval(id="tick-live", interval=1000, n_intervals=0),
            dash_table.DataTable(
                id="tbl-live",
                columns=[{"name":c,"id":c} for c in ("no","time","source","destination","protocol","length","info")],
                data=[], page_size=15, style_table={"maxHeight":"360px","overflowY":"auto"},
            )
        ], style=card),

        html.Div([
            html.H4("Analysis (sau khi session finished)"),
            html.Div([
                dcc.Graph(id="chart-src", style={"display":"inline-block","width":"33%"}),
                dcc.Graph(id="chart-dst", style={"display":"inline-block","width":"33%"}),
                dcc.Graph(id="chart-proto", style={"display":"inline-block","width":"33%"}),
            ]),
            html.Div([
                html.H4("Top DNS"),
                dash_table.DataTable(id="tbl-dns", columns=[{"name":"Domain","id":"domain"}, {"name":"Count","id":"count"}],
                                     data=[], page_size=10, style_table={"maxHeight":"220px","overflowY":"auto"})
            ], style={"marginTop":"8px"}),
            html.Div([
                html.H4("Beacon suspects"),
                dash_table.DataTable(
                    id="tbl-beacon",
                    columns=[{"name":c,"id":c} for c in ("src","dst","count","avg_interval_sec","stdev_interval_sec")],
                    data=[], page_size=10, style_table={"maxHeight":"220px","overflowY":"auto"})
            ], style={"marginTop":"8px"})
        ], style=card),
    ], style={"padding":"14px"})

dash_app.layout = dash_layout

# ----- Dash callbacks -----
@dash_app.callback(
    Output("tbl-sess","data"),
    Input("tick-sess","n_intervals")
)
def cb_refresh_sessions(_):
    # đọc trực tiếp in-memory (không gọi HTTP nữa)
    data = []
    for s in sessions.values():
        # cập nhật status nếu process đã thoát
        if s.status in ("running","stopping") and s.proc and s.proc.poll() is not None:
            s.status = "finished"
            if not s.end_time:
                s.end_time = datetime.utcnow().isoformat()
            save_meta(s)
        item = s.to_dict()
        item["pcap"] = os.path.basename(item["pcap"])
        data.append(item)
    # sort mới nhất lên đầu
    data.sort(key=lambda x: x["start_time"] or "", reverse=True)
    return data

@dash_app.callback(
    Output("sess-msg","children"),
    Input("btn-start","n_clicks"),
    State("iface","value"),
    State("bpf","value"),
    State("duration","value"),
    State("maxmb","value")
)
def cb_start(n, iface, bpf, duration, maxmb):
    if not n:
        return ""
    try:
        sid = start_session(iface, bpf, duration, maxmb)
        return f"Started session {sid}"
    except Exception as e:
        return f"Start failed: {e}"

@dash_app.callback(
    Output("btn-stop","children"),
    Input("btn-stop","n_clicks"),
    State("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def cb_stop(n, sel, rows):
    if not n:
        return "Stop selected"
    if not rows or sel is None or sel==[]:
        return "Stop selected"
    sid = rows[sel[0]]["id"]
    try:
        stop_session(sid)
        return "Stopped!"
    except Exception as e:
        return f"Stop error: {e}"

@dash_app.callback(
    Output("tbl-live","data"),
    Input("tick-live","n_intervals"),
    State("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def cb_live(_n, sel, rows):
    if not rows or sel is None or sel==[]:
        return []
    sid = rows[sel[0]]["id"]
    s = sessions.get(sid)
    if not s or s.status != "running":
        return []
    with s.lock:
        return list(s.rows)[-500:]  # trả tối đa 500 dòng gần nhất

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
    if not rows or sel is None or sel==[]:
        return fig_empty, fig_empty, fig_empty, [], []
    sid = rows[sel[0]]["id"]
    s = sessions.get(sid)
    if not s or s.status != "finished":
        return fig_empty, fig_empty, fig_empty, [], []
    data = s.analysis or {}
    src = data.get("top_src", [])
    dst = data.get("top_dst", [])
    pro = data.get("protocols", [])
    dns = data.get("dns_top", [])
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

# =========================
# BOOTSTRAP
# =========================
def main():
    # load session cũ (nếu có)
    load_existing()
    # chạy uvicorn
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="info", log_config=None)

if __name__ == "__main__":
    main()
