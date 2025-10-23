import os
import json
import uuid
import psutil
import shutil
import subprocess
from pathlib import Path
from datetime import datetime, timedelta

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from zoneinfo import ZoneInfo

import pyshark

# Dash (frontend)
from dash import Dash, html, dcc, Input, Output, State, dash_table
import plotly.express as px
from starlette.middleware.wsgi import WSGIMiddleware
from fastapi.responses import RedirectResponse

# =========================
# CẤU HÌNH CƠ BẢN
# =========================
ROOT = Path(__file__).parent
SESS_DIR = ROOT / "sessions"
SESS_DIR.mkdir(exist_ok=True)

# Dùng env để custom lệnh tshark nếu cần
TSHARK = os.environ.get("TSHARK_CMD", "tshark")

TIMEZONE = ZoneInfo("Asia/Ho_Chi_Minh")


# In-memory registry (không dùng DB)
# Mỗi session có: id, iface, start_time, end_time, status, pcap, analysis(json), pid
sessions = {}

# =========================
# HÀM TIỆN ÍCH
# =========================
def _now_utc():
    return datetime.utcnow().isoformat()

def _pcap_path(session_id: str) -> Path:
    return SESS_DIR / f"{session_id}.pcap"

def _meta_path(session_id: str) -> Path:
    return SESS_DIR / f"{session_id}.meta.json"

def _analysis_path(session_id: str) -> Path:
    return SESS_DIR / f"{session_id}.analysis.json"

def list_interfaces():
    # tên interface theo Windows (Npcap) thường thấy như "Ethernet", "Wi-Fi"
    return list(psutil.net_if_addrs().keys())

def tshark_cmd(output_path: Path, iface: str, duration_sec: int | None, max_file_mb: int | None, bpf_filter: str | None):
    cmd = [TSHARK, "-i", iface, "-w", str(output_path)]
    # auto dừng theo thời lượng hoặc filesize
    if max_file_mb:
        cmd += ["-a", f"filesize:{max_file_mb}"]
    if duration_sec:
        cmd += ["-a", f"duration:{duration_sec}"]
    if bpf_filter:
        cmd += ["-f", bpf_filter]  # BPF filter
    return cmd

def analyze_pcap(pcap_path: Path) -> dict:
    # Phân tích nhẹ: top src/dst, top protocols, top DNS, beaconing đơn giản
    cap = pyshark.FileCapture(str(pcap_path), keep_packets=False)
    top_src, top_dst, proto_count, dns_queries = {}, {}, {}, {}
    pair_times = {}  # (src,dst) -> list timestamps

    for pkt in cap:
        try:
            ts = float(pkt.sniff_timestamp)

            if "IP" in pkt:
                src = pkt.ip.src
                dst = pkt.ip.dst
            elif "IPV6" in pkt:
                src = pkt.ipv6.src
                dst = pkt.ipv6.dst
            else:
                # Bắt tầng 2 không có IP? Bỏ qua ở thống kê IP
                continue

            top_src[src] = top_src.get(src, 0) + 1
            top_dst[dst] = top_dst.get(dst, 0) + 1

            proto = getattr(pkt, "highest_layer", "UNK")
            proto_count[proto] = proto_count.get(proto, 0) + 1

            if hasattr(pkt, "dns"):
                qname = getattr(pkt.dns, "qry_name", None)
                if qname:
                    dns_queries[qname] = dns_queries.get(qname, 0) + 1

            pair = (src, dst)
            pair_times.setdefault(pair, []).append(ts)

        except Exception:
            continue

    cap.close()

    # beacon detection heuristic
    import statistics
    beacons = []
    for pair, times in pair_times.items():
        if len(times) < 5:
            continue
        times.sort()
        deltas = [round(times[i+1] - times[i], 2) for i in range(len(times)-1)]
        avg = sum(deltas)/len(deltas)
        stdev = statistics.pstdev(deltas)
        # Heuristic: khoảng lặp ổn định + không quá dài
        if stdev < max(1.0, 0.1 * avg) and avg < 3600:
            beacons.append({
                "src": pair[0], "dst": pair[1],
                "count": len(times),
                "avg_interval_sec": round(avg, 2),
                "stdev_interval_sec": round(stdev, 2)
            })

    return {
        "top_src": sorted(top_src.items(), key=lambda x: -x[1])[:10],
        "top_dst": sorted(top_dst.items(), key=lambda x: -x[1])[:10],
        "protocols": sorted(proto_count.items(), key=lambda x: -x[1])[:10],
        "dns_top": sorted(dns_queries.items(), key=lambda x: -x[1])[:20],
        "beacons": beacons
    }

def save_session_meta(session_id: str):
    s = sessions.get(session_id)
    if not s: return
    with _meta_path(session_id).open("w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=2)

def load_existing_sessions():
    # Khởi động lại server: đọc lại meta cũ (status đặt "finished" nếu thấy có analysis)
    for meta_file in SESS_DIR.glob("*.meta.json"):
        data = json.loads(meta_file.read_text(encoding="utf-8"))
        sid = data["id"]
        # Đính kèm analysis nếu đã có
        a_path = _analysis_path(sid)
        if a_path.exists():
            try:
                data["analysis"] = json.loads(a_path.read_text(encoding="utf-8"))
                data["status"] = data.get("status", "finished")
            except Exception:
                pass
        sessions[sid] = data

def stop_proc(pid: int):
    try:
        import psutil
        p = psutil.Process(pid)
        p.terminate()
    except Exception:
        pass

# =========================
# FASTAPI BACKEND
# =========================
app = FastAPI(title="NetCapture (FastAPI + Dash)")

# Cho phép gọi từ Dash nội bộ
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"],
)

@app.get("/api/interfaces")
def api_interfaces():
    return {"interfaces": list_interfaces()}

@app.post("/api/start")
def api_start(req: dict):
    """
    JSON body: {
      "iface": "Ethernet",
      "bpf_filter": "tcp or udp",    (optional)
      "duration_sec": 600,           (optional)
      "max_file_mb": 100             (optional)
    }
    """
    iface = req.get("iface")
    if not iface:
        raise HTTPException(400, "iface is required")
    duration = int(req.get("duration_sec")) if req.get("duration_sec") else None
    max_mb = int(req.get("max_file_mb")) if req.get("max_file_mb") else None
    bpf = req.get("bpf_filter")

    sid = str(uuid.uuid4())
    pcap = _pcap_path(sid)
    cmd = tshark_cmd(pcap, iface, duration, max_mb, bpf)

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError:
        raise HTTPException(500, "Không tìm thấy 'tshark'. Hãy đảm bảo Wireshark/TShark đã cài và có trong PATH.")

    sessions[sid] = {
        "id": sid,
        "iface": iface,
        "start_time": _now_utc(),
        "pcap": str(pcap),
        "pid": proc.pid,
        "status": "running",
        "cmd": cmd,
        "bpf_filter": bpf,
        "duration_sec": duration,
        "max_file_mb": max_mb,
    }
    save_session_meta(sid)
    return {"session_id": sid, "pid": proc.pid}

@app.post("/api/stop/{session_id}")
def api_stop(session_id: str):
    s = sessions.get(session_id)
    if not s: raise HTTPException(404, "Session not found")
    if s.get("status") != "running": return {"msg": "not running"}
    stop_proc(s["pid"])
    s["status"] = "stopping"
    save_session_meta(session_id)
    return {"msg": "stopping"}

@app.get("/api/sessions")
def api_sessions():
    # cập nhật trạng thái process nếu đã kết thúc
    for sid, s in list(sessions.items()):
        if s.get("status") in ("running", "stopping"):
            try:
                p = psutil.Process(s["pid"])
                if not p.is_running():
                    s["status"] = "finished"
                    s["end_time"] = _now_utc()
                    save_session_meta(sid)
            except Exception:
                # process không còn
                s["status"] = "finished"
                s["end_time"] = _now_utc()
                save_session_meta(sid)
    return list(sessions.values())

@app.get("/api/session/{session_id}/pcap")
def api_download_pcap(session_id: str):
    s = sessions.get(session_id)
    if not s: raise HTTPException(404)
    path = Path(s["pcap"])
    if not path.exists(): raise HTTPException(404, "pcap not found")
    return FileResponse(str(path), filename=path.name)

@app.get("/api/session/{session_id}/analysis")
def api_analysis(session_id: str):
    s = sessions.get(session_id)
    if not s: raise HTTPException(404)
    # nếu đã có cache analysis file thì trả luôn
    a_path = _analysis_path(session_id)
    if a_path.exists():
        try:
            return JSONResponse(json.loads(a_path.read_text(encoding="utf-8")))
        except Exception:
            pass
    # nếu session còn chạy, từ chối
    if s.get("status") in ("running", "stopping"):
        raise HTTPException(400, "Session đang chạy. Hãy dừng trước khi phân tích.")
    # phân tích
    res = analyze_pcap(Path(s["pcap"]))
    with a_path.open("w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    s["analysis"] = res
    save_session_meta(session_id)
    return res

@app.get("/api/session/{session_id}/packet/{frame}/json")
def api_packet_json(session_id: str, frame: int):
    s = sessions.get(session_id)
    if not s: raise HTTPException(404)
    pcap = s["pcap"]
    # dùng tshark output JSON cho 1 frame
    cmd = [TSHARK, "-r", pcap, "-Y", f"frame.number=={frame}", "-T", "json", "-c", "1"]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT)
        return JSONResponse(json.loads(out.decode("utf-8") or "[]"))
    except subprocess.CalledProcessError as e:
        raise HTTPException(500, f"tshark error: {e.output.decode('utf-8', 'ignore')}")

@app.get("/api/session/{session_id}/packet/{frame}/hexdump")
def api_packet_hex(session_id: str, frame: int):
    s = sessions.get(session_id)
    if not s: raise HTTPException(404)
    pcap = s["pcap"]
    cmd = [TSHARK, "-r", pcap, "-Y", f"frame.number=={frame}", "-x", "-c", "1"]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT)
        return HTMLResponse(f"<pre>{out.decode('utf-8','ignore')}</pre>")
    except subprocess.CalledProcessError as e:
        raise HTTPException(500, f"tshark error: {e.output.decode('utf-8', 'ignore')}")

# =========================
# LỊCH TỰ ĐỘNG 8:00–8:10 HẰNG NGÀY
# =========================
scheduler = BackgroundScheduler(timezone=TIMEZONE)

def job_capture_8h():
    # Bắt 10 phút = 600s, interface mặc định: card đầu tiên
    ifaces = list_interfaces()
    if not ifaces:
        return
    iface = ifaces[0]
    req = {"iface": iface, "duration_sec": 600, "bpf_filter": None, "max_file_mb": None}
    try:
        api_start(req)
    except Exception:
        pass

# chạy lúc 08:00 hằng ngày (giờ VN)
scheduler.add_job(job_capture_8h, CronTrigger(hour=8, minute=0))
scheduler.start()

# =========================
# DỌN RÁC: xóa file cũ > 7 ngày hoặc tổng > 10GB
# =========================
def cleanup(retention_days=7, max_total_gb=10):
    now = datetime.utcnow()
    files = sorted(SESS_DIR.glob("*.pcap"), key=lambda p: p.stat().st_mtime)
    # Xóa theo tuổi
    for f in files:
        mtime = datetime.utcfromtimestamp(f.stat().st_mtime)
        if now - mtime > timedelta(days=retention_days):
            try:
                f.unlink()
                ap = f.with_suffix(".analysis.json")
                mp = f.with_suffix(".meta.json")
                if ap.exists(): ap.unlink(missing_ok=True)
                if mp.exists(): mp.unlink(missing_ok=True)
            except Exception:
                pass
    # Xóa theo tổng dung lượng
    def total_gb():
        return sum(p.stat().st_size for p in SESS_DIR.glob("*.pcap")) / (1024**3)
    while total_gb() > max_total_gb and files:
        f = files.pop(0)
        try:
            f.unlink()
        except Exception:
            pass

scheduler.add_job(cleanup, "interval", hours=1)

# =========================
# DASH (FRONTEND) – mount vào FastAPI
# =========================
# Khởi động: nạp session cũ
load_existing_sessions()

#dash_app = Dash(__name__, server=app, routes_pathname_prefix="/")

# Tạo Dash (không truyền server=app)
dash_app = Dash(
    __name__,
    title="NetCapture",
    requests_pathname_prefix="/dash/"   # prefix URL cho Dash
)

# ... dash_app.layout = ..., callbacks ...

# Mount Dash (Flask) vào FastAPI
app.mount("/dash", WSGIMiddleware(dash_app.server))



dash_app.title = "NetCapture"

def layout():
    return html.Div([
        html.H2("NetCapture — FastAPI + Dash (Windows/TShark)"),
        html.Div([
            html.Div([
                html.Label("Interface"),
                dcc.Dropdown(id="iface", options=[{"label": i, "value": i} for i in list_interfaces()],
                             value=(list_interfaces()[0] if list_interfaces() else None)),
            ], style={"width": "24%", "display": "inline-block", "verticalAlign": "top"}),
            html.Div([
                html.Label("BPF filter (tùy chọn)"),
                dcc.Input(id="bpf", placeholder="vd: tcp or udp or port 53", style={"width": "100%"}),
            ], style={"width": "35%", "display": "inline-block", "paddingLeft": "10px"}),
            html.Div([
                html.Label("Duration (sec)"),
                dcc.Input(id="duration", type="number", value=300, min=10, max=3600, step=10, style={"width": "100%"}),
            ], style={"width": "15%", "display": "inline-block", "paddingLeft": "10px"}),
            html.Div([
                html.Label("Max file (MB)"),
                dcc.Input(id="maxmb", type="number", placeholder="VD 100", style={"width": "100%"}),
            ], style={"width": "15%", "display": "inline-block", "paddingLeft": "10px"}),
            html.Div([
                html.Button("Start capture", id="btn-start", n_clicks=0, style={"width":"49%"}),
                html.Button("Stop selected", id="btn-stop", n_clicks=0, style={"width":"49%", "marginLeft":"2%"}),
            ], style={"marginTop":"10px"})
        ], style={"border":"1px solid #ddd","padding":"10px","borderRadius":"8px","marginBottom":"12px"}),

        html.Div([
            html.H4("Sessions"),
            dcc.Interval(id="tick", interval=3000, n_intervals=0),
            dash_table.DataTable(
                id="tbl-sess",
                columns=[
                    {"name":"ID","id":"id"},
                    {"name":"Iface","id":"iface"},
                    {"name":"Status","id":"status"},
                    {"name":"Start","id":"start_time"},
                    {"name":"End","id":"end_time"},
                    {"name":"PCAP","id":"pcap"},
                ],
                data=[],
                row_selectable="single",
                style_table={"overflowX":"auto","maxHeight":"260px","overflowY":"auto"},
                page_size=10
            ),
            html.Div(id="actions", style={"marginTop":"8px"})
        ], style={"border":"1px solid #ddd","padding":"10px","borderRadius":"8px","marginBottom":"12px"}),

        html.Div([
            html.H4("Analysis (Top charts)"),
            html.Div([
                dcc.Graph(id="chart-src", style={"display":"inline-block","width":"33%"}),
                dcc.Graph(id="chart-dst", style={"display":"inline-block","width":"33%"}),
                dcc.Graph(id="chart-proto", style={"display":"inline-block","width":"33%"}),
            ]),
            html.Div([
                html.H4("Top DNS"),
                dash_table.DataTable(id="tbl-dns", columns=[{"name":"Domain","id":"domain"}, {"name":"Count","id":"count"}],
                                     data=[], page_size=10, style_table={"maxHeight":"240px","overflowY":"auto"})
            ], style={"marginTop":"10px"}),
            html.Div([
                html.H4("Beacon suspects"),
                dash_table.DataTable(id="tbl-beacon",
                    columns=[{"name":c,"id":c} for c in ("src","dst","count","avg_interval_sec","stdev_interval_sec")],
                    data=[], page_size=10, style_table={"maxHeight":"240px","overflowY":"auto"})
            ], style={"marginTop":"10px"})
        ], style={"border":"1px solid #ddd","padding":"10px","borderRadius":"8px"})
    ], style={"padding":"10px"})

dash_app.layout = layout

# ----- Callbacks -----

@dash_app.callback(
    Output("tbl-sess","data"),
    Input("tick","n_intervals")
)
def refresh_sessions(_):
    import requests
    try:
        r = requests.get("http://127.0.0.1:8000/api/sessions", timeout=3)
        if r.ok:
            data = r.json()
            # Hiển thị gọn pcap
            for s in data:
                s["pcap"] = os.path.basename(s.get("pcap",""))
            return data
    except Exception:
        pass
    return []

@dash_app.callback(
    Output("actions","children"),
    Input("btn-start","n_clicks"),
    State("iface","value"),
    State("bpf","value"),
    State("duration","value"),
    State("maxmb","value")
)
def start_capture(n, iface, bpf, duration, maxmb):
    if not n:
        return ""
    import requests
    body = {"iface": iface, "bpf_filter": bpf, "duration_sec": duration, "max_file_mb": maxmb}
    try:
        r = requests.post("http://127.0.0.1:8000/api/start", json=body, timeout=5)
        if r.ok:
            sid = r.json().get("session_id")
            return html.Div(f"Started session {sid}")
        else:
            return html.Div(f"Start failed: {r.text}", style={"color":"red"})
    except Exception as e:
        return html.Div(f"Start error: {e}", style={"color":"red"})

@dash_app.callback(
    Output("chart-src","figure"),
    Output("chart-dst","figure"),
    Output("chart-proto","figure"),
    Output("tbl-dns","data"),
    Output("tbl-beacon","data"),
    Input("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def show_analysis(sel, rows):
    import requests
    fig_empty = px.bar(title="(chọn 1 session đã FINISHED)")
    if not rows or sel is None or sel == []:
        return fig_empty, fig_empty, fig_empty, [], []
    row = rows[sel[0]]
    sid = row["id"]
    try:
        r = requests.get(f"http://127.0.0.1:8000/api/session/{sid}/analysis", timeout=10)
        if not r.ok:
            return fig_empty, fig_empty, fig_empty, [], []
        data = r.json()
        src = data.get("top_src", [])
        dst = data.get("top_dst", [])
        pro = data.get("protocols", [])
        dns = data.get("dns_top", [])
        bec = data.get("beacons", [])

        fig1 = px.bar(x=[s[0] for s in src], y=[s[1] for s in src], title="Top Source IP")
        fig2 = px.bar(x=[d[0] for d in dst], y=[d[1] for d in dst], title="Top Destination IP")
        fig3 = px.bar(x=[p[0] for p in pro], y=[p[1] for p in pro], title="Top Protocols")
        dns_rows = [{"domain": d[0], "count": d[1]} for d in dns]
        return fig1, fig2, fig3, dns_rows, bec
    except Exception:
        return fig_empty, fig_empty, fig_empty, [], []

@dash_app.callback(
    Output("btn-stop","children"),
    Input("btn-stop","n_clicks"),
    State("tbl-sess","selected_rows"),
    State("tbl-sess","data")
)
def stop_selected(n, sel, rows):
    if not n:
        return "Stop selected"
    import requests
    if not rows or sel is None or sel==[]:
        return "Stop selected"
    sid = rows[sel[0]]["id"]
    try:
        r = requests.post(f"http://127.0.0.1:8000/api/stop/{sid}", timeout=5)
        return "Stopped!" if r.ok else f"Stop failed: {r.text}"
    except Exception as e:
        return f"Stop error: {e}"

# Trang root → redirect sang Dash
#@app.get("/")
#def root():
#    return HTMLResponse('<meta http-equiv="refresh" content="0; url=/"/>')


# ---- route gốc: redirect sang /dash/ ----
@app.get("/")
def root():
    return RedirectResponse("/dash/")

# =========================
# CHẠY APP
# =========================
if __name__ == "__main__":
    import uvicorn
    # Mẹo: mở tường lửa Windows cho 8000 nếu cần truy cập từ LAN
    uvicorn.run(app, host="0.0.0.0", port=8000)
