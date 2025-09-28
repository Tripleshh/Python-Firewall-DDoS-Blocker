import sys
import os
import json
import socket
import time
import platform
import ctypes
import traceback
import threading
import collections
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLineEdit, QLabel, QListWidget, QMessageBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QFileDialog, QSpinBox,
    QCheckBox, QSplitter, QListWidgetItem, QSystemTrayIcon, QMenu,
)
from PyQt6.QtGui import QAction
from PyQt6.QtWidgets import QSystemTrayIcon
from PyQt6.QtGui import QIcon
from PyQt6.QtCore import QThread, pyqtSignal, Qt, QTimer
from PyQt6.QtGui import QIcon
from PyQt6.QtCore import QThread, pyqtSignal, Qt, QTimer
from PyQt6.QtGui import QIcon
# Matplotlib embedding
from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure

# Defensive import for pydivert
try:
    import pydivert
except Exception:
    pydivert = None

# Optional GeoIP (commented - requires geoip2 and a local DB)
try:
    import geoip2.database
except Exception:
    geoip2 = None

# ---------- Integrated DDoS detector (adapted for this project) ----------
class DDoSDetector:
    """
    Lightweight rate-based DDoS detector suitable for integration with the GUI worker.
    - per-ip sliding window (default window 1s)
    - global sliding window
    - blacklist with expiry
    - runs a small background cleaner thread
    """
    def __init__(
        self,
        per_ip_threshold: int = 1000,
        per_ip_window: float = 1.0,
        global_threshold: int = 5000,
        global_window: float = 10.0,
        ban_time: int = 60,
        on_mitigation: callable = None,
        clean_interval: float = 2.0,
    ):
        self.per_ip_threshold = int(per_ip_threshold)
        self.per_ip_window = float(per_ip_window)
        self.global_threshold = int(global_threshold)
        self.global_window = float(global_window)
        self.ban_time = int(ban_time)
        self.on_mitigation = on_mitigation

        self.ip_timestamps = {}  # ip -> deque[timestamps]
        self.ip_lock = threading.Lock()
        self.global_timestamps = collections.deque()

        self.blacklist = {}  # ip -> unblock_timestamp
        self.blacklist_lock = threading.Lock()

        self._stop = threading.Event()
        self.clean_interval = float(clean_interval)
        self.clean_thread = threading.Thread(target=self._background_cleaner, daemon=True)
        self._started = False

    def start(self):
        if not self._started:
            self._stop.clear()
            self.clean_thread = threading.Thread(target=self._background_cleaner, daemon=True)
            self.clean_thread.start()
            self._started = True

    def stop(self):
        self._stop.set()
        self._started = False

    def set_ban_time(self, seconds: int):
        self.ban_time = int(seconds)

    def record_request(self, ip: str):
        if not ip:
            return
        now = time.time()
        # check blacklist
        with self.blacklist_lock:
            if ip in self.blacklist:
                if now < self.blacklist[ip]:
                    return  # already blocked
                else:
                    del self.blacklist[ip]
        # per-ip
        with self.ip_lock:
            dq = self.ip_timestamps.get(ip)
            if dq is None:
                dq = collections.deque()
                self.ip_timestamps[ip] = dq
            dq.append(now)
            limit = now - self.per_ip_window
            while dq and dq[0] < limit:
                dq.popleft()
            ip_count = len(dq)
        # global
        self.global_timestamps.append(now)
        g_limit = now - self.global_window
        while self.global_timestamps and self.global_timestamps[0] < g_limit:
            self.global_timestamps.popleft()
        global_count = len(self.global_timestamps)

        # checks
        if ip_count >= self.per_ip_threshold:
            reason = f'per_ip_rate_exceeded ({ip_count}/{self.per_ip_threshold} in {self.per_ip_window}s)'
            self._mitigate(ip, reason)
            return
        if global_count >= self.global_threshold:
            reason = f'global_rate_exceeded ({global_count}/{self.global_threshold} in {self.global_window}s)'
            # best effort: mitigate the offender ip
            self._mitigate(ip, reason)
            return

    def _mitigate(self, ip: str, reason: str):
        now = time.time()
        unblock_at = now + self.ban_time
        with self.blacklist_lock:
            self.blacklist[ip] = unblock_at
        try:
            if callable(self.on_mitigation):
                # callback should be robust; run in separate thread to avoid blocking
                try:
                    self.on_mitigation(ip, reason)
                except Exception:
                    # swallow callback exceptions
                    pass
        except Exception:
            pass

    def is_blocked(self, ip: str) -> bool:
        if not ip:
            return False
        with self.blacklist_lock:
            return ip in self.blacklist and time.time() < self.blacklist[ip]

    def unblock_ip(self, ip: str):
        with self.blacklist_lock:
            self.blacklist.pop(ip, None)

    def _background_cleaner(self):
        while not self._stop.is_set():
            now = time.time()
            # cleanup ip timestamps
            with self.ip_lock:
                stale = []
                for ip, dq in list(self.ip_timestamps.items()):
                    limit = now - self.per_ip_window
                    while dq and dq[0] < limit:
                        dq.popleft()
                    if not dq:
                        stale.append(ip)
                for ip in stale:
                    self.ip_timestamps.pop(ip, None)
            # cleanup blacklist
            with self.blacklist_lock:
                expired = [ip for ip, t in self.blacklist.items() if now >= t]
                for ip in expired:
                    self.blacklist.pop(ip, None)
            time.sleep(self.clean_interval)

# ---------- Constants & utils ----------
PROTOCOL_MAP = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
LOG_DIR = 'logs'
RULES_FILENAME = 'firewall_profile.json'

os.makedirs(LOG_DIR, exist_ok=True)

# Simple admin check for Windows
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False

# Simple helper to write JSON lines logs
def json_log(path, obj):
    try:
        obj['timestamp'] = datetime.utcnow().isoformat()
        with open(path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(obj, ensure_ascii=False) + '\n')
    except Exception as e:
        print(f"Logging failed: {e}")


# Rotating simple text log
def text_log(path, line, max_size=1024 * 1024):  # 1MB default
    try:
        if os.path.exists(path) and os.path.getsize(path) > max_size:
            os.rename(path, path + '.old')
        with open(path, 'a', encoding='utf-8') as f:
            f.write(line + '\n')
    except Exception as e:
        print(f"Log error: {e}")

# ---------- Worker thread ----------
class FirewallWorker(QThread):
    packet_signal = pyqtSignal(tuple)  # (time, src, sport, dst, dport, proto, action)
    status_signal = pyqtSignal(str)
    error_signal = pyqtSignal(str)
    stats_signal = pyqtSignal(int)  # packets per second
    top_talkers_signal = pyqtSignal(list)  # list of (ip, count)
    global_alarm_signal = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.running = False
        self.rules = []  # list of dicts: {'text':..., 'enabled':True, 'priority':int}
        self.whitelist = set(['127.0.0.1', '::1'])
        self.blacklist = set()
        self.domains = set()
        self.domain_ips = set()
        self.ddos_short = 1000
        self.ddos_long = 5000
        self.traffic = defaultdict(lambda: deque())
        self.unban_time = {}  # ip -> timestamp when to unban
        self.unban_cooldown = 60  # seconds before auto-unban
        self.packets_last_second = 0
        self._filter = 'tcp or udp'

        # top talkers aggregation
        self.per_sec_counts = defaultdict(int)
        self.top_window_seconds = 10

        # integrated detector
        self.detector = DDoSDetector(
            per_ip_threshold=self.ddos_short,
            per_ip_window=1.0,
            global_threshold=self.ddos_long,
            global_window=10.0,
            ban_time=self.unban_cooldown,
            on_mitigation=self._on_mitigation
        )

    # Config setters
    def set_rules(self, rules):
        self.rules = list(rules)

    def set_whitelist(self, wl):
        self.whitelist = set(wl)

    def set_blacklist(self, bl):
        self.blacklist = set(bl)

    def set_domains(self, ds):
        self.domains = set(ds)
        self._resolve_domains_async()

    def set_ddos(self, s, l):
        self.ddos_short = int(s); self.ddos_long = int(l)
        # update detector thresholds live
        self.detector.per_ip_threshold = int(self.ddos_short)
        self.detector.global_threshold = int(self.ddos_long)
        self.detector.per_ip_window = 1.0
        self.detector.global_window = 10.0
        self.detector.ban_time = self.unban_cooldown

    def set_ban_time(self, seconds: int):
        self.unban_cooldown = int(seconds)
        try:
            self.detector.set_ban_time(self.unban_cooldown)
        except Exception:
            pass

    def stop(self):
        self.running = False
        try:
            self.detector.stop()
        except Exception:
            pass
        self.wait(2000)

    def _protocol_name(self, p):
        try:
            return PROTOCOL_MAP.get(int(p), str(p))
        except Exception:
            return str(p)

    def _resolve_domains_async(self):
        # quick synchronous resolution; in real system run in background thread
        resolved = set()
        for d in self.domains:
            try:
                ips = socket.gethostbyname_ex(d)[2]
                for ip in ips:
                    resolved.add(ip)
            except Exception:
                continue
        self.domain_ips = resolved
        self.status_signal.emit(f'Resolved {len(resolved)} domain IPs')

    def run(self):
        # Basic prechecks
        if platform.system().lower() != 'windows':
            self.error_signal.emit('WinDivert/pydivert supported only on Windows')
            return
        if pydivert is None:
            self.error_signal.emit('pydivert not installed. pip install pydivert and ensure WinDivert is installed')
            return

        self.running = True
        self.status_signal.emit('Worker started')
        # start detector
        try:
            self.detector.start()
        except Exception:
            pass

        # bytes counters for stats
        pps_counter = 0
        second_start = time.time()

        # sliding window buffer for top talkers (store per-second buckets)
        buckets = collections.deque()
        buckets.append(defaultdict(int))

        try:
            with pydivert.WinDivert(self._filter) as w:
                w.max_packet_len = 0xffff
                while self.running:
                    try:
                        packet = w.recv()
                    except Exception as e:
                        self.error_signal.emit('WinDivert recv error: ' + str(e))
                        break

                    if not packet:
                        continue

                    now_ts = time.time()
                    # auto-unban expired IPs (for legacy blacklist set)
                    for ip, until in list(self.unban_time.items()):
                        if now_ts >= until:
                            self.unban_time.pop(ip, None)
                            if ip in self.blacklist:
                                self.blacklist.remove(ip)
                                self.status_signal.emit(f'Auto-unbanned {ip}')

                    src_ip = getattr(packet, 'src_addr', None)
                    dst_ip = getattr(packet, 'dst_addr', None)
                    src_port = getattr(packet, 'src_port', None)
                    dst_port = getattr(packet, 'dst_port', None)
                    proto = self._protocol_name(getattr(packet, 'protocol', '?'))
                    tstr = datetime.now().isoformat()
                    action = 'ACCEPT'

                    # stats
                    pps_counter += 1
                    # count per-second for top talkers
                    if src_ip:
                        self.per_sec_counts[src_ip] += 1
                        # also add to current bucket
                        buckets[-1][src_ip] += 1

                    if now_ts - second_start >= 1.0:
                        # finalize this second
                        self.packets_last_second = pps_counter
                        self.stats_signal.emit(self.packets_last_second)

                        # compute top talkers across sliding window
                        # maintain buckets deque length == top_window_seconds
                        buckets.append(defaultdict(int))
                        if len(buckets) > self.top_window_seconds:
                            buckets.popleft()
                        agg = defaultdict(int)
                        for b in buckets:
                            for ip, c in b.items():
                                agg[ip] += c
                        # get top 10
                        top = sorted(agg.items(), key=lambda x: -x[1])[:20]
                        self.top_talkers_signal.emit(top)

                        # global alarm: if packets exceed a high watermark, emit alarm
                        total_last_window = sum(agg.values())
                        if total_last_window >= max(10000, self.detector.global_threshold * 2):
                            self.global_alarm_signal.emit(f'GLOBAL DDOS ALARM: {total_last_window} pkts in last {self.top_window_seconds}s')

                        pps_counter = 0
                        second_start = now_ts

                    # whitelist/blacklist checks
                    if src_ip in self.whitelist or dst_ip in self.whitelist:
                        action = 'WHITELIST'
                        try:
                            w.send(packet)
                        except Exception:
                            pass
                        self.packet_signal.emit((tstr, src_ip, src_port, dst_ip, dst_port, proto, action))
                        json_log(os.path.join(LOG_DIR, 'events.jsonl'), {'time':tstr,'action':action,'src':src_ip,'dst':dst_ip,'proto':proto})
                        continue

                    # integrated detector check
                    try:
                        # feed detector
                        if self.ddos_short and self.ddos_long:
                            self.detector.record_request(src_ip)
                            if self.detector.is_blocked(src_ip):
                                action = 'DDOS_DROP'
                                # reflect into GUI-level blacklist set and schedule legacy unban tracking
                                self.blacklist.add(src_ip)
                                self.unban_time[src_ip] = now_ts + self.unban_cooldown
                                self.packet_signal.emit((tstr, src_ip, src_port, dst_ip, dst_port, proto, action))
                                json_log(os.path.join(LOG_DIR, 'blocks.jsonl'), {'time':tstr,'reason':'ddos','src':src_ip})
                                text_log(os.path.join(LOG_DIR, 'events.txt'), f'{tstr} - DDOS detected from {src_ip}')
                                continue
                    except Exception:
                        pass

                    if src_ip in self.blacklist or dst_ip in self.blacklist:
                        action = 'BLACKLIST_DROP'
                        self.packet_signal.emit((tstr, src_ip, src_port, dst_ip, dst_port, proto, action))
                        json_log(os.path.join(LOG_DIR, 'blocks.jsonl'), {'time':tstr,'reason':'blacklist','src':src_ip,'dst':dst_ip,'proto':proto})
                        continue

                    # domain block
                    if dst_ip in self.domain_ips:
                        action = f'BLOCK_DOMAIN({dst_ip})'
                        self.packet_signal.emit((tstr, src_ip, src_port, dst_ip, dst_port, proto, action))
                        json_log(os.path.join(LOG_DIR, 'blocks.jsonl'), {'time':tstr,'reason':'domain','dst':dst_ip,'src':src_ip})
                        continue

                    # apply ordered rules by priority
                    blocked = False
                    # sort rules by priority (higher first)
                    sorted_rules = sorted(self.rules, key=lambda r: -int(r.get('priority',0)))
                    for r in sorted_rules:
                        if not r.get('enabled', True):
                            continue
                        text = r.get('text','').strip().lower()
                        if not text:
                            continue
                        # textual matchers
                        if text == 'tcp' and proto.lower() == 'tcp':
                            action = f'RULE_DROP({text})'
                            blocked = True
                        elif text == 'udp' and proto.lower() == 'udp':
                            action = f'RULE_DROP({text})'
                            blocked = True
                        elif text.startswith('port:'):
                            try:
                                p = int(text.split(':',1)[1])
                                if p == src_port or p == dst_port:
                                    action = f'RULE_DROP(port:{p})'
                                    blocked = True
                            except Exception:
                                pass
                        elif ':' in text and text.count('.')==3:
                            # ip:port
                            try:
                                ip_part, port_part = text.split(':',1)
                                pp = int(port_part)
                                if (ip_part == src_ip and pp == src_port) or (ip_part == dst_ip and pp == dst_port):
                                    action = f'RULE_DROP({text})'
                                    blocked = True
                            except Exception:
                                pass
                        elif text.count('.')==3:
                            # ip
                            if text == src_ip or text == dst_ip:
                                action = f'RULE_DROP({text})'
                                blocked = True

                        if blocked:
                            self.packet_signal.emit((tstr, src_ip, src_port, dst_ip, dst_port, proto, action))
                            json_log(os.path.join(LOG_DIR, 'blocks.jsonl'), {'time':tstr,'reason':'rule','rule':text,'src':src_ip,'dst':dst_ip})
                            break

                    if blocked:
                        continue

                    # forward if not blocked
                    try:
                        w.send(packet)
                        self.packet_signal.emit((tstr, src_ip, src_port, dst_ip, dst_port, proto, action))
                        json_log(os.path.join(LOG_DIR, 'events.jsonl'), {'time':tstr,'action':action,'src':src_ip,'dst':dst_ip,'proto':proto})
                    except Exception as e:
                        self.error_signal.emit(f'Error sending packet: {e}')
                        text_log(os.path.join(LOG_DIR, "errors.txt"), f'{datetime.now()} - Send error: {e}\n{traceback.format_exc()}')
                        continue

        except Exception as e:
            self.error_signal.emit('Worker fatal: ' + str(e))
            text_log(os.path.join(LOG_DIR, 'errors.txt'), f'{datetime.now().isoformat()} - Fatal: {e}')
        finally:
            self.running = False
            try:
                self.detector.stop()
            except Exception:
                pass
            self.status_signal.emit('Worker stopped')

    # detector mitigation callback
    def _on_mitigation(self, ip, reason):
        tstr = datetime.now().isoformat()
        text_log(os.path.join(LOG_DIR, 'events.txt'), f'{tstr} - Mitigation: {ip} -> {reason}')
        json_log(os.path.join(LOG_DIR, 'blocks.jsonl'), {'time': tstr, 'reason': 'detector', 'src': ip, 'detail': reason, 'until': time.time() + self.unban_cooldown})
        try:
            self.blacklist.add(ip)
            self.undban_time[ip] = time.time() + self.undban_cooldown
            self.status_signal.emit(f'Detector blocked {ip} ({reason})')
        except Exception:
            pass
    # admin helpers
    def unban_all(self):
        # clear both worker-level blacklist and detector blacklist
        for ip in list(self.blacklist):
            try:
                self.blacklist.remove(ip)
            except Exception:
                pass
        # detector unblock
        try:
            with self.detector.blacklist_lock:
                for ip in list(self.detector.blacklist.keys()):
                    self.detector.unblock_ip(ip)
        except Exception:
            pass
        self.status_signal.emit('All bans cleared')

# ---------- Matplotlib canvas widget (global traffic) ----------
class TrafficCanvas(FigureCanvas):
    def __init__(self, parent=None, width=5, height=3, dpi=100):
        fig = Figure(figsize=(width, height), dpi=dpi)
        self.ax = fig.add_subplot(111)
        super().__init__(fig)
        self.setParent(parent)
        self.xdata = []
        self.ydata = []
        self._max_points = 120
        self.line, = self.ax.plot([], [])
        self.ax.set_title('Packets/sec (last 2 min)')
        self.ax.set_xlabel('Time')
        self.ax.set_ylabel('PPS')
        self.ax.grid(True)

    def add_point(self, value):
        t = datetime.now().strftime('%H:%M:%S')
        self.xdata.append(t)
        self.ydata.append(value)
        if len(self.xdata) > self._max_points:
            self.xdata.pop(0); self.ydata.pop(0)
        self.line.set_data(range(len(self.ydata)), self.ydata)
        self.ax.set_xlim(0, max(self._max_points, len(self.ydata)))
        self.ax.set_ylim(0, max(10, max(self.ydata) * 1.2))
        # update x ticks with labels only occasionally to avoid clutter
        if len(self.xdata) <= 20:
            self.ax.set_xticks(range(len(self.xdata)))
            self.ax.set_xticklabels(self.xdata, rotation=45, ha='right')
        else:
            step = max(1, len(self.xdata) // 10)
            self.ax.set_xticks(range(0, len(self.xdata), step))
            self.ax.set_xticklabels([self.xdata[i] for i in range(0, len(self.xdata), step)], rotation=45, ha='right')
        self.draw()

# ---------- Main GUI ----------
class FirewallGUI(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('Advanced Firewall — Pro')
        self.resize(1200, 800)

        icon_path = os.path.join(os.path.dirname(__file__), 'firewall.ico') if '__file__' in globals() else None
        if icon_path and os.path.exists(icon_path):
            self.setWindowIcon(QIcon(icon_path))

        # central layout
        central = QWidget()
        root = QVBoxLayout()

        # Top controls
        ctrl = QHBoxLayout()
        self.start_btn = QPushButton('Start Firewall')
        self.stop_btn = QPushButton('Stop Firewall')
        self.stop_btn.setEnabled(False)
        ctrl.addWidget(self.start_btn); ctrl.addWidget(self.stop_btn)

        self.save_profile_btn = QPushButton('Save Profile')
        self.load_profile_btn = QPushButton('Load Profile')
        ctrl.addWidget(self.save_profile_btn); ctrl.addWidget(self.load_profile_btn)

        root.addLayout(ctrl)

        # Splitter: left rules & lists, right logs & chart
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left panel
        left = QWidget(); left_l = QVBoxLayout()
        left_layout = QVBoxLayout(left)   
        left_layout.addLayout(left_l) 
        left_l.addWidget(QLabel('Rules (priority, enabled) — double-click to toggle enable'))
        self.rules_list = QListWidget()
        left_l.addWidget(self.rules_list)

        rule_row = QHBoxLayout()
        self.rule_input = QLineEdit(); self.rule_input.setPlaceholderText('tcp | udp | 192.168.1.5 | 10.0.0.5:443 | port:53')
        self.priority_spin = QSpinBox(); self.priority_spin.setRange(0, 100); self.priority_spin.setValue(10)
        self.enabled_cb = QCheckBox('Enabled'); self.enabled_cb.setChecked(True)
        self.add_rule_btn = QPushButton('Add Rule')
        rule_row.addWidget(self.rule_input); rule_row.addWidget(QLabel('Pri')); rule_row.addWidget(self.priority_spin); rule_row.addWidget(self.enabled_cb); rule_row.addWidget(self.add_rule_btn)
        left_l.addLayout(rule_row)

        self.remove_rule_btn = QPushButton('Remove Selected Rule')
        left_l.addWidget(self.remove_rule_btn)

        left_l.addWidget(QLabel('Whitelist'))
        self.wl_list = QListWidget(); left_l.addWidget(self.wl_list)
        wl_row = QHBoxLayout(); self.wl_input = QLineEdit(); self.wl_add = QPushButton('Add WL'); self.wl_remove = QPushButton('Remove WL')
        wl_row.addWidget(self.wl_input); wl_row.addWidget(self.wl_add); wl_row.addWidget(self.wl_remove)
        left_l.addLayout(wl_row)

        left_l.addWidget(QLabel('Blacklist (auto + manual)'))
        self.bl_list = QListWidget(); left_l.addWidget(self.bl_list)
        bl_row = QHBoxLayout(); self.bl_input = QLineEdit(); self.bl_add = QPushButton('Add BL'); self.bl_remove = QPushButton('Remove BL'); self.unban_all_btn = QPushButton('Unban All')
        bl_row.addWidget(self.bl_input); bl_row.addWidget(self.bl_add); bl_row.addWidget(self.bl_remove); bl_row.addWidget(self.unban_all_btn)
        left_l.addLayout(bl_row)

        # Ban time control
        left_l.addWidget(QLabel('Ban time (seconds) for auto-bans'))
        self.ban_spin = QSpinBox(); self.ban_spin.setRange(5, 86400); self.ban_spin.setValue(60)
        left_l.addWidget(self.ban_spin)

        # Domains
        left_l.addWidget(QLabel('Blocked Domains'))
        self.domains_list = QListWidget(); left_l.addWidget(self.domains_list)
        dom_row = QHBoxLayout(); self.dom_input = QLineEdit(); self.dom_add = QPushButton('Add Domain'); self.dom_remove = QPushButton('Remove Domain')
        dom_row.addWidget(self.dom_input); dom_row.addWidget(self.dom_add); dom_row.addWidget(self.dom_remove)
        left_l.addLayout(dom_row)

        splitter.addWidget(left)

        # Right panel: logs and chart
        right = QWidget(); right_l = QVBoxLayout(); right.setLayout(right_l)
        right_l.addWidget(QLabel('Live Packet Log'))
        self.table = QTableWidget(0,7)
        self.table.setHorizontalHeaderLabels(['Time','Src','Sport','Dst','Dport','Proto','Action'])
        hdr = self.table.horizontalHeader(); hdr.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        right_l.addWidget(self.table)

        # Chart
        self.chart = TrafficCanvas(self, width=6, height=3)
        right_l.addWidget(self.chart)

        # DDoS settings
        dd = QHBoxLayout(); dd.addWidget(QLabel('DDoS 1s:')); self.dd_short = QSpinBox(); self.dd_short.setRange(10,1000000); self.dd_short.setValue(1000); dd.addWidget(self.dd_short)
        dd.addWidget(QLabel('DDoS 10s:')); self.dd_long = QSpinBox(); self.dd_long.setRange(10,10000000); self.dd_long.setValue(5000); dd.addWidget(self.dd_long)
        self.ddos_enable_cb = QCheckBox('Enable DDoS Detection'); self.ddos_enable_cb.setChecked(True); dd.addWidget(self.ddos_enable_cb)
        right_l.addLayout(dd)

        # Top talkers
        right_l.addWidget(QLabel('Top Talkers (last 10s)'))
        self.top_table = QTableWidget(0,2)
        self.top_table.setHorizontalHeaderLabels(['IP','Packets'])
        th = self.top_table.horizontalHeader(); th.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch); th.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        right_l.addWidget(self.top_table)

        splitter.addWidget(right)
        splitter.setSizes([400,800])
        root.addWidget(splitter)

        central.setLayout(root)
        self.setCentralWidget(central)

        # system tray
        self.tray = None
        self._create_tray()

        # worker
        self.worker = FirewallWorker()

        # connect signals
        self.add_rule_btn.clicked.connect(self.add_rule)
        self.remove_rule_btn.clicked.connect(self.remove_rule)
        self.rules_list.itemDoubleClicked.connect(self.toggle_rule_enabled)

        self.wl_add.clicked.connect(self.add_wl); self.wl_remove.clicked.connect(self.remove_wl)
        self.bl_add.clicked.connect(self.add_bl); self.bl_remove.clicked.connect(self.remove_bl)
        self.dom_add.clicked.connect(self.add_domain); self.dom_remove.clicked.connect(self.remove_domain)

        self.start_btn.clicked.connect(self.start_fw); self.stop_btn.clicked.connect(self.stop_fw)
        self.save_profile_btn.clicked.connect(self.save_profile); self.load_profile_btn.clicked.connect(self.load_profile)

        self.unban_all_btn.clicked.connect(self.unban_all_clicked)
        self.ban_spin.valueChanged.connect(self.ban_time_changed)

        self.worker.packet_signal.connect(self.on_packet)
        self.worker.status_signal.connect(self.on_status)
        self.worker.error_signal.connect(self.on_error)
        self.worker.stats_signal.connect(self.on_stats)
        self.worker.top_talkers_signal.connect(self.on_top_talkers)
        self.worker.global_alarm_signal.connect(self.on_global_alarm)

        # chart updater timer fallback
        self.chart_timer = QTimer(); self.chart_timer.setInterval(1000); self.chart_timer.timeout.connect(lambda: None)
        self.chart_timer.start()

        # load previous profile if exists
        if os.path.exists(RULES_FILENAME):
            try:
                self.load_profile(RULES_FILENAME)
            except Exception:
                pass

    # ---------- Tray ----------
    def _create_tray(self):
        try:
            self.tray = QSystemTrayIcon(self)
            if self.windowIcon():
                self.tray.setIcon(self.windowIcon())
            else:
                self.tray.setIcon(QIcon())
            menu = QMenu()
            open_act = QAction('Open')
            open_act.triggered.connect(self.showNormal)
            quit_act = QAction('Quit')
            quit_act.triggered.connect(QApplication.quit)
            menu.addAction(open_act); menu.addAction(quit_act)
            self.tray.setContextMenu(menu)
            self.tray.show()
        except Exception:
            self.tray = None

    def show_notification(self, title, message, duration=5000):
        try:
            if self.tray:
                self.tray.showMessage(title, message, QSystemTrayIcon.MessageIcon.Information, duration)
        except Exception:
            pass

    # ---------- GUI actions ----------
    def add_rule(self):
        txt = self.rule_input.text().strip()
        if not txt:
            return
        pri = self.priority_spin.value()
        enabled = self.enabled_cb.isChecked()
        item = QListWidgetItem(f'[{pri}] {txt} ')
        item.setData(Qt.ItemDataRole.UserRole, {'text':txt,'priority':pri,'enabled':enabled})
        self.rules_list.addItem(item)
        self.rule_input.clear()

    def remove_rule(self):
        for it in self.rules_list.selectedItems():
            self.rules_list.takeItem(self.rules_list.row(it))

    def toggle_rule_enabled(self, item):
        data = item.data(Qt.ItemDataRole.UserRole) or {}
        data['enabled'] = not data.get('enabled', True)
        item.setData(Qt.ItemDataRole.UserRole, data)
        text = data['text']
        pri = data.get('priority',0)
        label = ('[X]' if not data['enabled'] else '[ ]') + f' [{pri}] {text}'
        item.setText(label)

    def add_wl(self):
        ip = self.wl_input.text().strip()
        if not ip: return
        self.wl_list.addItem(ip); self.wl_input.clear(); self.worker.whitelist.add(ip)

    def remove_wl(self):
        for it in self.wl_list.selectedItems():
            self.worker.whitelist.discard(it.text()); self.wl_list.takeItem(self.wl_list.row(it))

    def add_bl(self):
        ip = self.bl_input.text().strip()
        if not ip: return
        self.bl_list.addItem(ip); self.bl_input.clear(); self.worker.blacklist.add(ip)

    def remove_bl(self):
        for it in self.bl_list.selectedItems():
            self.worker.blacklist.discard(it.text()); self.bl_list.takeItem(self.bl_list.row(it))

    def add_domain(self):
        d = self.dom_input.text().strip()
        if not d: return
        self.domains_list.addItem(d); self.dom_input.clear(); self.worker.domains.add(d); self.worker._resolve_domains_async()

    def remove_domain(self):
        for it in self.domains_list.selectedItems():
            self.worker.domains.discard(it.text()); self.domains_list.takeItem(self.domains_list.row(it))

    def start_fw(self):
        if platform.system().lower() != 'windows':
            QMessageBox.critical(self, 'Platform', 'This program requires Windows and WinDivert')
            return
        if not is_admin():
            QMessageBox.critical(self, 'Admin', 'Please run the program as Administrator')
            return
        if pydivert is None:
            QMessageBox.critical(self, 'Dependency', 'pydivert not installed. pip install pydivert')
            return

        # collect rules
        rules = []
        for i in range(self.rules_list.count()):
            it = self.rules_list.item(i)
            data = it.data(Qt.ItemDataRole.UserRole) or {}
            rules.append({'text': data.get('text'), 'priority': data.get('priority',0), 'enabled': data.get('enabled', True)})
        self.worker.set_rules(rules)

        # lists
        wl = [self.wl_list.item(i).text() for i in range(self.wl_list.count())]
        bl = [self.bl_list.item(i).text() for i in range(self.bl_list.count())]
        domains = [self.domains_list.item(i).text() for i in range(self.domains_list.count())]
        self.worker.set_whitelist(wl); self.worker.set_blacklist(bl); self.worker.set_domains(domains)

        # ddos
        self.worker.set_ddos(self.dd_short.value(), self.dd_long.value())
        self.worker.set_ban_time(self.ban_spin.value())

        # enable/disable detector
        if not self.ddos_enable_cb.isChecked():
            try:
                self.worker.detector.stop()
            except Exception:
                pass
        else:
            try:
                self.worker.detector.start()
            except Exception:
                pass

        self.worker.start()
        self.start_btn.setEnabled(False); self.stop_btn.setEnabled(True)
        self.show_notification('Firewall', 'Firewall started')

    def stop_fw(self):
        self.worker.stop(); self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False)
        self.show_notification('Firewall', 'Firewall stopped')

    def unban_all_clicked(self):
        self.worker.unban_all()
        # clear GUI blacklist listbox
        self.bl_list.clear()

    def ban_time_changed(self, val):
        self.worker.set_ban_time(val)
        self.show_notification('Firewall', f'Ban time set to {val} seconds')

    def save_profile(self, filename=None):
        if filename is None:
            path, _ = QFileDialog.getSaveFileName(self, 'Save profile', RULES_FILENAME, 'JSON files (*.json)')
            if not path: return
        else:
            path = filename
        data = {
            'rules': [], 'whitelist': [], 'blacklist': [], 'domains': [], 'ddos': {'1s':self.dd_short.value(),'10s':self.dd_long.value(), 'ban_time': self.ban_spin.value()}
        }
        for i in range(self.rules_list.count()):
            it = self.rules_list.item(i); d = it.data(Qt.ItemDataRole.UserRole) or {}
            data['rules'].append(d)
        data['whitelist'] = [self.wl_list.item(i).text() for i in range(self.wl_list.count())]
        data['blacklist'] = [self.bl_list.item(i).text() for i in range(self.bl_list.count())]
        data['domains'] = [self.domains_list.item(i).text() for i in range(self.domains_list.count())]
        try:
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            QMessageBox.information(self, 'Saved', 'Profile saved')
        except Exception as e:
            QMessageBox.critical(self, 'Error', f'Failed to save: {e}')

    def load_profile(self, filename=None):
        if filename is None:
            path, _ = QFileDialog.getOpenFileName(self, 'Load profile', os.getcwd(), 'JSON files (*.json)')
            if not path: return
        else:
            path = filename
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            self.rules_list.clear(); self.wl_list.clear(); self.bl_list.clear(); self.domains_list.clear()
            for r in data.get('rules', []):
                text = r.get('text',''); pri = r.get('priority',0); en = r.get('enabled', True)
                it = QListWidgetItem(f'[{pri}] {text} ')
                it.setData(Qt.ItemDataRole.UserRole, {'text':text,'priority':pri,'enabled':en})
                self.rules_list.addItem(it)
            for w in data.get('whitelist',[]): self.wl_list.addItem(w)
            for b in data.get('blacklist',[]): self.bl_list.addItem(b)
            for d in data.get('domains',[]): self.domains_list.addItem(d)
            dd = data.get('ddos',{}); self.dd_short.setValue(dd.get('1s', self.dd_short.value())); self.dd_long.setValue(dd.get('10s', self.dd_long.value())); self.ban_spin.setValue(dd.get('ban_time', self.ban_spin.value()))
            QMessageBox.information(self, 'Loaded', 'Profile loaded')
        except Exception as e:
            QMessageBox.critical(self, 'Error', f'Failed to load profile: {e}')

    # ---------- Worker signal handlers ----------
    def on_packet(self, tup):
        row = self.table.rowCount(); self.table.insertRow(row)
        for i, v in enumerate(tup):
            it = QTableWidgetItem(str(v))
            if i == 6 and isinstance(v, str) and any(x in v for x in ('DROP','BLOCK','DDOS','RULE')):
                it.setForeground(Qt.GlobalColor.red)
            self.table.setItem(row, i, it)
        if self.table.rowCount() > 4000:
            self.table.removeRow(0)

    def on_status(self, s):
        print('STATUS:', s)
        # show small notification for important statuses
        if 'blocked' in s.lower() or 'ddos' in s.lower() or 'ban' in s.lower():
            self.show_notification('Firewall status', s)

    def on_error(self, s):
        QMessageBox.critical(self, 'Error', s)

    def on_stats(self, pps):
        # update chart
        try:
            self.chart.add_point(pps)
        except Exception:
            pass

    def on_top_talkers(self, top_list):
        try:
            # update top_table
            self.top_table.setRowCount(0)
            for ip, cnt in top_list:
                r = self.top_table.rowCount(); self.top_table.insertRow(r)
                self.top_table.setItem(r, 0, QTableWidgetItem(ip))
                self.top_table.setItem(r, 1, QTableWidgetItem(str(cnt)))
        except Exception:
            pass

    def on_global_alarm(self, msg):
        # show alarm prominently
        QMessageBox.warning(self, 'GLOBAL DDOS ALARM', msg)
        self.show_notification('GLOBAL DDOS ALARM', msg)

# ---------- Entry ----------
def main():
    app = QApplication(sys.argv)
    w = FirewallGUI()
    w.show()
    sys.exit(app.exec())

if __name__ == '__main__':
    main()
