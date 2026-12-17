"""NetFinder window: 'Find device' and 'IP scanner' tabs."""
import csv
import ipaddress
import os
import queue
import re
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import (REPO, __version__, listen, netinfo, pktcap, scanner, settings, shortcut,
               subnets, theme, updater, winapi, window_state)

ACCENT = "#0f766e"  # teal: this program's own colour
ACCENT_LIGHT = "#2dd4bf"
# Find device search length: label -> seconds (None = until Stop is pressed)
FIND_LENGTHS = {"1 min": 60, "2 min": 120, "5 min": 300, "until stopped": None}
FIND_HINT = "Connect the device with a cable, choose the adapter and press Find device."


def _make_icon(root):
    """The window icon: icon.ico from the program folder, else a drawn copy of it."""
    ico = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "icon.ico")
    if os.path.exists(ico):
        try:
            root.iconbitmap(default=ico)
            return None
        except tk.TclError:
            pass
    size = 32
    img = tk.PhotoImage(width=size, height=size)
    img.put(ACCENT, to=(0, 0, size, size))
    white = "#ffffff"
    img.put(white, to=(15, 8, 17, 24))     # trunk
    img.put(white, to=(8, 22, 24, 24))     # bar
    img.put(white, to=(8, 22, 10, 26))
    img.put(white, to=(22, 22, 24, 26))
    for x, y in ((12, 4), (5, 25), (19, 25)):
        img.put(white, to=(x, y, x + 8, y + 5))
    root.iconphoto(True, img)
    return img


_NUMBER = re.compile(r"^<?\s*(\d+(?:\.\d+)?)")


def artnet_note(ip):
    """Art-Net networks are /8 (2.x.x.x or 10.x.x.x): advise a matching PC address."""
    first = ip.split(".")[0]
    pc = f"{first}.0.0.250" if ip != f"{first}.0.0.250" else f"{first}.0.0.249"
    return f"Art-Net device. To reach it, give the PC e.g. {pc} / 255.0.0.0."


def sort_key(value):
    """Sort key for a table cell: IP addresses and numbers by value.

    Returns (group, number, text): group -1 = empty (the lowest value, so empty
    cells come first when ascending and last when reversed), 0 = IPv4 address,
    1 = starts with a number ("12 ms", "<1 ms", "14", "11:42:10"), 2 = other text.
    """
    text = str(value).strip()
    if not text:
        return (-1, 0.0, "")
    try:
        return (0, float(int(ipaddress.IPv4Address(text))), "")
    except ValueError:
        pass
    m = _NUMBER.match(text)
    if m:
        number = float(m[1])
        if text.startswith("<"):
            number -= 0.5  # "<1 ms" sorts before "1 ms"
        return (1, number, text.lower())
    return (2, 0.0, text.lower())


class Table(ttk.Frame):
    """A Treeview with a scrollbar. Click a column heading to sort by it, again to reverse.

    Starts sorted by the first column (IP address). Rows added or changed later
    are put in order shortly after (sorting is batched, so a busy search stays fast).
    """

    def __init__(self, parent, columns):
        super().__init__(parent)
        self.columns = [c for c, _, _ in columns]
        self.titles = {c: t for c, t, _ in columns}
        self.tree = ttk.Treeview(self, columns=self.columns, show="headings",
                                 selectmode="browse")
        for col, title, width in columns:
            self.tree.heading(col, text=title, command=lambda c=col: self.sort_by(c))
            self.tree.column(col, width=width, stretch=col == columns[-1][0])
        bar = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=bar.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        self.sort_col = self.columns[0]
        self.reverse = False
        self._resort_pending = False
        self._show_arrows()
        # Lines between the columns. A Treeview cannot draw them, so thin frames
        # are laid over it and moved when the window or a column is resized.
        self._lines = []
        self._lines_pending = False
        self.tree.bind("<Configure>", lambda e: self.refresh_lines(), add="+")
        self.tree.bind("<B1-Motion>", lambda e: self.refresh_lines(), add="+")
        self.tree.bind("<ButtonRelease-1>", lambda e: self.refresh_lines(), add="+")

    def refresh_lines(self):
        if not self._lines_pending:
            self._lines_pending = True
            self.after_idle(self._draw_lines)

    def _draw_lines(self):
        self._lines_pending = False
        if not self.winfo_exists():
            return
        colour = theme.grid_colour()
        x, xs = 0, []
        for col in self.columns[:-1]:
            x += int(self.tree.column(col, "width"))
            xs.append(x)
        while len(self._lines) < len(xs):
            self._lines.append(tk.Frame(self.tree, width=1, highlightthickness=0, bd=0))
        for line, x in zip(self._lines, xs):
            line.configure(bg=colour)
            line.place(x=x - 1, y=0, width=1, relheight=1)

    def sort_by(self, col):
        """Heading clicked: sort by this column, or reverse it if it already is."""
        if col == self.sort_col:
            self.reverse = not self.reverse
        else:
            self.sort_col, self.reverse = col, False
        self._show_arrows()
        self.resort()

    def _show_arrows(self):
        for col in self.columns:
            arrow = (" \u25bc" if self.reverse else " \u25b2") if col == self.sort_col else ""
            self.tree.heading(col, text=self.titles[col] + arrow)

    def resort(self):
        self._resort_pending = False
        if not self.winfo_exists():
            return
        first = self.columns[0]

        def cell(iid, col):
            return sort_key(self.tree.set(iid, col))

        # Ties are broken by IP address.
        ordered = sorted(self.tree.get_children(),
                         key=lambda r: (cell(r, self.sort_col), cell(r, first)),
                         reverse=self.reverse)
        for pos, iid in enumerate(ordered):
            if self.tree.index(iid) != pos:
                self.tree.move(iid, "", pos)

    def _schedule_resort(self):
        if not self._resort_pending:
            self._resort_pending = True
            self.after(150, self.resort)

    def clear(self):
        self.tree.delete(*self.tree.get_children())

    def put(self, iid, sort_ip, values):  # noqa: ARG002 - sort_ip kept for callers
        if self.tree.exists(iid):
            if tuple(str(v) for v in self.tree.item(iid, "values")) == tuple(str(v) for v in values):
                return
            self.tree.item(iid, values=values)
        else:
            self.tree.insert("", "end", iid=iid, values=values)
        self._schedule_resort()

    def selected_ip(self):
        sel = self.tree.selection()
        if not sel:
            return None
        ip = str(self.tree.item(sel[0], "values")[0])
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            return None
        return ip


class App:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.adapters = []
        self.admin = winapi.is_admin()
        root.title("NetFinder" + ("  (administrator)" if self.admin else ""))
        root.minsize(760, 460)
        self.window = window_state.WindowState(root)
        self.window.restore()
        root.protocol("WM_DELETE_WINDOW", self.close)
        self._icon = _make_icon(root)

        self.dark = theme.load_dark()
        theme.apply(root, self.dark, ACCENT_LIGHT)

        tabs = ttk.Notebook(root)
        tabs.pack(fill="both", expand=True, padx=8, pady=(8, 0))
        self.find_tab = ttk.Frame(tabs, padding=10)
        self.scan_tab = ttk.Frame(tabs, padding=10)
        tabs.add(self.find_tab, text="  Find device  ")
        tabs.add(self.scan_tab, text="  IP scanner  ")
        self._build_find()
        self._build_scan()
        self._build_footer()

        self.finding = None   # dict of running finder parts
        self.subnet_job = None  # running Try common subnets
        self.scan = None
        self.devices = {}
        self.root.after(150, self._pump)
        self.refresh_adapters()
        if REPO:
            threading.Thread(target=self._check_update_quietly, daemon=True).start()
        threading.Thread(target=shortcut.ensure_folder_shortcut, daemon=True).start()
        threading.Thread(target=self._cleanup_leftovers, daemon=True).start()

    def _cleanup_leftovers(self):
        if self.admin:
            try:
                pktcap.cleanup_leftover()  # a capture left running by an interrupted search
            except Exception:  # noqa: BLE001 - tried again at the next start
                pass
        try:
            removed = subnets.cleanup_leftovers()
        except Exception:  # noqa: BLE001 - tried again at the next start
            return
        if removed:
            self.events.put(("leftovers_removed", removed))

    def toggle_theme(self):
        self.dark = not self.dark
        theme.save_dark(self.dark)
        theme.apply(self.root, self.dark, ACCENT_LIGHT)
        self.theme_btn.configure(text="Light mode" if self.dark else "Dark mode")
        for table in (self.found, self.results):
            table.refresh_lines()

    # ------------------------------------------------------------------ find tab
    def _build_find(self):
        f = self.find_tab
        f.columnconfigure(1, weight=1)
        ttk.Label(f, text="Adapter").grid(row=0, column=0, sticky="w")
        self.adapter_var = tk.StringVar()
        self.adapter_box = ttk.Combobox(f, textvariable=self.adapter_var, state="readonly")
        self.adapter_box.grid(row=0, column=1, sticky="ew", padx=6)
        self.adapter_box.bind("<<ComboboxSelected>>", lambda e: self._show_adapter())
        ttk.Button(f, text="Refresh", command=self.refresh_adapters).grid(row=0, column=2)

        self.adapter_info = ttk.Label(f, text="Reading adapters...", style="Hint.TLabel")
        self.adapter_info.grid(row=1, column=0, columnspan=3, sticky="w", pady=(4, 0))

        if not self.admin:  # as administrator nothing needs saying here
            admin_row = ttk.Frame(f)
            admin_row.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(6, 0))
            ttk.Label(admin_row, text="Without administrator rights only devices that answer "
                      "discovery or sit in the PC's subnet are found.",
                      style="Warn.TLabel").pack(side="left")
            ttk.Button(admin_row, text="Restart as administrator",
                       command=self.restart_admin).pack(side="left", padx=8)

        run_row = ttk.Frame(f)
        run_row.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(8, 0))
        self.find_btn = ttk.Button(run_row, text="Find device", style="Accent.TButton",
                                   command=self.toggle_find)
        self.find_btn.pack(side="left")
        ttk.Label(run_row, text="for").pack(side="left", padx=(6, 4))
        saved = settings.get("find_length")
        self.length_var = tk.StringVar(value=saved if saved in FIND_LENGTHS else "1 min")
        length_box = ttk.Combobox(run_row, textvariable=self.length_var, state="readonly",
                                  values=list(FIND_LENGTHS), width=12)
        length_box.pack(side="left")
        length_box.bind("<<ComboboxSelected>>",
                        lambda e: settings.set("find_length", self.length_var.get()))
        also = settings.get("find_with_subnets")
        self.also_var = tk.BooleanVar(value=True if also is None else bool(also))
        ttk.Checkbutton(run_row, text="also try common subnets", variable=self.also_var,
                        command=lambda: settings.set("find_with_subnets", self.also_var.get())
                        ).pack(side="left", padx=(10, 0))
        self.subnet_btn = ttk.Button(run_row, text="Try common subnets",
                                     command=self.toggle_subnet_search)
        self.subnet_btn.pack(side="left", padx=(14, 6))
        ttk.Label(run_row, text="Extra subnets").pack(side="left", padx=(10, 4))
        self.extra_var = tk.StringVar(value=settings.get("extra_subnets") or "")
        ttk.Entry(run_row, textvariable=self.extra_var, width=28).pack(side="left")
        ttk.Label(run_row, text="e.g. 192.168.5.0/24",
                  style="Hint.TLabel").pack(side="left", padx=6)
        status_row = ttk.Frame(f)
        status_row.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(6, 6))
        status_row.columnconfigure(0, weight=1)
        self.find_status = ttk.Label(status_row, text=FIND_HINT)
        self.find_status.grid(row=0, column=0, sticky="w")
        self.find_progress = ttk.Progressbar(status_row, length=220, maximum=100)
        self.find_progress.grid(row=0, column=1, sticky="e", padx=(10, 0))

        self.found = Table(f, [("ip", "IP address", 130), ("mac", "MAC address", 140),
                               ("how", "Found by", 230), ("count", "Packets", 65),
                               ("seen", "Last seen", 75), ("note", "Note", 300)])
        self.found.grid(row=5, column=0, columnspan=3, sticky="nsew")
        f.rowconfigure(5, weight=1)

        btns = ttk.Frame(f)
        btns.grid(row=6, column=0, columnspan=3, sticky="ew", pady=(6, 0))
        ttk.Button(btns, text="Copy IP", command=lambda: self.copy_ip(self.found)).pack(side="left")
        ttk.Button(btns, text="Scan this subnet",
                   command=self.scan_selected_subnet).pack(side="left", padx=6)
        ttk.Button(btns, text="Network settings",
                   command=self.open_network_settings).pack(side="left")
        ttk.Button(btns, text="Clear", command=self.clear_found).pack(side="right")

    def refresh_adapters(self):
        self.adapter_info.configure(text="Reading adapters...")

        def work():
            try:
                self.events.put(("adapters", netinfo.list_adapters()))
            except Exception as e:  # noqa: BLE001 - shown to the user
                self.events.put(("adapters_error", str(e)))
        threading.Thread(target=work, daemon=True).start()

    def _set_adapters(self, adapters):
        current = self.adapter_var.get()
        self.adapters = adapters
        labels = [a.label() for a in adapters]
        self.adapter_box["values"] = labels
        if labels:
            keep = next((i for i, a in enumerate(adapters) if a.label() == current), None)
            self.adapter_box.current(keep if keep is not None else 0)
        self._show_adapter()
        if not self.range_var.get():
            self._default_range()

    def current_adapter(self):
        i = self.adapter_box.current()
        return self.adapters[i] if 0 <= i < len(self.adapters) else None

    def _show_adapter(self):
        a = self.current_adapter()
        if not a:
            self.adapter_info.configure(text="No network adapters found.")
            return
        parts = [f"Link: {'up, ' + a.speed if a.up else a.status.lower()}"]
        if a.ips:
            for ip, prefix, origin in a.ips:
                kind = {"Dhcp": "from DHCP", "Manual": "fixed", "WellKnown": "automatic"}.get(origin, origin)
                if ip.startswith("169.254."):
                    kind = "automatic link-local, no DHCP on the cable"
                parts.append(f"PC address: {ip}/{prefix} ({kind})")
        else:
            parts.append("PC address: none")
        parts.append(f"MAC {a.mac}")
        self.adapter_info.configure(text="     ".join(parts))

    def toggle_find(self):
        if self.finding:
            self.stop_find()
        elif self.subnet_job and self.subnet_job.get("then_find"):
            # step 1 of Find device: stop the subnet search, skip the listening step
            self.subnet_job["cancelled"] = True
            self.subnet_job["thread"].stop()
            self.find_btn.configure(state="disabled")
            self.find_status.configure(text="Stopping, removing the temporary addresses...")
        else:
            self.start_find_device()

    def start_find_device(self):
        """Find device: with 'also try common subnets', first that, then listening."""
        if not self.also_var.get():
            self.start_find()
            return
        if not self.admin:
            self.start_find(note="Common subnets skipped: needs administrator rights.")
            return
        a = self.current_adapter()
        if not a or not a.up:
            self.start_find()  # shows the usual message
            return
        try:
            extra = subnets.parse_extra(self.extra_var.get())
        except subnets.SubnetError as e:
            messagebox.showwarning("NetFinder", str(e))
            return
        try:
            others = [n for n, ad in netinfo.local_networks(self.adapters) if ad.index != a.index]
            subnets.plan(a, others, extra)
        except subnets.SubnetError as e:  # e.g. a real network: just listen
            self.start_find(note=f"Common subnets skipped: {e}")
            return
        self.found.clear()
        self.devices = {}
        if self._start_subnet_job(a, extra, then_find=True):
            self.find_btn.configure(text="Stop", state="normal")
            self.subnet_btn.configure(state="disabled")

    def start_find(self, clear=True, note=""):
        a = self.current_adapter()
        if not a:
            return
        if not a.up:
            messagebox.showwarning("NetFinder", f"'{a.name}' has no link.\n\nCheck the cable and "
                                   "that the device is switched on, then press Refresh.")
            return
        own = [ip for ip, _, _ in a.ips]
        if not own:
            messagebox.showwarning("NetFinder", f"'{a.name}' has no IPv4 address yet. Wait a "
                                   "minute (Windows gives itself a 169.254.x.x address) and "
                                   "press Refresh.")
            return
        if clear:
            self.found.clear()
            self.devices = {}
        nets = a.networks()
        seconds = FIND_LENGTHS.get(self.length_var.get(), 60)
        parts = {"threads": [], "stop": threading.Event(), "started": time.monotonic(),
                 "end": time.monotonic() + seconds if seconds else None,
                 "adapter": a, "own": set(own), "nets": nets,
                 "others": netinfo.other_adapter_networks(self.adapters, a), "note": note,
                 # pktmon capturing on this adapter only? None = not known yet (plain
                 # listener rows are held back), True = use only its rows, False = not used.
                 "pktmon": None if self.admin else False, "held": []}
        if self.admin:
            parts["threads"].append(pktcap.PktmonWatcher(
                a.mac, on_found=lambda kind, info: self.events.put(("pkt", kind, info)),
                on_note=lambda text: self.events.put(("find_note", text)),
                on_state=lambda ok: self.events.put(("pktmon_state", ok))))
        for ip in own:
            if self.admin:
                s = listen.Sniffer(ip, lambda info: self.events.put(("packet", info)),
                                   lambda msg: self.events.put(("find_error", msg)))
                parts["threads"].append(s)
            p = listen.Prober(ip, lambda src, how, name: self.events.put(("reply", src, how, name)))
            parts["threads"].append(p)
            g = listen.GroupListener(ip, lambda src, how: self.events.put(("reply", src, how, "")))
            parts["threads"].append(g)
        for n in nets:
            if n.network.prefixlen >= 22 and not n.ip.is_link_local:
                hosts = [str(h) for h in n.network.hosts() if str(h) not in own]
                sc = scanner.Scan(hosts, nets,
                                  lambda r: self.events.put(("swept", r)),
                                  lambda d, t: None, lambda c: None,
                                  timeout_ms=400, resolve_names=False)
                parts["threads"].append(sc)
        stop = parts["stop"]

        def neighbour_loop():
            while not stop.is_set():
                try:
                    for ip, mac, state in netinfo.neighbours(a.index):
                        self.events.put(("neighbour", ip, mac))
                except Exception:  # noqa: BLE001 - try again next round
                    pass
                stop.wait(4)
        parts["threads"].append(threading.Thread(target=neighbour_loop, daemon=True))
        for t in parts["threads"]:
            t.start()
        self.finding = parts
        self.find_btn.configure(text="Stop")
        self._tick_find()

    def _tick_find(self):
        if not self.finding:
            return
        n = len(self.devices)
        note = self.finding.get("note", "")
        if self.finding["end"] is None:
            self._progress(None)
            ran = int(time.monotonic() - self.finding["started"])
            when = f"{ran // 60}:{ran % 60:02d} so far, press Stop to end"
        else:
            left = int(self.finding["end"] - time.monotonic())
            if left <= 0:
                self.stop_find()
                return
            total = self.finding["end"] - self.finding["started"]
            self._progress(100 * (total - left) / total)
            when = f"{left} s left"
        self.find_status.configure(text=f"Looking... {when}. {n} device(s) found. "
                                   "Power-cycling the device often makes it announce itself."
                                   + (f"  {note}" if note else ""))
        self.root.after(500, self._tick_find)

    def stop_find(self):
        parts, self.finding = self.finding, None
        if not parts:
            return
        parts["stop"].set()
        for t in parts["threads"]:
            for name in ("stop", "cancel"):
                if hasattr(t, name):
                    getattr(t, name)()
        self.find_btn.configure(text="Find device")
        self._progress(0)
        n = len(self.devices)
        if n == 0:
            msg = ("Nothing found. Check the link light, wait for the device to finish "
                   "booting, then try again." + ("" if self.admin else
                   " Restarting as administrator finds more devices."))
        else:
            msg = f"Done: {n} device(s) found."
        self.find_status.configure(text=msg)

    def toggle_subnet_search(self):
        if self.subnet_job:
            self.subnet_job["thread"].stop()
            self.subnet_btn.configure(state="disabled")
            self.find_status.configure(text="Stopping, removing the temporary addresses...")
            return
        if self.finding:
            messagebox.showinfo("NetFinder", "Stop Find device first.")
            return
        a = self.current_adapter()
        if not a:
            return
        if not self.admin:
            if messagebox.askyesno("NetFinder", "Try common subnets needs administrator rights "
                                   "(it adds temporary addresses to the adapter).\n\n"
                                   "Restart NetFinder as administrator now?"):
                self.restart_admin()
            return
        if not a.up:
            messagebox.showwarning("NetFinder", f"'{a.name}' has no link. Check the cable.")
            return
        try:
            extra = subnets.parse_extra(self.extra_var.get())
        except subnets.SubnetError as e:
            messagebox.showwarning("NetFinder", str(e))
            return
        if self._start_subnet_job(a, extra):
            self.subnet_btn.configure(text="Stop")
            self.find_btn.configure(state="disabled")

    def _start_subnet_job(self, a, extra, then_find=False):
        settings.set("extra_subnets", self.extra_var.get().strip())
        others = [n for n, ad in netinfo.local_networks(self.adapters) if ad.index != a.index]
        job = subnets.SubnetSearch(
            a, others, extra,
            on_status=lambda text: self.events.put(("subnet_status", text)),
            on_found=lambda ip, mac, net: self.events.put(("subnet_hit", ip, mac, net)),
            on_done=lambda error: self.events.put(("subnet_done", error)),
            on_progress=lambda done, total: self.events.put(("subnet_progress", done, total)),
            on_artnet=lambda info: self.events.put(("artnet", info)))
        self._progress(None)  # moving until the asking starts
        self.subnet_job = {"thread": job, "own": {ip for ip, _, _ in a.ips},
                           "nets": a.networks(), "found": 0, "then_find": then_find,
                           "others": netinfo.other_adapter_networks(self.adapters, a)}
        self.find_status.configure(text="Step 1 of 2: trying common subnets..." if then_find
                                   else "Starting...")
        job.start()
        return True

    def _progress(self, percent):
        """Find device progress bar: a percentage, None = moving (no measure), 0 = idle."""
        bar = self.find_progress
        if percent is None:
            if str(bar.cget("mode")) != "indeterminate":
                bar.configure(mode="indeterminate")
                bar.start(15)
            return
        if str(bar.cget("mode")) != "determinate":
            bar.stop()
            bar.configure(mode="determinate")
        bar.configure(value=percent)

    def _subnet_finished(self, error):
        job, self.subnet_job = self.subnet_job, None
        self._progress(0)
        self.subnet_btn.configure(text="Try common subnets", state="normal")
        self.find_btn.configure(text="Find device", state="normal")
        if job and job.get("then_find"):
            if job.get("cancelled"):
                self.refresh_adapters()
                self.find_status.configure(text=f"Stopped. {len(self.devices)} device(s) found. "
                                           "Temporary addresses removed.")
                return
            n = job["found"]
            note = (f"Common subnets: {n} answered." if not error
                    else f"Common subnets: {error}")
            self.find_btn.configure(state="disabled")
            self.find_status.configure(text="Step 2 of 2: starting to listen...")

            def reread():  # the adapter's addresses changed during step 1
                try:
                    self.events.put(("adapters_then_find", netinfo.list_adapters(), note))
                except Exception:  # noqa: BLE001 - listen with what we have
                    self.events.put(("adapters_then_find", None, note))
            threading.Thread(target=reread, daemon=True).start()
            return
        self.refresh_adapters()  # the search changed the adapter's addresses for a while
        if error:
            self.find_status.configure(text=error)
            return
        n = job["found"] if job else 0
        self.find_status.configure(
            text=f"Try common subnets done: {n} device(s) answered. Temporary addresses removed."
            if n else "Try common subnets done: nothing answered. Temporary addresses removed. "
                      "If you know the unit's subnet, add it under Extra subnets.")

    def _plain(self, handler, item):
        """A row from the plain listener or discovery sockets, which also hear other
        network ports (Wi-Fi). Dropped while pktmon captures on the chosen adapter
        only; held until it is known whether it does."""
        state = self.finding.get("pktmon") if self.finding else False
        if state is None:
            self.finding["held"].append((handler, item))
        elif not state:
            handler(item)

    def _handle_packet(self, info, on_cable=False):
        """on_cable: came from the capture on the chosen adapter (certain), not the
        plain listener (which also hears other ports)."""
        if info.get("dhcp_mac") and info["src"] == "0.0.0.0":
            mac = info["dhcp_mac"]
            if mac.upper() in {a.mac.upper() for a in self.adapters if a.mac}:
                return  # the PC itself asking for an address
            want = info.get("dhcp_ip")
            ctx = self._context()
            # Shown, never hidden: a unit may ask for an address it had on the office
            # network. Windows also hands over the Wi-Fi's broadcasts and cannot say
            # which network a request (from 0.0.0.0) came in on, so the note says so.
            if on_cable:
                note = "Wants an address by DHCP; none on the cable."
            elif want and ctx and netinfo.from_other_network(want, ctx["nets"],
                                                             ctx.get("others", [])):
                note = "Probably Wi-Fi: wants a Wi-Fi address."
            elif ctx and ctx.get("others"):
                note = "Wants an address by DHCP. Maybe Wi-Fi: check MAC."
            else:
                note = "Wants an address by DHCP; none on the cable."
            self._record(want or "(no IP yet)", "DHCP request", mac=mac,
                         name=info.get("dhcp_name", ""), count=True, key="dhcp:" + mac,
                         note=note)
        else:
            self._record(info["src"], f"traffic ({info['hint']})", count=True,
                         mac=info.get("dhcp_mac", ""),
                         name=info.get("dhcp_name") or info.get("name", ""),
                         on_cable=on_cable)

    def _handle_captured(self, kind, info):
        if kind == "lldp":
            label = info["description"] or info["name"]
            if info["name"] and info["description"] and info["name"] not in info["description"]:
                label = f'{info["name"]} ({info["description"]})'
            if info["ips"]:
                for ip in info["ips"]:
                    self._record(ip, "LLDP", mac=info["src_mac"], name=label, count=True,
                                 on_cable=True)
            else:
                self._record("(no IP in LLDP)", "LLDP", mac=info["src_mac"], name=label,
                             count=True, key="lldp:" + info["src_mac"],
                             note="Announces itself by LLDP, but without an IP address.")
        elif kind == "arp":
            how = {"announcement": "ARP announcement", "probe": "ARP probe (claims this IP)",
                   "reply": "ARP", "request": "ARP"}[info["kind"]]
            self._record(info["ip"], how, mac=info["src_mac"], count=True, on_cable=True)
        elif kind == "igmp":
            self._record(info["ip"], "IGMP", mac=info["src_mac"], count=True, on_cable=True)
        elif kind == "ipv4":
            self._handle_packet(info, on_cable=True)

    def _context(self):
        """own IPs and networks of the adapter being searched (Find device or subnets)."""
        return self.finding or self.subnet_job

    def _record(self, ip, how, mac="", name="", count=False, key=None, note=None,
                on_cable=False):
        """Add or update a row. Nothing is hidden for being in another network's subnet
        (owner's decision): such rows get a note instead; turn Wi-Fi off if they get in
        the way."""
        ctx = self._context()
        if not ctx:
            return
        if key is None:
            if not listen.is_interesting_source(ip, ctx["own"]):
                return
            key = ip
        d = self.devices.get(key)
        if d is None:
            d = self.devices[key] = {"ip": ip, "mac": "", "how": [], "count": 0,
                                     "seen": "", "name": "", "note": note}
        if how and how not in d["how"]:
            d["how"].append(how)
        if mac and not d["mac"]:
            d["mac"] = mac
        if name and not d["name"]:
            d["name"] = name
        if count:
            d["count"] += 1
        d["seen"] = time.strftime("%H:%M:%S")
        if d["note"] is None or key == ip:
            d["note"] = self._note(ip, on_cable) if note is None else note
        if d["name"]:
            d_note = f"{d['name']}. {d['note']}".strip(". ")
        else:
            d_note = d["note"]
        self.found.put(key, ip, (ip, d["mac"], ", ".join(d["how"][:5]), d["count"] or "",
                                 d["seen"], d_note))

    def _note(self, ip, on_cable=False):
        ctx = self._context()
        nets = ctx["nets"] if ctx else []
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            return ""
        if netinfo.on_link(ip, nets):
            return "In the PC's subnet: reachable."
        tip = netinfo.suggest_pc_address(ip)
        if addr.is_link_local:
            return "Automatic 169.254 address."
        others = ctx.get("others", []) if ctx else []
        if any(addr in net for net in others):
            # Giving the cable the same subnet as e.g. the office Wi-Fi would clash.
            if on_cable:
                return "On the cable, in your Wi-Fi's subnet: turn Wi-Fi off to reach it."
            return "In your Wi-Fi's subnet: maybe on the Wi-Fi. Turn Wi-Fi off to check."
        if tip:
            return f"Other subnet. To reach it, give the PC e.g. {tip}."
        return "Other subnet."

    # ------------------------------------------------------------------ scan tab
    def _build_scan(self):
        f = self.scan_tab
        f.columnconfigure(1, weight=1)
        ttk.Label(f, text="Range").grid(row=0, column=0, sticky="w")
        self.range_var = tk.StringVar()
        entry = ttk.Entry(f, textvariable=self.range_var)
        entry.grid(row=0, column=1, sticky="ew", padx=6)
        entry.bind("<Return>", lambda e: self.toggle_scan())
        self.scan_btn = ttk.Button(f, text="Scan", style="Accent.TButton", command=self.toggle_scan)
        self.scan_btn.grid(row=0, column=2)
        ttk.Label(f, text="e.g. 192.168.1.1-254, 192.168.1.0/24, 10.0.0.5-10.0.1.20; "
                  "several separated by commas", style="Hint.TLabel").grid(
            row=1, column=1, sticky="w", padx=6)

        opts = ttk.Frame(f)
        opts.grid(row=2, column=0, columnspan=3, sticky="w", pady=6)
        ttk.Label(opts, text="Timeout (ms)").pack(side="left")
        self.timeout_var = tk.StringVar(value="500")
        ttk.Spinbox(opts, from_=100, to=5000, increment=100, width=6,
                    textvariable=self.timeout_var).pack(side="left", padx=(4, 14))
        ttk.Label(opts, text="Check ports").pack(side="left")
        self.ports_var = tk.StringVar(value="80, 443")
        ttk.Entry(opts, textvariable=self.ports_var, width=18).pack(side="left", padx=(4, 14))
        self.names_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text="Look up names", variable=self.names_var).pack(side="left")

        prog = ttk.Frame(f)
        prog.grid(row=3, column=0, columnspan=3, sticky="ew")
        prog.columnconfigure(0, weight=1)
        self.progress = ttk.Progressbar(prog, mode="determinate")
        self.progress.grid(row=0, column=0, sticky="ew")
        self.scan_status = ttk.Label(prog, text="", width=34)
        self.scan_status.grid(row=0, column=1, padx=(8, 0))

        self.results = Table(f, [("ip", "IP address", 130), ("name", "Name", 220),
                                 ("mac", "MAC address", 140), ("rtt", "Ping", 130),
                                 ("ports", "Open ports", 200)])
        self.results.grid(row=4, column=0, columnspan=3, sticky="nsew", pady=(8, 0))
        f.rowconfigure(4, weight=1)

        btns = ttk.Frame(f)
        btns.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(6, 0))
        ttk.Button(btns, text="Copy IP", command=lambda: self.copy_ip(self.results)).pack(side="left")
        ttk.Button(btns, text="Save as CSV", command=self.export_csv).pack(side="left", padx=6)
        ttk.Button(btns, text="Clear", command=self.clear_results).pack(side="right")

    def clear_found(self):
        """Empty the Find device list. A running search keeps going and refills it."""
        self.found.clear()
        self.devices = {}
        if not self.finding:
            self.find_status.configure(text=FIND_HINT)

    def clear_results(self):
        """Empty the scanner list. A running scan keeps going and refills it."""
        self.results.clear()
        self.found_count = 0
        if not self.scan:
            self.progress.configure(value=0)
            self.scan_status.configure(text="")

    def _default_range(self):
        for a in self.adapters:
            if not a.up:
                continue
            for n in a.networks():
                if not n.ip.is_link_local and not n.ip.is_loopback:
                    net = n.network if n.network.prefixlen >= 24 else \
                        ipaddress.IPv4Network(f"{n.ip}/24", strict=False)
                    self.range_var.set(str(net))
                    return

    def scan_selected_subnet(self):
        ip = self.found.selected_ip()
        if not ip:
            messagebox.showinfo("NetFinder", "Select a device in the list first.")
            return
        self.range_var.set(str(ipaddress.IPv4Network(f"{ip}/24", strict=False)))
        self.scan_tab.master.select(self.scan_tab)

    def toggle_scan(self):
        if self.scan:
            self.scan.cancel()
            self.scan_btn.configure(state="disabled")
            self.scan_status.configure(text="Stopping...")
            return
        try:
            addresses = scanner.parse_ranges(self.range_var.get())
            ports = scanner.parse_ports(self.ports_var.get())
            timeout = max(50, min(10000, int(self.timeout_var.get())))
        except scanner.RangeError as e:
            messagebox.showwarning("NetFinder", str(e))
            return
        except ValueError:
            messagebox.showwarning("NetFinder", "Timeout must be a number of milliseconds.")
            return
        if len(addresses) > 4096 and not messagebox.askyesno(
                "NetFinder", f"Scan {len(addresses)} addresses? This can take a few minutes."):
            return
        self.results.clear()
        self.found_count = 0
        self.progress.configure(maximum=len(addresses), value=0)
        nets = [n for n, _ in netinfo.local_networks(self.adapters)]
        self.scan_started = time.monotonic()
        self.scan = scanner.Scan(
            addresses, nets,
            lambda r: self.events.put(("scan_result", r)),
            lambda d, t: self.events.put(("scan_progress", d, t)),
            lambda c: self.events.put(("scan_done", c)),
            timeout_ms=timeout, ports=ports, resolve_names=self.names_var.get())
        self.scan_btn.configure(text="Stop")
        self.scan_status.configure(text=f"Scanning {len(addresses)} addresses...")
        self.scan.start()

    def export_csv(self):
        rows = [self.results.tree.item(i, "values") for i in self.results.tree.get_children()]
        if not rows:
            messagebox.showinfo("NetFinder", "There are no results to save.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                            filetypes=[("CSV", "*.csv")],
                                            initialfile=f"ip-scan-{time.strftime('%Y-%m-%d_%H%M')}.csv")
        if not path:
            return
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh, delimiter=";")
            w.writerow(["IP address", "Name", "MAC address", "Ping", "Open ports"])
            w.writerows(rows)

    # ------------------------------------------------------------------ shared
    def copy_ip(self, table):
        ip = table.selected_ip()
        if ip:
            self.root.clipboard_clear()
            self.root.clipboard_append(ip)


    def open_network_settings(self):
        """Settings app > Network & internet > Ethernet (where the PC's IP is set)."""
        for page in ("ms-settings:network-ethernet", "ms-settings:network"):
            try:
                os.startfile(page)
                return
            except OSError:
                continue
        messagebox.showwarning("NetFinder", "Could not open the Settings app.")

    def restart_admin(self):
        self.window.save()  # so the administrator copy opens in the same place
        if winapi.relaunch_as_admin():
            self.close()

    def close(self):
        self.window.save()
        if self.subnet_job:  # never leave temporary addresses behind
            job = self.subnet_job["thread"]
            job.stop()
            job.join(30)
        if self.finding:
            watchers = [t for t in self.finding["threads"] if isinstance(t, pktcap.PktmonWatcher)]
            self.stop_find()
            for w in watchers:  # let it stop pktmon and remove its filter
                w.join(20)
        if self.scan:
            self.scan.cancel()
        self.root.destroy()

    def _pump(self):
        try:
            while True:
                ev = self.events.get_nowait()
                self._handle(ev)
        except queue.Empty:
            pass
        self.root.after(150, self._pump)

    def _handle(self, ev):
        kind = ev[0]
        if kind == "adapters":
            self._set_adapters(ev[1])
        elif kind == "adapters_error":
            self.adapter_info.configure(text=f"Could not read adapters: {ev[1]}")
        elif kind == "packet":  # plain listener: may include other ports' broadcasts
            self._plain(self._handle_packet, ev[1])
        elif kind == "subnet_status":
            if self.subnet_job:
                step = "Step 1 of 2: " if self.subnet_job.get("then_find") else ""
                self.find_status.configure(text=step + ev[1])
        elif kind == "subnet_hit":
            if self.subnet_job:
                self.subnet_job["found"] += 1
                net = ev[3]
                self._record(ev[1], f"ARP in {net.network_address}/{net.prefixlen}", mac=ev[2],
                             on_cable=True)
        elif kind == "subnet_progress":
            if self.subnet_job:
                self._progress(100 * ev[1] / max(1, ev[2]))
                if ev[1] >= ev[2]:
                    self._progress(None)  # removing the temporary addresses
        elif kind == "artnet":
            if self.subnet_job:
                info = ev[1]
                self.subnet_job["found"] += 1
                name = info["long_name"] or info["short_name"]
                # Answered on a temporary address that only exists on this adapter.
                self._record(info["ip"], "Art-Net", mac=info["mac"], name=name, count=True, note=artnet_note(info["ip"]))
        elif kind == "subnet_done":
            self._subnet_finished(ev[1])
        elif kind == "adapters_then_find":
            if ev[1]:
                self._set_adapters(ev[1])
            self.find_btn.configure(state="normal")
            self.start_find(clear=False, note=ev[2])
        elif kind == "leftovers_removed":
            self.find_status.configure(text="Removed temporary addresses left by an interrupted "
                                       "search: " + ", ".join(ev[1]))
        elif kind == "pkt":  # from pktmon: confirmed to have come in on the chosen adapter
            self._handle_captured(ev[1], ev[2])
        elif kind == "find_note":
            if self.finding:
                self.finding["note"] = ev[1]
        elif kind == "reply":  # discovery sockets: may also hear other networks
            self._plain(lambda r: self._record(r[0], r[1], name=r[2]), ev[1:])
        elif kind == "pktmon_state":
            if self.finding:
                self.finding["pktmon"] = ev[1]
                held, self.finding["held"] = self.finding["held"], []
                if not ev[1]:  # pktmon not usable: show what the plain listener heard
                    for handler, item in held:
                        handler(item)
        elif kind == "neighbour":
            self._record(ev[1], "ARP table", mac=ev[2], on_cable=True)
        elif kind == "swept":
            r = ev[1]
            self._record(r["ip"], "ping" if r["rtt"] is not None else "ARP", mac=r["mac"],
                         on_cable=True)
        elif kind == "find_error":
            self.find_status.configure(text=ev[1])
        elif kind == "scan_result":
            r = ev[1]
            self.found_count += 1
            self.results.put(r["ip"], r["ip"], (
                r["ip"], r["name"], r["mac"],
                ("<1 ms" if r["rtt"] == 0 else f"{r['rtt']} ms") if r["rtt"] is not None
                else "no reply (ARP only)",
                ", ".join(str(p) for p in r["ports"])))
        elif kind == "scan_progress":
            if self.scan:
                self.progress.configure(value=ev[1])
                self.scan_status.configure(text=f"{ev[1]} / {ev[2]} checked, "
                                           f"{self.found_count} found")
        elif kind == "scan_done":
            secs = time.monotonic() - self.scan_started
            self.scan = None
            self.scan_btn.configure(text="Scan", state="normal")
            self.scan_status.configure(text=f"{'Stopped' if ev[1] else 'Done'}: "
                                       f"{self.found_count} found in {secs:.0f} s")
        elif kind == "update_available":
            self.update_btn.configure(text="Update available - install")
            self.update_info.configure(text=f"New: {ev[1]}")
        elif kind == "update_result":
            self._update_finished(*ev[1:])

    # ------------------------------------------------------------------ updates
    def _build_footer(self):
        bar = ttk.Frame(self.root, padding=(10, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text=f"NetFinder {__version__}", style="Hint.TLabel").pack(side="left")
        self.update_info = ttk.Label(bar, text="", style="Hint.TLabel")
        self.update_info.pack(side="left", padx=10)
        self.update_btn = ttk.Button(bar, text="Check for updates", command=self.update_now)
        self.update_btn.pack(side="right")
        self.theme_btn = ttk.Button(bar, text="Light mode" if self.dark else "Dark mode",
                                    command=self.toggle_theme)
        self.theme_btn.pack(side="right", padx=6)
        self.admin_var = tk.BooleanVar(value=bool(settings.get("always_admin")))
        ttk.Checkbutton(bar, text="Start as administrator", variable=self.admin_var,
                        command=lambda: settings.set("always_admin", self.admin_var.get())
                        ).pack(side="right", padx=10)

    def _check_update_quietly(self):
        try:
            available, _sha, message = updater.check()
        except updater.UpdateError:
            return  # offline or similar: say nothing at start-up
        if available:
            self.events.put(("update_available", message))

    def update_now(self):
        if self.scan or self.finding or self.subnet_job:
            messagebox.showinfo("NetFinder", "Stop the running search or scan first.")
            return
        self.update_btn.configure(state="disabled", text="Checking...")

        def work():
            try:
                available, sha, message = updater.check()
                if not available:
                    self.events.put(("update_result", "latest", message))
                    return
                self.events.put(("update_result", "ask", (sha, message)))
            except updater.UpdateError as e:
                self.events.put(("update_result", "error", str(e)))
        threading.Thread(target=work, daemon=True).start()

    def _update_finished(self, status, detail):
        self.update_btn.configure(state="normal", text="Check for updates")
        if status == "latest":
            self.update_info.configure(text="You have the newest version.")
        elif status == "error":
            messagebox.showwarning("NetFinder", f"Update failed:\n{detail}")
        elif status == "ask":
            sha, message = detail
            if not messagebox.askyesno("NetFinder", f"A new version is available:\n\n{message}"
                                       "\n\nInstall it now? NetFinder restarts afterwards."):
                return
            self.update_btn.configure(state="disabled", text="Updating...")

            def work():
                try:
                    updater.install(sha)
                    self.events.put(("update_result", "installed", ""))
                except updater.UpdateError as e:
                    self.events.put(("update_result", "error", str(e)))
            threading.Thread(target=work, daemon=True).start()
        elif status == "installed":
            self.window.save()
            updater.restart()
            self.close()


def should_elevate(argv, is_admin, always_admin):
    """Restart with administrator rights at start-up? Never twice in a row."""
    return always_admin and not is_admin and winapi.ELEVATED_FLAG not in argv


def main():
    if should_elevate(sys.argv, winapi.is_admin(), bool(settings.get("always_admin"))):
        if winapi.relaunch_as_admin():
            return  # the administrator copy takes over
        # The user said no to Windows' question: carry on without admin rights.
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:  # noqa: BLE001 - only makes text sharper
        pass
    root = tk.Tk()
    App(root)
    root.mainloop()
