# -*- coding: utf-8 -*-
"""
ProcessGuard — Windows process and startup monitor.
Heuristic detection only: alerts are not proof of malware.
"""
import os
import sys
import re
import csv
import json
import time
import queue
import ctypes
import shutil
import threading
import subprocess
from pathlib import Path
from datetime import datetime

try:
    import psutil
except ImportError:
    psutil = None

import tkinter as tk
from tkinter import ttk, messagebox, filedialog

APP_NAME = "ProcessGuard"
APP_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / APP_NAME
APP_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = APP_DIR / "detections.csv"
ALLOW_FILE = APP_DIR / "allowlist.json"
REFRESH_MS = 2500

MINER_TERMS = (
    "xmrig", "minerd", "cpuminer", "ethminer", "phoenixminer",
    "teamredminer", "lolminer", "nbminer", "t-rex", "gminer",
    "nanominer", " kawpow", "stratum"
)
SUSPICIOUS_ARGS = (
    "stratum+tcp://", "stratum+ssl://", "pool.", "--donate-level",
    "--cpu-priority", "--randomx", "--coin", "wallet="
)
SAFE_NAMES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
    "fontdrvhost.exe", "dwm.exe", "explorer.exe", "runtimebroker.exe",
    "sihost.exe", "taskhostw.exe", "conhost.exe", "audiodg.exe",
    "searchhost.exe", "startmenuexperiencehost.exe"
}

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def load_allowlist():
    try:
        return set(json.loads(ALLOW_FILE.read_text(encoding="utf-8")))
    except Exception:
        return set()

def save_allowlist(items):
    ALLOW_FILE.write_text(json.dumps(sorted(items), ensure_ascii=False, indent=2), encoding="utf-8")

def run_powershell(script, timeout=8):
    try:
        cp = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
        return cp.stdout.strip()
    except Exception:
        return ""

def signature_status(path):
    if not path or not os.path.isfile(path):
        return "Неизвестно"
    escaped = path.replace("'", "''")
    out = run_powershell(
        f"$s=Get-AuthenticodeSignature -LiteralPath '{escaped}'; "
        "[Console]::Write($s.Status.ToString())", timeout=10
    )
    return out or "Неизвестно"

def get_gpu_info():
    """Best-effort GPU load. NVIDIA uses nvidia-smi; Windows counter is fallback."""
    exe = shutil.which("nvidia-smi")
    if exe:
        try:
            cp = subprocess.run(
                [exe, "--query-gpu=name,utilization.gpu,memory.used,memory.total",
                 "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            if cp.returncode == 0 and cp.stdout.strip():
                rows = []
                for line in cp.stdout.strip().splitlines():
                    p = [x.strip() for x in line.split(",")]
                    if len(p) >= 4:
                        rows.append(f"{p[0]} — GPU {p[1]}%, VRAM {p[2]}/{p[3]} MB")
                if rows:
                    return " | ".join(rows), True
        except Exception:
            pass
    # Windows performance counter may expose GPU Engine utilization.
    script = r"""
    try {
      $c=Get-Counter '\GPU Engine(*)\Utilization Percentage' -ErrorAction Stop
      $v=$c.CounterSamples | Where-Object {$_.CookedValue -gt 1} |
        Measure-Object -Property CookedValue -Maximum
      if ($v.Count -gt 0) { [Console]::Write(('Макс. движок GPU: {0:N1}%' -f $v.Maximum)) }
    } catch {}
    """
    result = run_powershell(script, timeout=5)
    return (result if result else "Нет доступных данных GPU (для NVIDIA нужен nvidia-smi)"), bool(result)

def startup_items():
    items = []
    # Registry Run keys
    try:
        import winreg
        roots = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run 32-bit"),
        ]
        for root, subkey, label in roots:
            try:
                with winreg.OpenKey(root, subkey) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            items.append((label, name, str(value)))
                            i += 1
                        except OSError:
                            break
            except OSError:
                continue
    except Exception:
        pass
    # Startup folders
    folders = [
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
        Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\StartUp",
    ]
    for folder in folders:
        if folder.is_dir():
            for p in folder.iterdir():
                items.append(("Папка автозагрузки", p.name, str(p)))
    return items

class ProcessGuard:
    def __init__(self, root):
        self.root = root
        self.root.title("ProcessGuard — монитор процессов Windows")
        self.root.geometry("1180x700")
        self.root.minsize(900, 560)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.allowlist = load_allowlist()
        self.process_rows = {}
        self.last_cpu = {}
        self.last_refresh = 0
        self.selected = None
        self.ui_queue = queue.Queue()
        self.running = True

        self._style()
        self._build_ui()
        self.refresh_processes()
        self.root.after(300, self._drain_queue)
        self.root.after(REFRESH_MS, self._schedule_refresh)

    def _style(self):
        self.root.configure(bg="#10151d")
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(".", font=("Segoe UI", 9))
        style.configure("TFrame", background="#10151d")
        style.configure("Panel.TFrame", background="#18212d")
        style.configure("TLabel", background="#10151d", foreground="#e7edf5")
        style.configure("Muted.TLabel", background="#18212d", foreground="#aab7c7")
        style.configure("Title.TLabel", background="#10151d", foreground="#ffffff",
                        font=("Segoe UI", 17, "bold"))
        style.configure("Treeview", background="#18212d", fieldbackground="#18212d",
                        foreground="#e7edf5", rowheight=27, borderwidth=0)
        style.configure("Treeview.Heading", background="#263446", foreground="#ffffff",
                        font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#245b8f")])
        style.configure("TButton", padding=7)
        style.configure("Danger.TButton", background="#8f3038", foreground="white")
        style.configure("Good.TButton", background="#23684e", foreground="white")

    def _build_ui(self):
        header = ttk.Frame(self.root)
        header.pack(fill="x", padx=18, pady=(14, 8))
        ttk.Label(header, text="ProcessGuard", style="Title.TLabel").pack(side="left")
        self.status_label = ttk.Label(header, text="● Защита активна", foreground="#71d6a4")
        self.status_label.pack(side="right")

        stats = ttk.Frame(self.root)
        stats.pack(fill="x", padx=18, pady=5)
        self.cpu_var = tk.StringVar(value="CPU: —")
        self.ram_var = tk.StringVar(value="RAM: —")
        self.gpu_var = tk.StringVar(value="GPU: проверка…")
        self.proc_var = tk.StringVar(value="Процессы: —")
        for var in (self.cpu_var, self.ram_var, self.gpu_var, self.proc_var):
            box = ttk.Frame(stats, style="Panel.TFrame", padding=10)
            box.pack(side="left", fill="x", expand=True, padx=(0, 7))
            ttk.Label(box, textvariable=var, style="Muted.TLabel").pack(anchor="w")

        toolbar = ttk.Frame(self.root)
        toolbar.pack(fill="x", padx=18, pady=(9, 6))
        ttk.Button(toolbar, text="Обновить", command=self.refresh_processes).pack(side="left")
        ttk.Button(toolbar, text="Автозагрузка", command=self.show_startup).pack(side="left", padx=6)
        ttk.Button(toolbar, text="Журнал", command=self.show_log).pack(side="left")
        ttk.Button(toolbar, text="Экспорт CSV", command=self.export_csv).pack(side="left", padx=6)
        ttk.Button(toolbar, text="Завершить выбранный", style="Danger.TButton",
                   command=self.terminate_selected).pack(side="right")
        ttk.Button(toolbar, text="Разрешить выбранный", command=self.allow_selected).pack(side="right", padx=6)

        note = ttk.Label(self.root,
            text="Оценка эвристическая: подозрительный статус не означает, что файл точно вредоносный.",
            foreground="#f0c674")
        note.pack(anchor="w", padx=20, pady=(2, 6))

        columns = ("pid", "name", "cpu", "mem", "gpu", "status", "path")
        self.tree = ttk.Treeview(self.root, columns=columns, show="headings", selectmode="browse")
        headings = {
            "pid":"PID", "name":"Процесс", "cpu":"CPU %", "mem":"RAM %",
            "gpu":"GPU", "status":"Оценка", "path":"Расположение файла"
        }
        widths = {"pid":65, "name":170, "cpu":70, "mem":70, "gpu":60, "status":155, "path":480}
        for col in columns:
            self.tree.heading(col, text=headings[col])
            self.tree.column(col, width=widths[col], minwidth=55,
                             anchor="w" if col in ("name","path","status") else "center")
        self.tree.pack(fill="both", expand=True, padx=18, pady=(0, 10))
        self.tree.tag_configure("danger", foreground="#ff8585")
        self.tree.tag_configure("warning", foreground="#ffd27a")
        self.tree.tag_configure("safe", foreground="#b7c8d8")
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        footer = ttk.Frame(self.root)
        footer.pack(fill="x", padx=18, pady=(0, 12))
        ttk.Label(footer, text=f"Журнал и список разрешений: {APP_DIR}",
                  foreground="#8292a5").pack(side="left")
        ttk.Label(footer, text=("Запущено от администратора" if is_admin()
                                else "Для полной проверки некоторых процессов запустите от администратора"),
                  foreground="#8292a5").pack(side="right")

    def assess(self, proc, name, path, cmdline, cpu):
        reasons = []
        low_name = name.lower()
        low_text = (cmdline or "").lower()
        norm_path = (path or "").lower()
        if low_name in self.allowlist or (path and path.lower() in self.allowlist):
            return "Разрешён", []
        if any(term.strip() in low_name for term in MINER_TERMS):
            reasons.append("имя похоже на майнер")
        if any(term in low_text for term in SUSPICIOUS_ARGS):
            reasons.append("аргументы майнинга/пула")
        if any(x in norm_path for x in ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\downloads\\")):
            if cpu >= 12:
                reasons.append("высокая нагрузка из временной/загрузочной папки")
        if path and not norm_path.startswith((os.environ.get("WINDIR","C:\\Windows").lower(),
                                               os.environ.get("PROGRAMFILES","C:\\Program Files").lower(),
                                               os.environ.get("PROGRAMFILES(X86)","C:\\Program Files (x86)").lower())):
            if cpu >= 25 and low_name not in SAFE_NAMES:
                reasons.append("высокая CPU-нагрузка вне системных папок")
        if low_name in SAFE_NAMES:
            reasons = [r for r in reasons if r in ("имя похоже на майнер", "аргументы майнинга/пула")]
        if reasons:
            return ("Подозрительный" if any("майнер" in r or "пула" in r for r in reasons)
                    else "Требует проверки"), reasons
        return "Не выявлено", []

    def refresh_processes(self):
        if not self.running:
            return
        try:
            cpu_total = psutil.cpu_percent(interval=None)
            mem = psutil.virtual_memory().percent
            self.cpu_var.set(f"CPU системы: {cpu_total:.1f}%")
            self.ram_var.set(f"RAM системы: {mem:.1f}%")
            gpu, _ = get_gpu_info()
            self.gpu_var.set("GPU: " + gpu)
            procs = list(psutil.process_iter(["pid","name","exe","cmdline","memory_percent"]))
            self.proc_var.set(f"Процессы: {len(procs)}")
            seen = set()
            for p in procs:
                try:
                    info = p.info
                    pid = info["pid"]
                    name = info.get("name") or "?"
                    path = info.get("exe") or ""
                    cmd = " ".join(info.get("cmdline") or [])
                    try:
                        cpu = p.cpu_percent(interval=None)
                    except Exception:
                        cpu = 0.0
                    memp = info.get("memory_percent") or 0.0
                    verdict, reasons = self.assess(p, name, path, cmd, cpu)
                    seen.add(str(pid))
                    if verdict == "Подозрительный":
                        tag = "danger"
                    elif verdict == "Требует проверки":
                        tag = "warning"
                    else:
                        tag = "safe"
                    values = (pid, name, f"{cpu:.1f}", f"{memp:.1f}",
                              "—", verdict, path or "(путь недоступен)")
                    if self.tree.exists(str(pid)):
                        self.tree.item(str(pid), values=values, tags=(tag,))
                    else:
                        self.tree.insert("", "end", iid=str(pid), values=values, tags=(tag,))
                    self.process_rows[pid] = {"proc":p, "name":name, "path":path,
                                              "cmd":cmd, "cpu":cpu, "verdict":verdict,
                                              "reasons":reasons}
                    if verdict in ("Подозрительный", "Требует проверки"):
                        self.log_detection(pid, name, path, verdict, "; ".join(reasons))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                except Exception:
                    continue
            for iid in self.tree.get_children():
                if iid not in seen:
                    self.tree.delete(iid)
                    try: self.process_rows.pop(int(iid), None)
                    except Exception: pass
        except Exception as e:
            self.status_label.configure(text=f"Ошибка мониторинга: {e}", foreground="#ff8585")

    def log_detection(self, pid, name, path, verdict, reason):
        try:
            new = not LOG_FILE.exists()
            with LOG_FILE.open("a", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                if new:
                    w.writerow(["Время","PID","Процесс","Путь","Оценка","Причины"])
                w.writerow([datetime.now().isoformat(timespec="seconds"),pid,name,path,verdict,reason])
        except Exception:
            pass

    def _schedule_refresh(self):
        if self.running:
            self.refresh_processes()
            self.root.after(REFRESH_MS, self._schedule_refresh)

    def on_select(self, _=None):
        sel = self.tree.selection()
        self.selected = int(sel[0]) if sel else None

    def terminate_selected(self):
        if not self.selected or self.selected not in self.process_rows:
            messagebox.showinfo("ProcessGuard", "Сначала выберите процесс.")
            return
        row = self.process_rows[self.selected]
        if row["name"].lower() in SAFE_NAMES or self.selected in (0, 4):
            messagebox.showwarning("Защита", "Этот процесс защищён от завершения встроенным ограничением.")
            return
        details = (f"Процесс: {row['name']} (PID {self.selected})\n"
                   f"Путь: {row['path'] or 'неизвестен'}\n"
                   f"Оценка: {row['verdict']}\n"
                   f"Причины: {', '.join(row['reasons']) or 'нет'}\n\n"
                   "Завершить процесс? Несохранённые данные приложения могут быть потеряны.")
        if not messagebox.askyesno("Подтверждение завершения", details, icon="warning"):
            return
        try:
            row["proc"].terminate()
            try:
                row["proc"].wait(timeout=3)
            except psutil.TimeoutExpired:
                if messagebox.askyesno("Процесс не завершился", "Принудительно завершить процесс?"):
                    row["proc"].kill()
            messagebox.showinfo("ProcessGuard", "Команда завершения отправлена.")
        except psutil.AccessDenied:
            messagebox.showerror("Нет доступа", "Недостаточно прав. Запустите программу от имени администратора.")
        except psutil.NoSuchProcess:
            messagebox.showinfo("ProcessGuard", "Процесс уже завершён.")
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
        self.refresh_processes()

    def allow_selected(self):
        if not self.selected or self.selected not in self.process_rows:
            messagebox.showinfo("ProcessGuard", "Сначала выберите процесс.")
            return
        row = self.process_rows[self.selected]
        key = row["path"].lower() if row["path"] else row["name"].lower()
        if messagebox.askyesno("Список разрешений",
            f"Добавить в исключения?\n{row['name']}\n{row['path']}\n\n"
            "Это скроет предупреждения для этого пути/имени. Добавляйте только известные программы."):
            self.allowlist.add(key)
            save_allowlist(self.allowlist)
            self.refresh_processes()

    def show_startup(self):
        items = startup_items()
        win = tk.Toplevel(self.root)
        win.title("Автозагрузка Windows")
        win.geometry("950x480")
        win.configure(bg="#10151d")
        ttk.Label(win, text=f"Найдено элементов автозагрузки: {len(items)}",
                  style="Title.TLabel").pack(anchor="w", padx=12, pady=10)
        tree = ttk.Treeview(win, columns=("source","name","command"), show="headings")
        for c, title, width in (("source","Источник",180),("name","Название",190),("command","Команда / путь",550)):
            tree.heading(c, text=title); tree.column(c, width=width)
        tree.pack(fill="both", expand=True, padx=12, pady=10)
        for item in items:
            tree.insert("", "end", values=item)
        ttk.Label(win, text="Список только для просмотра: отключение записей автозагрузки не выполняется.",
                  foreground="#f0c674").pack(anchor="w", padx=12, pady=(0,10))

    def show_log(self):
        win = tk.Toplevel(self.root)
        win.title("Журнал обнаружений")
        win.geometry("900x450")
        txt = tk.Text(win, bg="#18212d", fg="#e7edf5", insertbackground="white",
                      wrap="word", font=("Consolas", 9))
        txt.pack(fill="both", expand=True)
        if LOG_FILE.exists():
            try: txt.insert("1.0", LOG_FILE.read_text(encoding="utf-8-sig"))
            except Exception as e: txt.insert("1.0", str(e))
        else:
            txt.insert("1.0", "Обнаружений пока нет.")
        txt.configure(state="disabled")

    def export_csv(self):
        if not LOG_FILE.exists():
            messagebox.showinfo("Экспорт", "Журнал пока пуст.")
            return
        dest = filedialog.asksaveasfilename(defaultextension=".csv",
                    filetypes=[("CSV файлы","*.csv")], initialfile="ProcessGuard_log.csv")
        if dest:
            try:
                shutil.copy2(LOG_FILE, dest)
                messagebox.showinfo("Экспорт", f"Сохранено:\n{dest}")
            except Exception as e:
                messagebox.showerror("Ошибка", str(e))

    def _drain_queue(self):
        if self.running:
            try:
                while True:
                    fn, args = self.ui_queue.get_nowait()
                    fn(*args)
            except queue.Empty:
                pass
            self.root.after(300, self._drain_queue)

    def close(self):
        self.running = False
        self.root.destroy()

def main():
    if os.name != "nt":
        print("ProcessGuard предназначен только для Windows 10/11.")
        return
    if psutil is None:
        messagebox.showerror("Не найден модуль", "Установите зависимости из requirements.txt")
        return
    root = tk.Tk()
    app = ProcessGuard(root)
    root.mainloop()

if __name__ == "__main__":
    main()
