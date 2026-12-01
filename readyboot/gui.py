"""Tkinter window: one button to check, one button to fix.

Tkinter is part of the Python standard library on Windows and most Linux distributions.
Long-running work runs on a worker thread so the window stays responsive.
"""

from __future__ import annotations

import queue
import threading
from typing import Any, Optional

from .diagnose import diagnose
from .fixer import apply_fixes, plan_fixes
from .model import Report
from .probe import probe_current
from .runner import SystemRunner

_SEVERITY_TAG = {"pass": "ok", "info": "info", "warn": "warn", "fail": "fail"}
_VERDICT_TEXT = {
    "secure": "Secure Boot is correctly configured.",
    "action_needed": "Action needed - see the details below.",
    "unknown": "Could not confirm the Secure Boot state.",
    "unsupported": "This operating system is not supported.",
}


def run_gui() -> int:
    import tkinter as tk
    from tkinter import messagebox, scrolledtext

    root = tk.Tk()
    root.title("ReadyBoot - Secure Boot Checker")
    root.geometry("760x560")
    events: "queue.Queue[tuple[str, Any]]" = queue.Queue()
    state: dict = {"report": None, "busy": False}

    status = tk.StringVar(value="Click 'Check Secure Boot' to begin.")
    tk.Label(root, textvariable=status, font=("TkDefaultFont", 12, "bold"),
             anchor="w").pack(fill="x", padx=12, pady=(12, 4))

    text = scrolledtext.ScrolledText(root, wrap="word", height=22, state="disabled")
    text.pack(fill="both", expand=True, padx=12, pady=4)
    for tag, colour in (("ok", "#1a7f37"), ("info", "#555555"),
                        ("warn", "#9a6700"), ("fail", "#cf222e")):
        text.tag_configure(tag, foreground=colour)

    bar = tk.Frame(root)
    bar.pack(fill="x", padx=12, pady=(4, 12))
    check_btn = tk.Button(bar, text="Check Secure Boot")
    fix_btn = tk.Button(bar, text="Fix Automatically...", state="disabled")
    check_btn.pack(side="left")
    fix_btn.pack(side="left", padx=8)

    def write(lines: list[tuple[str, str]]) -> None:
        text.configure(state="normal")
        text.delete("1.0", "end")
        for line, tag in lines:
            text.insert("end", line + "\n", tag)
        text.configure(state="disabled")

    def show_report(report: Report) -> None:
        state["report"] = report
        status.set(_VERDICT_TEXT[report.verdict])
        lines: list[tuple[str, str]] = []
        for f in report.findings:
            lines.append((f"[{f.severity.upper()}] {f.title}", _SEVERITY_TAG.get(f.severity, "info")))
            if f.detail:
                lines.append(("    " + f.detail, ""))
            for step in f.manual_steps:
                lines.append(("    - " + step, ""))
            lines.append(("", ""))
        write(lines)
        fix_btn.configure(state="normal" if plan_fixes(report) else "disabled")

    def set_busy(busy: bool) -> None:
        state["busy"] = busy
        check_btn.configure(state="disabled" if busy else "normal")
        fix_btn.configure(state="disabled" if busy else
                          ("normal" if state["report"] and plan_fixes(state["report"]) else "disabled"))

    def worker(task: str, payload: Any = None) -> None:
        try:
            if task == "check":
                runner = SystemRunner()
                events.put(("report", diagnose(probe_current(runner))))
            elif task == "fix":
                report, allow_reboot = payload  # apply exactly what the user confirmed
                results = apply_fixes(plan_fixes(report), report.facts, SystemRunner(),
                                      dry_run=False, allow_reboot=allow_reboot)
                events.put(("fixed", results))
        except Exception as exc:  # surface any unexpected error in the UI
            events.put(("error", str(exc)))

    def start(task: str, payload: Any = None) -> None:
        set_busy(True)
        status.set("Working...")
        threading.Thread(target=worker, args=(task, payload), daemon=True).start()

    def on_check() -> None:
        start("check")

    def on_fix() -> None:
        report: Optional[Report] = state["report"]
        if report is None:
            return
        steps = plan_fixes(report)
        if not steps:
            messagebox.showinfo("ReadyBoot", "There is nothing to fix automatically.")
            return
        if report.facts.is_admin is not True:
            messagebox.showwarning("ReadyBoot", "Fixes need administrator / root rights. "
                                   "Close ReadyBoot and run it elevated.")
            return
        listing = "\n".join(f"- {s.action.title}: {s.action.description}" for s in steps)
        if not messagebox.askyesno("Apply fixes?", f"ReadyBoot will:\n\n{listing}\n\nContinue?"):
            return
        allow_reboot = False
        if any(s.action.reboots_machine for s in steps):
            allow_reboot = messagebox.askyesno(
                "Restart the PC?",
                "The next step restarts this PC into firmware setup. Save your work first.\n\n"
                "Restart now?")
        start("fix", (report, allow_reboot))

    def poll() -> None:
        try:
            while True:
                kind, payload = events.get_nowait()
                if kind == "report":
                    set_busy(False)
                    show_report(payload)
                elif kind == "fixed":
                    set_busy(False)
                    lines = [(f"[{r.status.upper()}] {r.action_id}: {r.message}", "") for r in payload]
                    write(lines or [("No changes were made.", "")])
                    status.set("Fixes finished. Check again to confirm.")
                elif kind == "error":
                    set_busy(False)
                    status.set("Something went wrong.")
                    messagebox.showerror("ReadyBoot", payload)
        except queue.Empty:
            pass
        root.after(150, poll)

    check_btn.configure(command=on_check)
    fix_btn.configure(command=on_fix)
    poll()
    root.mainloop()
    return 0
