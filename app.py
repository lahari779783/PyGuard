import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from analyzer import analyze_source
from test_samples import VULNERABLE_SAMPLE, SAFE_SAMPLE


class CodeSecurityApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("PyGuard – Code Security & Vulnerability Detection System (Compiler Design)")
        self.root.geometry("1220x740")
        self.root.configure(bg="#1e1e2e")
        self.last_result = None

        self._build_ui()
        self.load_sample(VULNERABLE_SAMPLE)

    def _build_ui(self):
        header = tk.Frame(self.root, bg="#181825", pady=10, padx=15)
        header.pack(fill=tk.X)

        tk.Label(
            header,
            text="PyGuard – Code Security & Vulnerability Detection System",
            font=("Segoe UI", 15, "bold"),
            fg="#cdd6f4",
            bg="#181825",
        ).pack(side=tk.LEFT)

        tk.Label(
            header,
            
            font=("Segoe UI", 10),
            fg="#a6adc8",
            bg="#181825",
        ).pack(side=tk.RIGHT)

        toolbar = tk.Frame(self.root, bg="#313244", pady=8, padx=12)
        toolbar.pack(fill=tk.X)

        btn_cfg = {"font": ("Segoe UI", 10, "bold"), "bd": 0, "padx": 12, "pady": 6, "cursor": "hand2"}
        tk.Button(toolbar, text="▶ Scan Code", bg="#a6e3a1", fg="#11111b", command=self.run_scan, **btn_cfg).pack(side=tk.LEFT, padx=4)
        tk.Button(toolbar, text="Load Vulnerable Sample", bg="#f38ba8", fg="#11111b", command=lambda: self.load_sample(VULNERABLE_SAMPLE), **btn_cfg).pack(side=tk.LEFT, padx=4)
        tk.Button(toolbar, text="Load Safe Sample", bg="#89b4fa", fg="#11111b", command=lambda: self.load_sample(SAFE_SAMPLE), **btn_cfg).pack(side=tk.LEFT, padx=4)
        tk.Button(toolbar, text="Open .py File", bg="#cba6f7", fg="#11111b", command=self.open_file, **btn_cfg).pack(side=tk.LEFT, padx=4)
        tk.Button(toolbar, text="Export Report", bg="#f9e2af", fg="#11111b", command=self.export_report, **btn_cfg).pack(side=tk.RIGHT, padx=4)

        paned = tk.PanedWindow(self.root, orient=tk.HORIZONTAL, bg="#1e1e2e", sashwidth=6)
        paned.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        left_frame = tk.Frame(paned, bg="#1e1e2e")
        tk.Label(left_frame, text="Input Source Code (Python)", font=("Segoe UI", 11, "bold"), fg="#cdd6f4", bg="#1e1e2e").pack(anchor="w", pady=(0, 5))

        editor_wrap = tk.Frame(left_frame, bg="#11111b")
        editor_wrap.pack(fill=tk.BOTH, expand=True)

        self.line_numbers = tk.Text(
            editor_wrap, width=4, padx=4, takefocus=0, border=0,
            background="#181825", foreground="#6c7086", state="disabled", font=("Consolas", 11)
        )
        self.line_numbers.pack(side=tk.LEFT, fill=tk.Y)

        self.code_editor = tk.Text(
            editor_wrap, wrap=tk.NONE, undo=True, bg="#11111b", fg="#cdd6f4",
            insertbackground="#f5e0dc", font=("Consolas", 11), border=0, padx=8, pady=4
        )
        self.code_editor.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.code_editor.bind("<KeyRelease>", lambda e: self._update_line_numbers())

        y_scroll = tk.Scrollbar(editor_wrap, command=self._on_scroll)
        y_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.code_editor.config(yscrollcommand=y_scroll.set)

        paned.add(left_frame, width=540)

        right_frame = tk.Frame(paned, bg="#1e1e2e")
        self.summary_label = tk.Label(
            right_frame, text="Ready to scan.", font=("Segoe UI", 11, "bold"),
            fg="#f9e2af", bg="#1e1e2e"
        )
        self.summary_label.pack(anchor="w", pady=(0, 5))

        style = ttk.Style()
        style.theme_use("clam")
        self.notebook = ttk.Notebook(right_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        tab_report = tk.Frame(self.notebook, bg="#11111b")
        self.report_text = tk.Text(tab_report, wrap=tk.WORD, bg="#11111b", fg="#cdd6f4", font=("Consolas", 10), padx=10, pady=10)
        self.report_text.pack(fill=tk.BOTH, expand=True)
        self.report_text.tag_config("CRITICAL", foreground="#f38ba8", font=("Consolas", 10, "bold"))
        self.report_text.tag_config("HIGH", foreground="#fab387", font=("Consolas", 10, "bold"))
        self.report_text.tag_config("MEDIUM", foreground="#f9e2af", font=("Consolas", 10, "bold"))
        self.report_text.tag_config("SAFE", foreground="#a6e3a1", font=("Consolas", 11, "bold"))
        self.report_text.tag_config("LABEL", foreground="#89b4fa", font=("Consolas", 10, "bold"))
        self.notebook.add(tab_report, text="Security Report")

        tab_tokens = tk.Frame(self.notebook)
        self.token_tree = ttk.Treeview(tab_tokens, columns=("Line", "Col", "Type", "Lexeme"), show="headings")
        for col, w in (("Line", 55), ("Col", 55), ("Type", 130), ("Lexeme", 360)):
            self.token_tree.heading(col, text=col)
            self.token_tree.column(col, width=w, anchor="w")
        self.token_tree.pack(fill=tk.BOTH, expand=True)
        self.notebook.add(tab_tokens, text="Phase 1: Lexer")

        tab_ast = tk.Frame(self.notebook, bg="#11111b")
        self.ast_text = tk.Text(tab_ast, wrap=tk.NONE, bg="#11111b", fg="#a6e3a1", font=("Consolas", 9), padx=8, pady=8)
        self.ast_text.pack(fill=tk.BOTH, expand=True)
        self.notebook.add(tab_ast, text="Phase 2: Parser (AST)")

        tab_symbols = tk.Frame(self.notebook)
        self.symbol_tree = ttk.Treeview(tab_symbols, columns=("Scope", "Variable", "Line", "Tainted", "Source"), show="headings")
        for col, w in (("Scope", 120), ("Variable", 110), ("Line", 50), ("Tainted", 75), ("Source", 260)):
            self.symbol_tree.heading(col, text=col)
            self.symbol_tree.column(col, width=w, anchor="w")
        self.symbol_tree.pack(fill=tk.BOTH, expand=True)
        self.notebook.add(tab_symbols, text="Phase 3: Symbol Table")

        paned.add(right_frame)

    def _on_scroll(self, *args):
        self.code_editor.yview(*args)
        self.line_numbers.yview(*args)

    def _update_line_numbers(self):
        lines = int(self.code_editor.index("end-1c").split(".")[0])
        nums = "\n".join(str(i) for i in range(1, lines + 1))
        self.line_numbers.config(state="normal")
        self.line_numbers.delete("1.0", tk.END)
        self.line_numbers.insert("1.0", nums)
        self.line_numbers.config(state="disabled")

    def load_sample(self, code: str):
        self.code_editor.delete("1.0", tk.END)
        self.code_editor.insert("1.0", code)
        self._update_line_numbers()
        self.run_scan()

    def open_file(self):
        path = filedialog.askopenfilename(filetypes=[("Python Files", "*.py"), ("All Files", "*.*")])
        if path:
            with open(path, "r", encoding="utf-8") as f:
                self.load_sample(f.read())

    def run_scan(self):
        code = self.code_editor.get("1.0", tk.END)
        result = analyze_source(code)
        self.last_result = result

        s = result["summary"]
        if result["syntax_error"]:
            self.summary_label.config(text=f"⚠ {result['syntax_error']}", fg="#f38ba8")
        elif s["TOTAL"] == 0:
            self.summary_label.config(text="✔ 0 Vulnerabilities Detected – Code Passed Static Analysis", fg="#a6e3a1")
        else:
            self.summary_label.config(
                text=f"Found {s['TOTAL']} Issues  |  CRITICAL: {s['CRITICAL']}  |  HIGH: {s['HIGH']}  |  MEDIUM: {s['MEDIUM']}",
                fg="#f38ba8",
            )

        self.report_text.delete("1.0", tk.END)
        if result["syntax_error"]:
            self.report_text.insert(tk.END, result["syntax_error"] + "\n\n", "CRITICAL")
        if not result["vulnerabilities"]:
            self.report_text.insert(tk.END, "✔ No security vulnerabilities detected across Lexical, Syntax, and Semantic/Taint phases.\n", "SAFE")
        else:
            for idx, v in enumerate(result["vulnerabilities"], 1):
                self.report_text.insert(tk.END, f"[{idx}] {v['severity']} — {v['vuln_type']} ({v['cwe_id']})\n", v["severity"])
                self.report_text.insert(tk.END, "    Line: ", "LABEL")
                self.report_text.insert(tk.END, f"{v['line']}  |  Phase: {v['phase']}\n")
                self.report_text.insert(tk.END, "    Code: ", "LABEL")
                self.report_text.insert(tk.END, f"{v['code_snippet']}\n")
                self.report_text.insert(tk.END, "    Issue: ", "LABEL")
                self.report_text.insert(tk.END, f"{v['description']}\n")
                self.report_text.insert(tk.END, "    Taint Trace: ", "LABEL")
                self.report_text.insert(tk.END, f"{v['taint_trace']}\n")
                self.report_text.insert(tk.END, "    Fix: ", "LABEL")
                self.report_text.insert(tk.END, f"{v['recommendation']}\n")
                self.report_text.insert(tk.END, "-" * 72 + "\n\n")

        for row in self.token_tree.get_children():
            self.token_tree.delete(row)
        for tok in result["tokens"]:
            self.token_tree.insert("", tk.END, values=(tok.line, tok.col, tok.type, tok.value))

        self.ast_text.delete("1.0", tk.END)
        self.ast_text.insert("1.0", result["ast_dump"] or "AST unavailable due to SyntaxError.")

        for row in self.symbol_tree.get_children():
            self.symbol_tree.delete(row)
        for sym in result["symbols"]:
            self.symbol_tree.insert(
                "", tk.END,
                values=(sym.scope, sym.name, sym.line, "YES" if sym.is_tainted else "NO", sym.taint_source),
            )

    def export_report(self):
        if not self.last_result:
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON Report", "*.json")])
        if path:
            export_data = {
                "summary": self.last_result["summary"],
                "vulnerabilities": self.last_result["vulnerabilities"],
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(export_data, f, indent=2)
            messagebox.showinfo("Exported", f"Security report saved to:\n{path}")


if __name__ == "__main__":
    root = tk.Tk()
    app = CodeSecurityApp(root)
    root.mainloop()
