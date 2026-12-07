import ast
from typing import Any, Dict, List, Tuple
from lexer import Lexer
from symbol_table import SymbolTable

TAINT_SOURCE_CALLS = {
    "input", "raw_input", "request.args.get", "request.form.get",
    "request.GET.get", "request.POST.get", "request.values.get",
}

TAINT_SOURCE_ATTRS = {
    "sys.argv", "request.args", "request.form", "request.GET",
    "request.POST", "request.data", "request.json",
}

SANITIZER_CALLS = {
    "int", "float", "bool", "shlex.quote", "html.escape",
    "os.path.basename", "re.escape", "urllib.parse.quote",
}

SQL_KEYWORDS = ("select ", "insert ", "update ", "delete ", "drop ", "union ")


def get_call_name(node: ast.AST) -> str:
    """Resolves full dotted name of a function/attribute call (e.g., os.system)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = get_call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


class SecurityASTAnalyzer(ast.NodeVisitor):
    """Phase 2 & 3: Traverses the AST for Semantic & Taint-Flow Analysis."""

    def __init__(self, source_lines: List[str]):
        self.lines = source_lines
        self.symbol_table = SymbolTable()
        self.vulnerabilities: List[Dict[str, Any]] = []

    def _snippet(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1].strip()
        return ""

    def _report(self, vuln_type: str, cwe_id: str, severity: str, line: int,
                phase: str, description: str, taint_trace: str, recommendation: str):
        self.vulnerabilities.append({
            "vuln_type": vuln_type,
            "cwe_id": cwe_id,
            "severity": severity,
            "line": line,
            "phase": phase,
            "code_snippet": self._snippet(line),
            "description": description,
            "taint_trace": taint_trace,
            "recommendation": recommendation,
        })

    def _is_dynamic_string(self, node: ast.AST) -> bool:
        """Checks if an AST expression dynamically constructs a string."""
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            return True
        return False

    def _eval_taint(self, node: ast.AST) -> Tuple[bool, str, bool]:
        """
        Evaluates an AST expression node.
        Returns: (is_tainted, taint_trace, is_sanitized)
        """
        if isinstance(node, ast.Call):
            call_name = get_call_name(node.func)
            if call_name in SANITIZER_CALLS:
                return False, f"Sanitized by {call_name}()", True
            if call_name in TAINT_SOURCE_CALLS:
                return True, f"User input from {call_name}() at line {node.lineno}", False
            for arg in node.args:
                tainted, trace, _ = self._eval_taint(arg)
                if tainted:
                    return True, trace, False
            if isinstance(node.func, ast.Attribute):
                tainted, trace, _ = self._eval_taint(node.func.value)
                if tainted:
                    return True, trace, False

        elif isinstance(node, ast.Name):
            entry = self.symbol_table.lookup(node.id)
            if entry and entry.is_tainted:
                return True, f"{entry.taint_source} -> var '{node.id}'", False

        elif isinstance(node, ast.Attribute):
            attr_name = get_call_name(node)
            if attr_name in TAINT_SOURCE_ATTRS:
                return True, f"Untrusted source '{attr_name}' at line {node.lineno}", False

        elif isinstance(node, ast.Subscript):
            tainted, trace, _ = self._eval_taint(node.value)
            if tainted:
                return True, trace, False

        elif isinstance(node, ast.BinOp):
            for side in (node.left, node.right):
                tainted, trace, _ = self._eval_taint(side)
                if tainted:
                    return True, trace, False

        elif isinstance(node, ast.JoinedStr):
            for val in node.values:
                if isinstance(val, ast.FormattedValue):
                    tainted, trace, _ = self._eval_taint(val.value)
                    if tainted:
                        return True, trace, False

        return False, "None", False

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self.symbol_table.enter_scope(f"func:{node.name}")
        for arg in node.args.args:
            is_untrusted_param = any(k in arg.arg.lower() for k in ("user", "input", "query", "cmd", "path", "file"))
            self.symbol_table.define(
                name=arg.arg,
                line=node.lineno,
                is_tainted=is_untrusted_param,
                taint_source=f"Function parameter '{arg.arg}'" if is_untrusted_param else "None",
            )
        self.generic_visit(node)
        self.symbol_table.exit_scope()

    def visit_Assign(self, node: ast.Assign):
        is_tainted, trace, sanitized = self._eval_taint(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.symbol_table.define(
                    name=target.id,
                    line=node.lineno,
                    is_tainted=is_tainted,
                    taint_source=trace if is_tainted else ("Sanitized" if sanitized else "None"),
                    sanitized=sanitized,
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        call_name = get_call_name(node.func)
        short_name = call_name.split(".")[-1]

        # 1. SQL Injection (CWE-89)
        if short_name in ("execute", "executemany") and node.args:
            query_arg = node.args[0]
            tainted, trace, _ = self._eval_taint(query_arg)
            is_dynamic = self._is_dynamic_string(query_arg)
            snippet_lower = self._snippet(node.lineno).lower()
            looks_like_sql = any(kw in snippet_lower for kw in SQL_KEYWORDS) or isinstance(query_arg, ast.Name)

            if tainted or (is_dynamic and looks_like_sql):
                self._report(
                    vuln_type="SQL Injection",
                    cwe_id="CWE-89",
                    severity="CRITICAL",
                    line=node.lineno,
                    phase="Semantic & Taint Analysis",
                    description=f"Dynamic or tainted SQL query passed directly to '{call_name}()'.",
                    taint_trace=trace if tainted else "Dynamic string construction in SQL sink",
                    recommendation="Use parameterized queries, e.g., cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,)).",
                )

        # 2. OS Command Injection (CWE-78)
        elif call_name in ("os.system", "os.popen") and node.args:
            tainted, trace, _ = self._eval_taint(node.args[0])
            self._report(
                vuln_type="OS Command Injection",
                cwe_id="CWE-78",
                severity="CRITICAL" if tainted else "HIGH",
                line=node.lineno,
                phase="Semantic & Taint Analysis",
                description=f"Direct shell execution via '{call_name}()' with {'tainted user input' if tainted else 'OS command string'}.",
                taint_trace=trace if tainted else f"Dangerous OS sink: {call_name}()",
                recommendation="Use subprocess.run([...], shell=False) with an argument list instead of a shell string.",
            )

        elif call_name in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"):
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if shell_true:
                tainted, trace, _ = self._eval_taint(node.args[0]) if node.args else (False, "None", False)
                self._report(
                    vuln_type="OS Command Injection (shell=True)",
                    cwe_id="CWE-78",
                    severity="CRITICAL" if tainted else "HIGH",
                    line=node.lineno,
                    phase="Semantic & Taint Analysis",
                    description=f"'{call_name}()' invoked with shell=True, enabling shell metacharacter injection.",
                    taint_trace=trace if tainted else "subprocess called with shell=True",
                    recommendation="Set shell=False and pass command arguments as a Python list.",
                )

        # 3. Code / Eval Injection (CWE-94 / CWE-95)
        elif call_name in ("eval", "exec"):
            tainted, trace, _ = self._eval_taint(node.args[0]) if node.args else (False, "None", False)
            self._report(
                vuln_type="Code / Eval Injection",
                cwe_id="CWE-95" if call_name == "eval" else "CWE-94",
                severity="CRITICAL" if tainted else "HIGH",
                line=node.lineno,
                phase="Semantic & Taint Analysis",
                description=f"Dynamic code execution via '{call_name}()' allows arbitrary code execution.",
                taint_trace=trace if tainted else f"Dangerous built-in sink: {call_name}()",
                recommendation="Avoid eval()/exec(). Use ast.literal_eval() for safely parsing Python literals.",
            )

        # 4. Insecure Deserialization (CWE-502)
        elif call_name in ("pickle.loads", "pickle.load", "marshal.loads"):
            self._report(
                vuln_type="Insecure Deserialization",
                cwe_id="CWE-502",
                severity="HIGH",
                line=node.lineno,
                phase="Semantic Analysis",
                description=f"'{call_name}()' can execute arbitrary code when deserializing untrusted data.",
                taint_trace=f"Unsafe deserialization call: {call_name}()",
                recommendation="Use safe serialization formats such as JSON (json.loads).",
            )

        elif call_name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in get_call_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                self._report(
                    vuln_type="Insecure YAML Deserialization",
                    cwe_id="CWE-502",
                    severity="HIGH",
                    line=node.lineno,
                    phase="Semantic Analysis",
                    description="yaml.load() called without SafeLoader allows arbitrary object instantiation.",
                    taint_trace="Unsafe yaml.load() call",
                    recommendation="Use yaml.safe_load() instead of yaml.load().",
                )

        # 5. Weak Cryptographic Hash (CWE-327)
        elif call_name in ("hashlib.md5", "hashlib.sha1"):
            self._report(
                vuln_type="Weak Cryptographic Algorithm",
                cwe_id="CWE-327",
                severity="MEDIUM",
                line=node.lineno,
                phase="Semantic Analysis",
                description=f"'{call_name}()' is cryptographically broken and vulnerable to collision attacks.",
                taint_trace=f"Weak hash function: {call_name}()",
                recommendation="Use hashlib.sha256() or bcrypt/argon2 for password hashing.",
            )

        # 6. Path Traversal (CWE-22)
        elif call_name == "open" and node.args:
            tainted, trace, _ = self._eval_taint(node.args[0])
            if tainted:
                self._report(
                    vuln_type="Path Traversal",
                    cwe_id="CWE-22",
                    severity="HIGH",
                    line=node.lineno,
                    phase="Semantic & Taint Analysis",
                    description="Untrusted user input flows into open() file path without sanitization.",
                    taint_trace=trace,
                    recommendation="Sanitize filenames with os.path.basename() and validate against an allowed base directory.",
                )

        self.generic_visit(node)


def analyze_source(code: str) -> Dict[str, Any]:
    """Runs the complete compiler-based security analysis pipeline."""
    lines = code.splitlines()

    # Phase 1: Lexical Analysis
    lexer = Lexer()
    tokens = lexer.tokenize(code)
    lexical_vulns = lexer.detect_hardcoded_secrets(tokens, lines)

    # Phase 2: Syntax Analysis (AST Construction)
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return {
            "syntax_error": f"SyntaxError at line {e.lineno}, col {e.offset}: {e.msg}",
            "tokens": tokens,
            "ast_dump": "",
            "symbols": [],
            "vulnerabilities": lexical_vulns,
            "summary": {"CRITICAL": 0, "HIGH": len(lexical_vulns), "MEDIUM": 0, "TOTAL": len(lexical_vulns)},
        }

    try:
        ast_dump = ast.dump(tree, indent=2)
    except TypeError:
        ast_dump = ast.dump(tree)

    # Phase 3: Semantic Analysis & Taint-Flow Analysis
    ast_analyzer = SecurityASTAnalyzer(lines)
    ast_analyzer.visit(tree)

    all_vulns = sorted(
        lexical_vulns + ast_analyzer.vulnerabilities,
        key=lambda v: ({"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}.get(v["severity"], 3), v["line"]),
    )

    summary = {
        "CRITICAL": sum(1 for v in all_vulns if v["severity"] == "CRITICAL"),
        "HIGH": sum(1 for v in all_vulns if v["severity"] == "HIGH"),
        "MEDIUM": sum(1 for v in all_vulns if v["severity"] == "MEDIUM"),
        "TOTAL": len(all_vulns),
    }

    return {
        "syntax_error": None,
        "tokens": tokens,
        "ast_dump": ast_dump,
        "symbols": ast_analyzer.symbol_table.history,
        "vulnerabilities": all_vulns,
        "summary": summary,
    }
