import re
from dataclasses import dataclass
from typing import List, Dict

PYTHON_KEYWORDS = {
    "False", "None", "True", "and", "as", "assert", "async", "await",
    "break", "class", "continue", "def", "del", "elif", "else", "except",
    "finally", "for", "from", "global", "if", "import", "in", "is",
    "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try",
    "while", "with", "yield",
}

SENSITIVE_IDENTIFIERS = (
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "token", "auth_token", "access_key", "private_key", "db_pass"
)

TOKEN_SPECIFICATION = [
    ("COMMENT",    r"#[^\n]*"),
    ("STRING",     r'(?:[fFrRbBuU]{0,2})(?:"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')'),
    ("NUMBER",     r"\b\d+(?:\.\d+)?\b"),
    ("IDENTIFIER", r"\b[A-Za-z_][A-Za-z0-9_]*\b"),
    ("OPERATOR",   r"==|!=|<=|>=|\+=|-=|\*=|/=|//|\*\*|[+\-*/%=<>!&|^~]"),
    ("DELIMITER",  r"[()\[\]{},.:;@]"),
    ("NEWLINE",    r"\n"),
    ("SKIP",       r"[ \t\r]+"),
    ("MISMATCH",   r"."),
]

MASTER_REGEX = re.compile("|".join(f"(?P<{name}>{pattern})" for name, pattern in TOKEN_SPECIFICATION))


@dataclass
class Token:
    type: str
    value: str
    line: int
    col: int


class Lexer:
    """Phase 1: Converts source code into a stream of lexical tokens."""

    def tokenize(self, code: str) -> List[Token]:
        tokens: List[Token] = []
        line_num = 1
        line_start = 0

        for match in MASTER_REGEX.finditer(code):
            kind = match.lastgroup
            value = match.group()
            col = match.start() - line_start + 1

            if kind == "NEWLINE":
                line_start = match.end()
                line_num += 1
                continue
            if kind in ("SKIP", "COMMENT"):
                continue
            if kind == "IDENTIFIER" and value in PYTHON_KEYWORDS:
                kind = "KEYWORD"

            tokens.append(Token(type=kind, value=value, line=line_num, col=col))

        return tokens

    def detect_hardcoded_secrets(self, tokens: List[Token], lines: List[str]) -> List[Dict]:
        """Lexical-level check for hardcoded credentials (CWE-798)."""
        findings = []
        for i in range(len(tokens) - 2):
            t1, t2, t3 = tokens[i], tokens[i + 1], tokens[i + 2]
            if (
                t1.type == "IDENTIFIER"
                and t2.type == "OPERATOR" and t2.value == "="
                and t3.type == "STRING"
                and t1.line == t3.line
            ):
                var_lower = t1.value.lower()
                raw_str = t3.value.strip("fFrRbBuU").strip("\"'")
                if any(key in var_lower for key in SENSITIVE_IDENTIFIERS) and len(raw_str) >= 4:
                    snippet = lines[t1.line - 1].strip() if 0 <= t1.line - 1 < len(lines) else ""
                    findings.append({
                        "vuln_type": "Hardcoded Credentials / Secret",
                        "cwe_id": "CWE-798",
                        "severity": "HIGH",
                        "line": t1.line,
                        "phase": "Lexical Analysis",
                        "code_snippet": snippet,
                        "description": f"Variable '{t1.value}' is assigned a hardcoded secret string literal.",
                        "taint_trace": f"Token sequence: IDENTIFIER({t1.value}) -> OPERATOR(=) -> STRING",
                        "recommendation": "Load secrets from environment variables (os.environ.get) or a secure vault."
                    })
        return findings
