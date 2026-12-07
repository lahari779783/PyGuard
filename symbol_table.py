from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class SymbolEntry:
    name: str
    scope: str
    line: int
    is_tainted: bool = False
    taint_source: str = "None"
    sanitized: bool = False


class SymbolTable:
    """Scoped Symbol Table used during Semantic & Data-Flow Taint Analysis."""

    def __init__(self):
        self.scope_stack: List[str] = ["global"]
        self.scopes: List[Dict[str, SymbolEntry]] = [{}]
        self.history: List[SymbolEntry] = []

    @property
    def current_scope(self) -> str:
        return self.scope_stack[-1]

    def enter_scope(self, scope_name: str):
        self.scope_stack.append(scope_name)
        self.scopes.append({})

    def exit_scope(self):
        if len(self.scopes) > 1:
            self.scopes.pop()
            self.scope_stack.pop()

    def define(self, name: str, line: int, is_tainted: bool = False,
               taint_source: str = "None", sanitized: bool = False):
        entry = SymbolEntry(
            name=name,
            scope=self.current_scope,
            line=line,
            is_tainted=is_tainted,
            taint_source=taint_source,
            sanitized=sanitized,
        )
        self.scopes[-1][name] = entry
        self.history.append(entry)

    def lookup(self, name: str) -> Optional[SymbolEntry]:
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None
