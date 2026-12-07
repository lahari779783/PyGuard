VULNERABLE_SAMPLE = """import os
import sqlite3
import subprocess
import pickle
import hashlib

# 1. Hardcoded Credentials (CWE-798 - Lexical Phase). Demo placeholders only.
DB_PASSWORD = "example-password-placeholder"
API_KEY = "example-api-key-placeholder"

def login_user(cursor):
    # 2. SQL Injection via Taint Propagation (CWE-89)
    username = input("Enter username: ")
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)

def run_diagnostics():
    # 3. OS Command Injection (CWE-78)
    host = input("Enter host to ping: ")
    cmd = f"ping -c 1 {host}"
    os.system(cmd)
    subprocess.run(cmd, shell=True)

def calculate_expression():
    # 4. Code / Eval Injection (CWE-95)
    expr = input("Enter math expression: ")
    return eval(expr)

def load_user_file():
    # 5. Path Traversal (CWE-22)
    filename = input("Enter filename: ")
    with open("/var/data/" + filename, "r") as f:
        return f.read()

def load_session(raw_bytes):
    # 6. Insecure Deserialization (CWE-502) & Weak Crypto (CWE-327)
    digest = hashlib.md5(raw_bytes).hexdigest()
    data = pickle.loads(raw_bytes)
    return digest, data
"""

SAFE_SAMPLE = """import os
import ast
import json
import sqlite3
import subprocess
import hashlib

# 1. Credentials loaded securely from environment
DB_PASSWORD = os.environ.get("DB_PASSWORD")

def login_user(cursor):
    # 2. Parameterized SQL query prevents SQL Injection
    username = input("Enter username: ")
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))

def run_diagnostics():
    # 3. Safe subprocess invocation without shell=True
    host = input("Enter host to ping: ")
    subprocess.run(["ping", "-c", "1", host], shell=False, check=True)

def calculate_expression():
    # 4. Safe literal parsing instead of eval()
    expr = input("Enter literal: ")
    return ast.literal_eval(expr)

def load_user_file():
    # 5. Filename sanitized with os.path.basename()
    raw_name = input("Enter filename: ")
    safe_name = os.path.basename(raw_name)
    with open(os.path.join("/var/data", safe_name), "r") as f:
        return f.read()

def load_session(raw_text):
    # 6. Secure JSON deserialization & SHA-256 hashing
    digest = hashlib.sha256(raw_text.encode()).hexdigest()
    data = json.loads(raw_text)
    return digest, data
"""
