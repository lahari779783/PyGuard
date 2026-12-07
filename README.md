# PyGuard – Code Security and Vulnerability Detection System
**Compiler Design Project – Topic 8**

**Group Members:**
1. M. Lahari
2. M. Vamshi Krishna
3. S. Sandeep Kumar
4. Nanditha
5. Kushalpal Singh Sisodia

## Compiler Design Pipeline
1. **Phase 1 – Lexical Analysis (`lexer.py`):** Tokenizes Python source code and detects hardcoded credentials (CWE-798).
2. **Phase 2 – Syntax Analysis (`analyzer.py`):** Parses source code into an Abstract Syntax Tree (AST).
3. **Phase 3 – Semantic & Data-Flow Taint Analysis (`symbol_table.py`, `analyzer.py`):** Tracks scoped variables, propagates taint from untrusted inputs to dangerous sinks, and flags SQL Injection, OS Command Injection, Eval Injection, Path Traversal, Insecure Deserialization, and Weak Cryptography.
4. **Web workbench (`web.py`):** Flask interface for pasted Python, local `.py` files, and the bundled samples in `test_samples.py`. It displays the report, lexer tokens, AST, and symbol table, and exports findings as JSON.
5. **Desktop workbench (`app.py`):** Tkinter interface for the same analysis pipeline.

## Run the web app locally

Run these commands in PowerShell from the folder containing `web.py`.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m compileall -q web.py analyzer.py lexer.py symbol_table.py test_samples.py
.\.venv\Scripts\python.exe -m flask --app web run --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000`. No application environment variables are required. The web app analyzes up to 8 KiB per submission. The browser limits the length of large previews, and the download contains the full findings as JSON, compressed for large reports.

For the desktop workbench, run `python app.py` with a Python installation that includes Tkinter.

## Push to GitHub

The source is hosted in [lahari779783/PyGuard](https://github.com/lahari779783/PyGuard). To work from a fresh checkout, run these commands in PowerShell.

```powershell
git clone https://github.com/lahari779783/PyGuard.git
Set-Location PyGuard
```

Commit your changes and run `git push origin main` to publish them.

## Deploy to Vercel

The production site is [pyguard-code-security-detector.vercel.app](https://pyguard-code-security-detector.vercel.app). With Node.js installed, run these commands to deploy updates to the existing `pyguard-code-security-detector` project in the `wak-24` Vercel team.

```powershell
npx --yes vercel@latest login
npx --yes vercel@latest link --yes --scope wak-24 --project pyguard-code-security-detector
npx --yes vercel@latest deploy --prod --scope wak-24
```

Vercel uses Python 3.12 and installs the Flask dependency declared in `pyproject.toml`. Local setup uses the same Flask version pinned in `requirements.txt`. The build command in `pyproject.toml` compiles the web entry point and analysis modules. Vercel starts the serverless app by importing `web:app`. The Flask command above is the local start command.

For automatic deployment on future pushes, connect the GitHub repository under **Settings → Git** in the Vercel project and set `main` as the production branch. Leave Root Directory blank when `web.py` is at the GitHub repository root. Confirm the deployment using its production domain in **Settings → Domains** and check the health endpoint.

```powershell
Invoke-RestMethod 'https://pyguard-code-security-detector.vercel.app/healthz'
```
