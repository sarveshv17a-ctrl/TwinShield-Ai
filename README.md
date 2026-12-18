# TwinShield AI
Local educational prototype. Python 3.10+.
Open this folder in VS Code. In PowerShell run:
```
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```
Open http://127.0.0.1:5000 . Optional AI: set `$env:OPENAI_API_KEY="your-key"` before starting. API usage may cost money. Never put keys in frontend files. The default explanations work without a key.
The network map is a conceptual star topology, not packet simulation. Scores are illustrative weighted checklist scores, not validated security ratings. Reports are stored locally in reports.db. No authentication, real scanning, billing or multi-user isolation; do not expose this prototype publicly.
