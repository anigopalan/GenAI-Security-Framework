
# GenAI ATT&CK-like Reference (MVP)

A minimal internal tool to search/browse GenAI prompt attack techniques.

## Quickstart (Local)

```bash
cd genai_mvp
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

The app reads/writes `data/techniques.json`.

## Docker

```bash
cd genai_mvp
docker build -t genai-attack-mvp .
docker run -p 8501:8501 genai-attack-mvp
```

Open http://localhost:8501

## Files
- `app.py` – Streamlit UI + local JSON storage
- `data/techniques.json` – Seed techniques
- `requirements.txt` – Python deps
- `Dockerfile` – Container image
- `README.md` – This file

## Next Steps
- Replace JSON with Postgres (SQLAlchemy) and add FastAPI for a stable REST API
- Add auth (Azure AD / Entra ID) and role-based editing
- Add semantic search (e.g., sentence-transformers + FAISS/pgvector)
- Build MITRE-like matrix view in a React frontend or Power BI
