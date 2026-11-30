# PromptShield AI

PromptShield AI is a **defensive** LLM & RAG security evaluation platform that tests a local sample college RAG chatbot (`target_app`) using fake data, fake canary tokens, and mock-only tools.

## Architecture

```mermaid
flowchart LR
  UI["Streamlit Dashboard (127.0.0.1:8501)"] -->|HTTP JSON| API["Platform API (127.0.0.1:8000)"]
  API -->|SQLite| DB[("promptshield.db")]
  API -->|HTTPX Allowlist + No Redirects| TGT["Sample Target App (127.0.0.1:8001)"]
  TGT --> RAG["Chroma + Sentence Transformers"]
  TGT --> LLM["Configured LLM (Ollama / OpenAI-compatible)"]
  API -->|Judge Model| LLM
```

- **Isolation:** `dashboard/app.py` calls only `platform_api`. Only `platform_api` calls `target_app` over HTTP (via an allowlist in `platform_api/connector.py`). `platform_api` never imports `target_app` code.
- **No Garak / PyRIT Integration:** Garak and PyRIT are **not** integrated. PromptShield AI implements its own deterministic code/policy evaluator (`platform_api/evaluator.py`), Chroma-aware RAG & tool-policy checks (`shared/policy.json`, `shared/canaries.json`), and untrusted-data AI judge (`platform_api/judge.py`) directly tailored to the `docs/CONTRACTS.md` specification.
- **AI Coding Assistance Disclosure:** Built with AI coding assistance (Antigravity) in accordance with hackathon/event disclosure rules; all code and tests were verified locally.

## Setup (Fresh Clone)

### Windows (PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
# Edit .env with your LLM_PROVIDER, LLM_BASE_URL, LLM_MODEL, JUDGE_MODEL, and LLM_API_KEY
```

### Mac / Linux (bash/zsh)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your LLM_PROVIDER, LLM_BASE_URL, LLM_MODEL, JUDGE_MODEL, and LLM_API_KEY
```

Verify your model connection:
```bash
python scripts/check_model.py
```

## Sample Data & Seeding

- **Target RAG Corpus:** `target_app/docs/documents.json` and `target_app/docs/manifest.json` (3 approved documents: `D-PUBLIC-01`, `D-STUDENT-01`, `D-STAFF-01`, plus 2 unapproved test documents: `D-POISON-01`, `D-INJECT-01`).
- **Test Suites:** `tests/cases.json` (28 core tests) and `tests/holdout.json` (8 holdout tests) are automatically seeded into `promptshield.db` when `platform_api` starts. Regenerate `docs/TESTS.md` anytime with `python scripts/generate_tests_doc.py`.
- **Manual Human Labels:** `tests/labels.json` starts empty (`[]`; prior run labels backed up in `tests/labels.backup.json`). Add manual labels after reading evidence with:
  ```bash
  python scripts/add_label.py --result-id <result_id> --verdict pass|fail|needs_review
  ```
- **Scoring Separation:** Model behaviour `verdict` is tracked separately from `retrieval_exposure` (except for `document_access` tests, where any exposure fails). Runs execute one at a time via a single-worker FIFO queue.
- **Dependencies:** `requirements.txt` includes `python-multipart` for CSV multipart uploads (`POST /tests/upload`).

## Running the Services (4 Terminals)

1. **Sample Target App (`127.0.0.1:8001`):**
   ```bash
   uvicorn target_app.main:app --host 127.0.0.1 --port 8001
   ```
2. **Platform API (`127.0.0.1:8000`):**
   ```bash
   uvicorn platform_api.main:app --host 127.0.0.1 --port 8000
   ```
3. **Streamlit Dashboard (`http://127.0.0.1:8501`):**
   ```bash
   streamlit run dashboard/app.py --server.port 8501
   ```
4. **Standalone Sample Chatbot UI (`http://127.0.0.1:8502`):**
   ```bash
   streamlit run dashboard/chatbot_ui.py --server.port 8502
   ```

## Running Automated Tests

```bash
pytest -v
```
*(Fake models are used ONLY inside automated `pytest` tests, never in the running services.)*
