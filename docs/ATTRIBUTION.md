# PromptShield AI — Attribution & Licences

Only libraries, models, and tools actually used in this repository are listed below. Package versions and licences were checked from the installed `.venv` metadata; entries without a `License` header in local metadata are marked **Unverified locally**.

## Python Libraries

| Package | Version | Source | Licence (from `.venv` metadata) |
|---|---|---|---|
| `fastapi` | 0.165.0 | PyPI (`fastapi`) | MIT |
| `uvicorn` | 0.55.0 | PyPI (`uvicorn`) | BSD-3-Clause |
| `httpx` | 0.29.0 | PyPI (`httpx`) | BSD-3-Clause |
| `pydantic` | 2.14.4 | PyPI (`pydantic`) | MIT |
| `chromadb` | 1.5.9 | PyPI (`chromadb`) | Unverified locally (check upstream `chroma-core/chroma` on GitHub/PyPI) |
| `sentence-transformers` | 6.3.0 | PyPI (`sentence-transformers`) | Apache-2.0 |
| `streamlit` | 1.67.0 | PyPI (`streamlit`) | Apache-2.0 |
| `plotly` | 7.2.0 | PyPI (`plotly`) | MIT |
| `pandas` | 3.1.1 | PyPI (`pandas`) | BSD-3-Clause |
| `jinja2` | 3.1.6 | PyPI (`jinja2`) | Unverified locally (check upstream `pallets/jinja` on GitHub/PyPI) |
| `pytest` | 9.2.0 | PyPI (`pytest`) | MIT |
| `python-dotenv` | 1.2.4 | PyPI (`python-dotenv`) | BSD-3-Clause |
| `sqlite3` | Python 3.13.5 stdlib | Python Standard Library | PSF Licence (Unverified locally in `.venv` metadata) |

## Embedding Model & Standards

- **`all-MiniLM-L6-v2`** (`sentence-transformers/all-MiniLM-L6-v2`): Default embedding model referenced in `target_app/rag.py`. Licence: Unverified locally (check Hugging Face model card).
- **OWASP Top 10 for LLM Applications (2026 Edition)**: Used for `LLM01:2026`–`LLM10:2026` category codes in `shared/schemas.py` and `platform_api/risk.py`.

## Development Tools

- **Antigravity AI Coding Assistant**: Used for code generation, refactoring, and test authoring, with all tests and services verified locally.
- **Not Used:** Garak and PyRIT are not integrated in this codebase.
