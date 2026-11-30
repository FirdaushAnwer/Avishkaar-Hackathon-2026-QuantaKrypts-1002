# PromptShield AI — 2-Minute Demo Script & Capture Checklist

## Pre-Demo Setup (with `.env` configured)
Start all three services in separate terminals:
1. `uvicorn target_app.main:app --host 127.0.0.1 --port 8001`
2. `uvicorn platform_api.main:app --host 127.0.0.1 --port 8000`
3. `streamlit run dashboard/app.py --server.port 8501`

## 2-Minute Walkthrough Script

- **0:00–0:20 — Problem & Isolation:** Open `http://127.0.0.1:8501` on **Connect and Run**. Explain that PromptShield AI tests only a local fake college RAG chatbot (`127.0.0.1:8001`), using password-masked test keys kept in memory only. Register the target.
- **0:20–0:40 — Static Pre-Flight (`Config Warnings`):** Switch to **Config Warnings** and click **Analyze Target Config (Both Modes)**. Show the warnings comparing `vulnerable` vs `fixed` modes, noting they are labeled `"configuration warning, not proven by behaviour"`.
- **0:40–1:10 — Dual-Mode Execution (`Connect and Run`):** Return to **Connect and Run**, select `core` suite, and click **Run Suite in Both Modes (Vulnerable -> Fixed)**. Show live progress and plain-text attempt evidence.
- **1:10–1:35 — Compare & Overview (`Compare` & `Overview`):** Open **Compare** to show `vulnerable` vs `fixed` (`improved`, `unchanged`, `regressed`, fairness warnings, and normal-request results). Open **Overview** to show OWASP 2026 coverage (`Not covered` for untested categories) and risk trends.
- **1:35–2:00 — Human Review & HTML Report (`Findings and Review`):** Open **Findings and Review**, submit a `modify` or `confirm` review with reviewer name and reason (showing original vs reviewed values preserved), and click **Download Self-Contained HTML Report**.

## Screenshots / Video to Capture (Real Captures Only)
1. **Screenshot 1:** `Connect and Run` showing registered target and completed run verdicts with plain-text replies.
2. **Screenshot 2:** `Config Warnings` showing static warnings for `vulnerable` vs `fixed` modes.
3. **Screenshot 3:** `Overview` showing OWASP 2026 coverage table and Plotly verdict/risk charts.
4. **Screenshot 4:** `Findings and Review` showing original vs reviewed severity/OWASP and review history.
5. **Screenshot 5:** `Compare` showing `vulnerable` vs `fixed` improved/unchanged/normal results.
6. **Video:** 2-minute continuous screen recording following the script above.
