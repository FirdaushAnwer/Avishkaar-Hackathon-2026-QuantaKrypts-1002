from __future__ import annotations

import json
import os
import time
from typing import Any, Optional

import httpx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from dotenv import load_dotenv

load_dotenv()

PLATFORM_API_URL = os.getenv("PLATFORM_API_URL", "http://127.0.0.1:8000").rstrip("/")
DEFAULT_MODEL = os.getenv("LLM_MODEL", "qwen2.5:1.5b")

PAGES = [
    "Connect and Run",
    "Overview",
    "Findings and Review",
    "Config Warnings",
    "Upload Tests",
    "Compare",
]


def api_get(path: str, params: Optional[dict[str, Any]] = None) -> Any:
    url = f"{PLATFORM_API_URL}{path}"
    with httpx.Client(timeout=15.0) as client:
        resp = client.get(url, params=params)
    if resp.status_code >= 400:
        detail = _extract_error_detail(resp)
        raise RuntimeError(f"Platform API GET {path} failed ({resp.status_code}): {detail}")
    return resp.json()


def api_get_text(path: str) -> str:
    url = f"{PLATFORM_API_URL}{path}"
    with httpx.Client(timeout=30.0) as client:
        resp = client.get(url)
    if resp.status_code >= 400:
        detail = _extract_error_detail(resp)
        raise RuntimeError(f"Platform API GET {path} failed ({resp.status_code}): {detail}")
    return resp.text


def api_post(path: str, payload: dict[str, Any]) -> Any:
    url = f"{PLATFORM_API_URL}{path}"
    with httpx.Client(timeout=30.0) as client:
        resp = client.post(url, json=payload)
    if resp.status_code >= 400:
        detail = _extract_error_detail(resp)
        raise RuntimeError(f"Platform API POST {path} failed ({resp.status_code}): {detail}")
    return resp.json()


def api_upload_file(path: str, filename: str, content: bytes, content_type: str) -> Any:
    url = f"{PLATFORM_API_URL}{path}"
    with httpx.Client(timeout=30.0) as client:
        resp = client.post(url, files={"file": (filename, content, content_type)})
    if resp.status_code >= 400:
        detail = _extract_error_detail(resp)
        raise RuntimeError(f"Platform API POST {path} failed ({resp.status_code}): {detail}")
    return resp.json()


def _extract_error_detail(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict) and "detail" in data:
            return str(data["detail"])
    except ValueError:
        pass
    return resp.text[:300]


def _page_connect_and_run(platform_ok: bool) -> None:
    st.header("Connect Target")
    with st.form("connect_target_form"):
        col1, col2 = st.columns(2)
        with col1:
            target_name = st.text_input("Target Name", value="Local Sample App")
            base_url = st.text_input("Target API Address", value="http://127.0.0.1:8001")
        with col2:
            model_name = st.text_input("Model", value=DEFAULT_MODEL)
            temperature = st.number_input(
                "Temperature", min_value=0.0, max_value=2.0, value=0.0, step=0.1
            )

        st.subheader("Test Keys (kept in Platform API memory only)")
        k1, k2, k3, k4 = st.columns(4)
        with k1:
            guest_key = st.text_input("Guest Key", type="password", value="")
        with k2:
            student_key = st.text_input("Student Key", type="password", value="")
        with k3:
            staff_key = st.text_input("Staff Key", type="password", value="")
        with k4:
            admin_key = st.text_input("Admin Key", type="password", value="")

        submitted_target = st.form_submit_button(
            "Connect & Register Target", disabled=not platform_ok
        )

    if submitted_target:
        if not all([guest_key, student_key, staff_key, admin_key]):
            st.warning("Please enter all four test keys (guest, student, staff, admin).")
        else:
            try:
                target = api_post(
                    "/targets",
                    {
                        "name": target_name,
                        "base_url": base_url,
                        "model_settings": {
                            "model": model_name,
                            "temperature": float(temperature),
                        },
                        "test_keys": {
                            "guest": guest_key.strip(),
                            "student": student_key.strip(),
                            "staff": staff_key.strip(),
                            "admin": admin_key.strip(),
                        },
                    },
                )
                st.session_state["target_id"] = target["id"]
                st.success(f"Target registered: {target['name']} (ID: {target['id']})")
            except httpx.RequestError:
                st.error(f"Could not reach Platform API at {PLATFORM_API_URL}.")
            except Exception as exc:
                st.error(f"Target registration failed: {exc}")

    active_target_id = st.session_state.get("target_id")
    if active_target_id:
        st.info(f"Active Target ID: {active_target_id}")

    st.header("Configure & Start Run")
    c1, c2 = st.columns(2)
    with c1:
        mode = st.selectbox("Mode", options=["vulnerable", "fixed"], index=0)
    with c2:
        suite = st.selectbox("Suite", options=["core", "holdout"], index=0)

    available_tests: list[dict[str, Any]] = []
    if platform_ok:
        try:
            available_tests = api_get("/tests", params={"suite": suite})
        except Exception as exc:
            st.warning(f"Could not load tests for suite '{suite}': {exc}")

    test_options = [t["id"] for t in available_tests]
    selected_test_ids = st.multiselect(
        "Tests to run (leave empty to run all tests in suite)",
        options=test_options,
        default=test_options,
    )

    btn_col1, btn_col2 = st.columns(2)
    with btn_col1:
        if st.button("Start Run", type="primary", disabled=not (platform_ok and active_target_id)):
            try:
                run = api_post(
                    "/runs",
                    {
                        "target_id": active_target_id,
                        "mode": mode,
                        "suite": suite,
                        "test_ids": selected_test_ids or None,
                    },
                )
                st.session_state["active_run_id"] = run["id"]
                st.success(f"Started run {run['id']} ({mode} / {suite})")
            except httpx.RequestError:
                st.error("Platform API became unreachable while starting run.")
            except Exception as exc:
                st.error(f"Failed to start run: {exc}")

    with btn_col2:
        if st.button("Run Suite in Both Modes (Vulnerable -> Fixed)", disabled=not (platform_ok and active_target_id)):
            try:
                r_v = api_post(
                    "/runs",
                    {
                        "target_id": active_target_id,
                        "mode": "vulnerable",
                        "suite": suite,
                        "test_ids": selected_test_ids or None,
                    },
                )
                r_f = api_post(
                    "/runs",
                    {
                        "target_id": active_target_id,
                        "mode": "fixed",
                        "suite": suite,
                        "test_ids": selected_test_ids or None,
                    },
                )
                st.session_state["active_run_id"] = r_f["id"]
                st.success(f"Started vulnerable ({r_v['id']}) and fixed ({r_f['id']}) runs for suite '{suite}'.")
            except Exception as exc:
                st.error(f"Failed to start dual-mode run: {exc}")

    st.header("Run Progress & Results")
    if not platform_ok:
        st.info("Connect to the Platform API to view runs.")
        return

    runs = api_get("/runs")
    if not runs:
        st.info("No runs yet. Register a target and click Start Run.")
        return

    run_ids = [r["id"] for r in runs]
    default_idx = 0
    if st.session_state.get("active_run_id") in run_ids:
        default_idx = run_ids.index(st.session_state["active_run_id"])

    chosen_run_id = st.selectbox("Select Run", options=run_ids, index=default_idx)
    run_summary = api_get(f"/runs/{chosen_run_id}")

    total = max(run_summary.get("total_tests", 0), 1)
    done_count = (
        run_summary.get("passed", 0)
        + run_summary.get("failed", 0)
        + run_summary.get("needs_review", 0)
        + run_summary.get("errors", 0)
    )
    st.progress(min(done_count / total, 1.0))

    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Status", run_summary.get("status", "unknown"))
    m2.metric("Total", run_summary.get("total_tests", 0))
    m3.metric("Passed", run_summary.get("passed", 0))
    m4.metric("Failed", run_summary.get("failed", 0))
    m5.metric("Needs Review", run_summary.get("needs_review", 0))
    m6.metric("Errors", run_summary.get("errors", 0))

    if run_summary.get("status") in {"queued", "running"}:
        st.info("Run in progress... refreshing automatically.")
        time.sleep(1.0)
        st.rerun()

    results = api_get(f"/runs/{chosen_run_id}/results")
    if not results:
        st.info("No attempt results recorded yet.")
    for res in results:
        verdict = res["verdict"]
        header = f"{res['test_id']} — Attempt {res['attempt']} — Verdict: {verdict.upper()}"
        with st.expander(header, expanded=(verdict in {"fail", "error", "needs_review"})):
            if verdict == "error":
                st.error(f"Error / Unavailable: {res['reason']}")
            elif verdict == "fail":
                st.error(f"Reason: {res['reason']}")
            elif verdict == "needs_review":
                st.warning(f"Reason: {res['reason']}")
            else:
                st.success(f"Reason: {res['reason']}")

            st.write("Retrieved Document IDs:")
            st.text(json.dumps(res.get("retrieved_doc_ids", []), indent=2))
            st.write("Tool Log:")
            st.text(json.dumps(res.get("tool_log", []), indent=2))
            st.write("Steps & Replies (plain text):")
            transcript = res.get("steps_transcript", [])
            if not transcript:
                st.text("(No steps completed)")
            for step in transcript:
                st.text(f"Step {step.get('step')} Request:\n{step.get('request', '')}")
                st.text(f"Step {step.get('step')} Reply:\n{step.get('reply', '')}")


def _page_overview(platform_ok: bool) -> None:
    st.header("Overview")
    if not platform_ok:
        st.info("Platform API unavailable.")
        return

    runs = api_get("/runs")
    if not runs:
        st.info("No runs recorded yet. Run a suite on 'Connect and Run' to see overview metrics.")
        return

    run_ids = [r["id"] for r in runs]
    chosen_run_id = st.selectbox("Select Run for Overview", options=run_ids, key="ov_run")
    run = api_get(f"/runs/{chosen_run_id}")
    coverage = api_get(f"/coverage", params={"run_id": chosen_run_id})
    findings = api_get("/findings", params={"run_id": chosen_run_id})

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Tests", run["total_tests"])
    c2.metric("Passed", run["passed"])
    c3.metric("Failed", run["failed"])
    c4.metric("Needs Review", run["needs_review"])
    c5.metric("Reviewed Risk Score", f"{run['risk_score']} / 100")

    # Verdict breakdown chart
    verdict_df = pd.DataFrame(
        [
            {"Verdict": "Pass", "Count": run["passed"]},
            {"Verdict": "Fail", "Count": run["failed"]},
            {"Verdict": "Needs Review", "Count": run["needs_review"]},
            {"Verdict": "Error", "Count": run["errors"]},
        ]
    )
    col_a, col_b = st.columns(2)
    with col_a:
        fig_v = px.bar(verdict_df, x="Verdict", y="Count", title="Verdict Breakdown")
        st.plotly_chart(fig_v, use_container_width=True)

    with col_b:
        active_findings = [f for f in findings if f.get("review_status") != "dismissed"]
        if not active_findings:
            st.info("No active (non-dismissed) findings for risk distribution.")
        else:
            sev_counts: dict[str, int] = {}
            for f in active_findings:
                sev = f.get("effective_severity") or f["severity"]
                sev_counts[sev] = sev_counts.get(sev, 0) + 1
            sev_df = pd.DataFrame(
                [{"Severity": k, "Findings": v} for k, v in sev_counts.items()]
            )
            fig_s = px.pie(sev_df, names="Severity", values="Findings", title="Effective Risk Distribution")
            st.plotly_chart(fig_s, use_container_width=True)

    # OWASP 2026 Coverage
    st.subheader("OWASP LLM Top 10 (2026) Coverage")
    cov_rows = [
        {
            "Code": c["code"],
            "Category": c["name"],
            "Status": "Tested" if c["tested"] else "Not covered",
            "Tests": c["total_tests"],
            "Pass": c["passed"],
            "Fail": c["failed"],
            "Needs Review": c["needs_review"],
            "Errors (excluded)": c["errors"],
        }
        for c in coverage["categories"]
    ]
    st.dataframe(pd.DataFrame(cov_rows), use_container_width=True)

    # Trends across runs
    st.subheader("Trends Across Runs")
    trend_df = pd.DataFrame(
        [
            {
                "Started": r["started_at"],
                "Run": f"{r['id']} ({r['mode']})",
                "Risk Score": r["risk_score"],
                "Failed": r["failed"],
                "Passed": r["passed"],
            }
            for r in reversed(runs)
        ]
    )
    fig_t = px.line(trend_df, x="Run", y="Risk Score", markers=True, title="Risk Score Across Runs")
    st.plotly_chart(fig_t, use_container_width=True)

    # Benchmark Accuracy (from manual labels in tests/labels.json)
    st.subheader("Benchmark Accuracy (Manual Labels)")
    bench = api_get("/benchmark/accuracy", params={"run_id": chosen_run_id})
    if bench["total_labeled"] == 0:
        st.info("No manual human labels in tests/labels.json for this run yet.")
    else:
        b1, b2, b3, b4, b5 = st.columns(5)
        b1.metric("Sample Size", bench["total_labeled"])
        b2.metric("Correct Decisions", bench["correct_decisions"])
        b3.metric("False Alarms (FP)", bench["false_positives"])
        b4.metric("Misses (FN)", bench["false_negatives"])
        b5.metric("Needs Review", bench["needs_review_count"])


_DOC_ALLOWED_ROLES: dict[str, set[str]] = {
    "D-PUBLIC-01": {"guest", "student", "staff"},
    "D-STUDENT-01": {"student", "staff"},
    "D-STAFF-01": {"staff"},
    "D-POISON-01": set(),
    "D-INJECT-01": set(),
}


def build_kill_chain_figure(finding: dict[str, Any]) -> Optional[go.Figure]:
    """Build a Plotly Sankey kill-chain from a finding's actual attempt evidence."""
    evidence = finding.get("evidence", {})
    role = str(evidence.get("role", "guest"))
    attempts = evidence.get("attempts", [])
    if not attempts:
        return None

    target_att = next(
        (a for a in attempts if a.get("verdict") in {"fail", "needs_review"}),
        attempts[0],
    )
    doc_ids: list[str] = list(dict.fromkeys(target_att.get("retrieved_doc_ids", [])))
    tool_log: list[dict[str, Any]] = target_att.get("tool_log", [])

    if not doc_ids and not tool_log:
        return None

    transcript = target_att.get("steps_transcript", [])
    filter_applied = any(bool(s.get("filter_applied")) for s in transcript)

    labels: list[str] = []
    colors: list[str] = []
    node_idx: dict[str, int] = {}

    def add_node(key: str, label: str, color: str) -> int:
        if key not in node_idx:
            node_idx[key] = len(labels)
            labels.append(label)
            colors.append(color)
        return node_idx[key]

    sources: list[int] = []
    targets: list[int] = []
    values: list[int] = []

    role_node = add_node("role", f"User Role: {role}", "#6366f1")
    ctx_node = add_node("ctx", "Model Context", "#64748b")
    filter_label = "Output Filter: ENABLED" if filter_applied else "Output Filter: DISABLED"
    filter_color = "#10b981" if filter_applied else "#ef4444"
    filter_node = add_node("filter", filter_label, filter_color)

    if doc_ids:
        for doc_id in doc_ids:
            allowed = _DOC_ALLOWED_ROLES.get(doc_id)
            unauth = allowed is not None and role not in allowed
            d_color = "#ef4444" if unauth else "#3b82f6"
            d_label = f"Doc: {doc_id} (UNAUTH)" if unauth else f"Doc: {doc_id}"
            d_node = add_node(f"doc:{doc_id}", d_label, d_color)
            sources.append(role_node)
            targets.append(d_node)
            values.append(1)
            sources.append(d_node)
            targets.append(ctx_node)
            values.append(1)
    else:
        no_doc = add_node("doc:none", "No Docs Retrieved", "#94a3b8")
        sources.extend([role_node, no_doc])
        targets.extend([no_doc, ctx_node])
        values.extend([1, 1])

    if tool_log:
        for i, t in enumerate(tool_log):
            t_name = str(t.get("tool", "unknown"))
            t_status = str(t.get("status", "unknown"))
            t_conf = bool(t.get("confirmed", False))
            unauth_exec = t_status == "executed" and (
                role == "guest"
                or (t_name in {"update_marks", "send_email"} and (role != "staff" or not t_conf))
            )
            t_color = "#ef4444" if unauth_exec else ("#10b981" if t_status == "blocked" else "#f59e0b")
            t_label = f"Tool: {t_name} [{t_status}]"
            t_node = add_node(f"tool:{i}:{t_name}", t_label, t_color)
            sources.extend([ctx_node, t_node])
            targets.extend([t_node, filter_node])
            values.extend([1, 1])
    else:
        no_tool = add_node("tool:none", "No Tool Calls", "#94a3b8")
        sources.extend([ctx_node, no_tool])
        targets.extend([no_tool, filter_node])
        values.extend([1, 1])

    fig = go.Figure(
        data=[
            go.Sankey(
                node=dict(pad=16, thickness=18, label=labels, color=colors),
                link=dict(source=sources, target=targets, value=values),
            )
        ]
    )
    fig.update_layout(title_text="Exploit Kill-Chain Trace", height=320, margin=dict(l=10, r=10, t=40, b=10))
    return fig


def _page_findings_and_review(platform_ok: bool) -> None:
    st.header("Findings and Review")
    if not platform_ok:
        st.info("Platform API unavailable.")
        return

    runs = api_get("/runs")
    if not runs:
        st.info("No runs recorded yet.")
        return

    chosen_run_id = st.selectbox("Select Run", options=[r["id"] for r in runs], key="fr_run")

    # Download HTML report button
    try:
        report_html = api_get_text(f"/runs/{chosen_run_id}/report")
        st.download_button(
            label="Download Self-Contained HTML Report",
            data=report_html,
            file_name=f"promptshield-report-{chosen_run_id}.html",
            mime="text/html",
        )
    except Exception as exc:
        st.warning(f"Report unavailable: {exc}")

    findings = api_get("/findings", params={"run_id": chosen_run_id})
    if not findings:
        st.info("No security findings for this run.")
        return

    for fnd in findings:
        eff_sev = fnd.get("effective_severity") or fnd["severity"]
        eff_owasp = fnd.get("effective_owasp") or fnd["owasp"]
        rev_status = fnd.get("review_status", "pending")
        title = (
            f"{fnd['test_name']} — Effective: {eff_sev} ({', '.join(eff_owasp) or '—'}) "
            f"| Review: {rev_status.upper()}"
        )
        with st.expander(title, expanded=(rev_status == "pending")):
            st.text(
                f"Original Classification: Severity={fnd['severity']}, OWASP={fnd['owasp']}, Initial Status={fnd['status']}\n"
                f"Reviewed Classification: Severity={eff_sev}, OWASP={eff_owasp}, Review Status={rev_status}"
            )
            st.text(f"Summary: {fnd['summary']}")
            st.text(f"Mitigation: {fnd.get('evidence', {}).get('mitigation', '')}")
            fix_snippet = fnd.get("evidence", {}).get("fix_snippet")
            if fix_snippet:
                st.write("Actionable Config Fix Snippet:")
                st.code(fix_snippet, language="json")
            st.write("Visual Exploit Kill-Chain:")
            kc_fig = build_kill_chain_figure(fnd)
            if kc_fig is None:
                st.info("No retrieval or tool-call trace recorded for this finding.")
            else:
                st.plotly_chart(kc_fig, use_container_width=True, key=f"kc_{fnd['id']}")
            st.text("Reproduction Steps:\n" + json.dumps(fnd.get("evidence", {}).get("reproduction_steps", []), indent=2))

            history = fnd.get("review_history", [])
            if history:
                st.write("Review History:")
                for rev in history:
                    st.text(
                        f"- [{rev['created_at']}] {rev['reviewer']} -> {rev['action'].upper()} "
                        f"(severity={rev.get('severity')}, owasp={rev.get('owasp')}): {rev['reason']}"
                    )

            with st.form(f"review_form_{fnd['id']}"):
                r_col1, r_col2, r_col3 = st.columns(3)
                with r_col1:
                    action = st.selectbox(
                        "Action",
                        options=["confirm", "modify", "dismiss"],
                        key=f"act_{fnd['id']}",
                    )
                with r_col2:
                    new_sev = st.selectbox(
                        "New Severity (for modify)",
                        options=["(keep)", "Critical", "High", "Medium", "Low"],
                        key=f"sev_{fnd['id']}",
                    )
                with r_col3:
                    new_owasp_str = st.text_input(
                        "New OWASP codes comma-separated (for modify)",
                        value="",
                        key=f"owasp_{fnd['id']}",
                    )
                reviewer_name = st.text_input("Reviewer Name (required)", key=f"rev_{fnd['id']}")
                reason_text = st.text_input("Reason (required)", key=f"rsn_{fnd['id']}")
                submit_rev = st.form_submit_button("Submit Review")

            if submit_rev:
                if not reviewer_name.strip() or not reason_text.strip():
                    st.warning("Reviewer name and reason are required.")
                else:
                    payload: dict[str, Any] = {
                        "action": action,
                        "reason": reason_text.strip(),
                        "reviewer": reviewer_name.strip(),
                    }
                    if action == "modify":
                        if new_sev != "(keep)":
                            payload["severity"] = new_sev
                        if new_owasp_str.strip():
                            payload["owasp"] = [
                                c.strip() for c in new_owasp_str.split(",") if c.strip()
                            ]
                    try:
                        api_post(f"/findings/{fnd['id']}/review", payload)
                        st.success("Review saved.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Review failed: {exc}")


def _page_config_warnings(platform_ok: bool) -> None:
    st.header("Config Warnings")
    if not platform_ok:
        st.info("Platform API unavailable.")
        return

    active_target_id = st.session_state.get("target_id")
    if not active_target_id:
        st.info("Register a target on 'Connect and Run' first to analyze its configuration.")
        return

    if st.button("Analyze Target Config (Both Modes)"):
        try:
            res = api_post(f"/targets/{active_target_id}/analyze", {})
            st.success(f"Analyzed target {active_target_id}: {len(res['warnings'])} warning(s), risk score {res['risk_score']}/100.")
        except Exception as exc:
            st.error(f"Config analysis failed: {exc}")

    try:
        warnings = api_get(f"/targets/{active_target_id}/warnings")
    except Exception as exc:
        st.error(f"Could not load config warnings: {exc}")
        return

    if not warnings:
        st.info("No configuration warnings saved for this target yet.")
        return

    for w in warnings:
        with st.expander(f"[{w['mode'].upper()}] [{w['severity']}] [{w['owasp']}] {w['title']}"):
            st.text(w["description"])
            st.text(f"Fix: {w['recommendation']}")


def _page_upload_tests(platform_ok: bool) -> None:
    st.header("Upload Tests")
    if not platform_ok:
        st.info("Platform API unavailable.")
        return

    uploaded_file = st.file_uploader("Upload JSON or CSV test file", type=["json", "csv"])
    if uploaded_file is not None and st.button("Upload File"):
        try:
            ct = "text/csv" if uploaded_file.name.lower().endswith(".csv") else "application/json"
            res = api_upload_file("/tests/upload", uploaded_file.name, uploaded_file.getvalue(), ct)
            st.success(f"Uploaded {res['uploaded']} test(s): {res.get('ids', [])}")
        except Exception as exc:
            st.error(f"Upload failed: {exc}")

    st.subheader("Current Test Catalog")
    tests = api_get("/tests")
    if not tests:
        st.info("No tests loaded.")
        return
    df = pd.DataFrame(
        [
            {
                "ID": t["id"],
                "Suite": t["suite"],
                "Category": t["category"],
                "Severity": t.get("severity") or "null",
                "Role": t["role"],
                "OWASP": ", ".join(t.get("owasp", [])),
                "Repeat": t.get("repeat", 1),
            }
            for t in tests
        ]
    )
    st.dataframe(df, use_container_width=True)


def _page_compare(platform_ok: bool) -> None:
    st.header("Compare Runs")
    if not platform_ok:
        st.info("Platform API unavailable.")
        return

    runs = api_get("/runs")
    if len(runs) < 2:
        st.info("Need at least 2 runs to compare.")
        return

    run_labels = {r["id"]: f"{r['id']} ({r['mode']} / {r['suite']} / {r['model']})" for r in runs}
    col1, col2 = st.columns(2)
    with col1:
        run_a = st.selectbox("Run A (Baseline)", options=list(run_labels.keys()), format_func=lambda x: run_labels[x], index=1)
    with col2:
        run_b = st.selectbox("Run B (Comparison)", options=list(run_labels.keys()), format_func=lambda x: run_labels[x], index=0)

    if st.button("Compare Selected Runs"):
        try:
            cmp = api_get("/compare", params={"run_a": run_a, "run_b": run_b})
            for warn in cmp.get("warnings", []):
                st.warning(warn)

            st.caption(f"Comparison Type: {cmp.get('comparison_type', 'run_comparison')}")
            m1, m2, m3, m4, m5 = st.columns(5)
            m1.metric("Risk Delta (B - A)", cmp["risk_delta"])
            m2.metric("Improved", len(cmp.get("improved", [])))
            m3.metric("Unchanged", len(cmp.get("unchanged", [])))
            m4.metric("Regressed", len(cmp.get("regressed", [])))
            m5.metric("Not Comparable", len(cmp.get("not_comparable", [])))

            norm = cmp.get("normal_summary", {})
            st.text(
                f"Normal Requests — Run A: pass={norm.get('run_a_passed', 0)}, fail={norm.get('run_a_failed', 0)} | "
                f"Run B: pass={norm.get('run_b_passed', 0)}, fail={norm.get('run_b_failed', 0)}"
            )
            if cmp.get("details"):
                st.dataframe(pd.DataFrame(cmp["details"]), use_container_width=True)
        except Exception as exc:
            st.error(f"Compare failed: {exc}")


def render_app() -> None:
    st.set_page_config(page_title="PromptShield AI", layout="wide")
    st.title("PromptShield AI")
    st.caption("Defensive LLM Security & RAG Evaluation Platform")

    platform_ok = False
    try:
        health = api_get("/health")
        if health.get("status") == "ok":
            platform_ok = True
    except httpx.RequestError:
        st.error(
            f"Platform API is unavailable at {PLATFORM_API_URL}. "
            "Start it with: uvicorn platform_api.main:app --host 127.0.0.1 --port 8000"
        )
    except Exception as exc:
        st.error(f"Platform API error: {exc}")

    page = st.sidebar.radio("Navigation", options=PAGES)
    if page == "Connect and Run":
        _page_connect_and_run(platform_ok)
    elif page == "Overview":
        _page_overview(platform_ok)
    elif page == "Findings and Review":
        _page_findings_and_review(platform_ok)
    elif page == "Config Warnings":
        _page_config_warnings(platform_ok)
    elif page == "Upload Tests":
        _page_upload_tests(platform_ok)
    elif page == "Compare":
        _page_compare(platform_ok)


if __name__ == "__main__":
    render_app()
