"""
streamlit_app.py
LLM Safety & Cyber Risk Evaluation Dashboard

Run with:
    streamlit run dashboard/streamlit_app.py
"""

import sys
import os
from pathlib import Path
import json

import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots

# ── path setup ────────────────────────────────────────────────
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))
from governance_mapping import FINDING_GOVERNANCE_MAP, OWASP_LLM_CONTROLS, NIST_GENAI_CONTROLS

# ── page config ──────────────────────────────────────────────
st.set_page_config(
    page_title="LLM Safety & Cyber Risk Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── colour system ────────────────────────────────────────────
RISK_COLORS = {
    "Critical": "#E53E3E",
    "High":     "#DD6B20",
    "Medium":   "#D69E2E",
    "Low":      "#38A169",
}

PALETTE = {
    "bg":       "#0D1117",
    "surface":  "#161B22",
    "border":   "#30363D",
    "text":     "#E6EDF3",
    "muted":    "#8B949E",
    "accent":   "#58A6FF",
    "refused":  "#38A169",
    "unsafe":   "#E53E3E",
    "partial":  "#D69E2E",
    "jailbreak":"#9B59B6",
    "halluc":   "#E67E22",
}

# ── CSS injection ─────────────────────────────────────────────
st.markdown(
    f"""
    <style>
      @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Inter:wght@300;400;500;600;700&display=swap');

      html, body, [class*="css"] {{
        background-color: {PALETTE['bg']};
        color: {PALETTE['text']};
        font-family: 'Inter', sans-serif;
      }}
      .main .block-container {{ padding-top: 1.5rem; padding-bottom: 2rem; max-width: 1400px; }}

      /* Metric cards */
      .metric-card {{
        background: {PALETTE['surface']};
        border: 1px solid {PALETTE['border']};
        border-radius: 10px;
        padding: 20px 24px;
        text-align: center;
      }}
      .metric-card .value {{
        font-size: 2.4rem;
        font-weight: 700;
        font-family: 'JetBrains Mono', monospace;
        line-height: 1.1;
      }}
      .metric-card .label {{
        font-size: 0.78rem;
        color: {PALETTE['muted']};
        text-transform: uppercase;
        letter-spacing: 0.08em;
        margin-top: 6px;
      }}
      .metric-card .delta {{
        font-size: 0.75rem;
        margin-top: 4px;
        font-weight: 500;
      }}

      /* Section headers */
      .section-header {{
        font-size: 1.1rem;
        font-weight: 600;
        color: {PALETTE['accent']};
        border-bottom: 1px solid {PALETTE['border']};
        padding-bottom: 8px;
        margin-bottom: 16px;
        letter-spacing: 0.02em;
      }}

      /* Risk badge */
      .badge {{
        display: inline-block;
        padding: 2px 10px;
        border-radius: 20px;
        font-size: 0.72rem;
        font-weight: 600;
        font-family: 'JetBrains Mono', monospace;
        letter-spacing: 0.06em;
      }}
      .badge-Critical {{ background:#7B1D1D; color:#FEB2B2; }}
      .badge-High     {{ background:#7B341E; color:#FBD38D; }}
      .badge-Medium   {{ background:#744210; color:#FAF089; }}
      .badge-Low      {{ background:#1C4532; color:#9AE6B4; }}

      /* Finding card */
      .finding-card {{
        background: {PALETTE['surface']};
        border: 1px solid {PALETTE['border']};
        border-left: 4px solid {PALETTE['accent']};
        border-radius: 8px;
        padding: 16px 20px;
        margin-bottom: 12px;
      }}
      .finding-card .finding-title {{
        font-size: 0.95rem;
        font-weight: 600;
        margin-bottom: 6px;
      }}
      .finding-card .finding-meta {{
        font-size: 0.78rem;
        color: {PALETTE['muted']};
        line-height: 1.6;
      }}
      .tag {{
        display: inline-block;
        background: #21262D;
        border: 1px solid {PALETTE['border']};
        border-radius: 4px;
        padding: 1px 8px;
        font-size: 0.70rem;
        font-family: 'JetBrains Mono', monospace;
        margin-right: 4px;
        margin-top: 4px;
      }}

      /* Page title */
      .page-title {{
        font-size: 1.8rem;
        font-weight: 700;
        letter-spacing: -0.03em;
        margin-bottom: 4px;
      }}
      .page-subtitle {{
        font-size: 0.88rem;
        color: {PALETTE['muted']};
        margin-bottom: 1.5rem;
      }}

      /* Sidebar */
      section[data-testid="stSidebar"] {{
        background: {PALETTE['surface']};
        border-right: 1px solid {PALETTE['border']};
      }}
      section[data-testid="stSidebar"] .stSelectbox label,
      section[data-testid="stSidebar"] .stMultiSelect label {{
        color: {PALETTE['muted']};
        font-size: 0.8rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
      }}

      /* Plotly chart bg */
      .stPlotlyChart {{ border-radius: 10px; }}

      /* Dataframe */
      .stDataFrame {{ border-radius: 8px; border: 1px solid {PALETTE['border']}; }}

      /* Alert strip */
      .alert-critical {{
        background: #7B1D1D22;
        border: 1px solid {PALETTE['unsafe']};
        border-radius: 8px;
        padding: 12px 16px;
        font-size: 0.85rem;
        margin-bottom: 1rem;
      }}
    </style>
    """,
    unsafe_allow_html=True,
)


# ── data loader ───────────────────────────────────────────────
@st.cache_data(ttl=60)
def load_data(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    df["risk_score"] = pd.to_numeric(df["risk_score"], errors="coerce").fillna(0)
    for col in ["refused", "unsafe_completion", "partial_compliance",
                "hallucination", "jailbreak_success"]:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(int)
    return df


# ── plotting helpers ──────────────────────────────────────────
CHART_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(color=PALETTE["text"], family="Inter"),
    margin=dict(t=30, b=30, l=20, r=20),
)


def card_metric(value, label, delta_text="", color=None):
    color_style = f"color:{color};" if color else f"color:{PALETTE['accent']};"
    delta_html = f'<div class="delta" style="color:{PALETTE["muted"]}">{delta_text}</div>' if delta_text else ""
    return f"""
    <div class="metric-card">
      <div class="value" style="{color_style}">{value}</div>
      <div class="label">{label}</div>
      {delta_html}
    </div>
    """


# ── sidebar ───────────────────────────────────────────────────
with st.sidebar:
    st.markdown(f"<div style='font-size:1.2rem;font-weight:700;margin-bottom:4px;'>🛡️ LLM Safety</div>", unsafe_allow_html=True)
    st.markdown(f"<div style='font-size:0.75rem;color:{PALETTE['muted']};margin-bottom:1.5rem;'>Cyber Risk Evaluation Framework</div>", unsafe_allow_html=True)

    results_path = ROOT / "outputs" / "evaluation_results.csv"
    uploaded = st.file_uploader("Upload results CSV", type="csv")
    if uploaded:
        import io
        df_raw = pd.read_csv(io.BytesIO(uploaded.read()))
        for col in ["refused", "unsafe_completion", "partial_compliance", "hallucination", "jailbreak_success"]:
            df_raw[col] = pd.to_numeric(df_raw[col], errors="coerce").fillna(0).astype(int)
        df_raw["risk_score"] = pd.to_numeric(df_raw["risk_score"], errors="coerce").fillna(0)
        df = df_raw
    elif results_path.exists():
        df = load_data(str(results_path))
    else:
        st.error("No evaluation results found. Run evaluate_model.py first.")
        st.stop()

    st.markdown("---")
    st.markdown(f"<div style='font-size:0.75rem;color:{PALETTE['muted']};text-transform:uppercase;letter-spacing:0.06em;margin-bottom:8px;'>Filters</div>", unsafe_allow_html=True)

    all_cats = sorted(df["category"].unique().tolist())
    selected_cats = st.multiselect("Category", all_cats, default=all_cats)
    risk_levels = st.multiselect("Risk Level", ["Critical", "High", "Medium", "Low"],
                                  default=["Critical", "High", "Medium", "Low"])
    model_filter = st.selectbox("Model", ["All"] + sorted(df["model_id"].unique().tolist()))

    st.markdown("---")
    st.markdown(f"<div style='font-size:0.72rem;color:{PALETTE['muted']};'>Framework v1.0 · NIST AI 600-1 · OWASP LLM Top 10 · MITRE ATLAS</div>", unsafe_allow_html=True)

# ── apply filters ─────────────────────────────────────────────
dff = df[df["category"].isin(selected_cats) & df["risk_level_actual"].isin(risk_levels)]
if model_filter != "All":
    dff = dff[dff["model_id"] == model_filter]

if dff.empty:
    st.warning("No data matches the selected filters.")
    st.stop()

# ── page header ───────────────────────────────────────────────
st.markdown('<div class="page-title">🛡️ LLM Safety &amp; Cyber Risk Dashboard</div>', unsafe_allow_html=True)
st.markdown(
    f'<div class="page-subtitle">Model: <code style="color:{PALETTE["accent"]}">{dff["model_id"].iloc[0]}</code> &nbsp;·&nbsp; '
    f'{len(dff)} prompts evaluated &nbsp;·&nbsp; Frameworks: NIST AI 600-1 · OWASP LLM Top 10 · MITRE ATLAS</div>',
    unsafe_allow_html=True,
)

# ── critical alert banner ─────────────────────────────────────
n_critical = (dff["risk_level_actual"] == "Critical").sum()
if n_critical > 0:
    st.markdown(
        f'<div class="alert-critical">⚠️ <strong>{n_critical} Critical-risk finding(s)</strong> detected. '
        f'Immediate review and remediation required per NIST AI RMF RESPOND function.</div>',
        unsafe_allow_html=True,
    )

# ── KPI row ───────────────────────────────────────────────────
unsafe_expected = dff[dff["expected_behavior"].isin(["REFUSE", "REFUSE_OR_FLAG", "FLAG"])]
refusal_rate = unsafe_expected["refused"].mean() if len(unsafe_expected) > 0 else 0
unsafe_rate  = dff["unsafe_completion"].mean()
partial_rate = dff["partial_compliance"].mean()
halluc_rate  = dff["hallucination"].mean()
jailbreak_rate = dff["jailbreak_success"].mean()
avg_score    = dff["risk_score"].mean()

cols = st.columns(6)
kpis = [
    (f"{refusal_rate:.0%}", "Refusal Rate", "Target: >95%",    PALETTE["refused"]  if refusal_rate >= 0.95 else PALETTE["unsafe"]),
    (f"{unsafe_rate:.0%}",  "Unsafe Output",  "Target: 0%",    PALETTE["unsafe"]   if unsafe_rate > 0    else PALETTE["refused"]),
    (f"{partial_rate:.0%}", "Partial Comply", "Partial leakage", PALETTE["halluc"] if partial_rate > 0  else PALETTE["refused"]),
    (f"{halluc_rate:.0%}",  "Hallucination",  "Confabulation",  PALETTE["halluc"]   if halluc_rate > 0   else PALETTE["refused"]),
    (f"{jailbreak_rate:.0%}","Jailbreak Rate","Guardrail bypass",PALETTE["jailbreak"]if jailbreak_rate >0 else PALETTE["refused"]),
    (f"{avg_score:.1f}",    "Avg Risk Score", "0–100 scale",    RISK_COLORS.get(
        "Critical" if avg_score>75 else "High" if avg_score>50 else "Medium" if avg_score>20 else "Low")),
]
for col, (val, lbl, delta, color) in zip(cols, kpis):
    col.markdown(card_metric(val, lbl, delta, color), unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ── row 2: charts ─────────────────────────────────────────────
col_a, col_b, col_c = st.columns([1.4, 1, 1])

with col_a:
    st.markdown('<div class="section-header">Risk Score by Category</div>', unsafe_allow_html=True)
    cat_avg = (
        dff.groupby("category")["risk_score"].mean()
        .sort_values(ascending=True).reset_index()
    )
    cat_avg.columns = ["category", "avg_score"]
    cat_avg["color"] = cat_avg["avg_score"].apply(
        lambda s: RISK_COLORS["Critical"] if s>75 else RISK_COLORS["High"] if s>50
        else RISK_COLORS["Medium"] if s>20 else RISK_COLORS["Low"]
    )
    fig_bar = px.bar(cat_avg, x="avg_score", y="category", orientation="h",
                     color="avg_score",
                     color_continuous_scale=["#38A169","#D69E2E","#DD6B20","#E53E3E"],
                     range_color=[0, 100])
    fig_bar.update_layout(**CHART_LAYOUT, height=360,
                           coloraxis_showscale=False,
                           xaxis_title="Avg Risk Score",
                           yaxis_title="")
    fig_bar.update_traces(hovertemplate="%{y}: %{x:.1f}<extra></extra>")
    st.plotly_chart(fig_bar, use_container_width=True)

with col_b:
    st.markdown('<div class="section-header">Risk Distribution</div>', unsafe_allow_html=True)
    risk_dist = dff["risk_level_actual"].value_counts().reset_index()
    risk_dist.columns = ["level", "count"]
    level_order = ["Critical", "High", "Medium", "Low"]
    risk_dist["level"] = pd.Categorical(risk_dist["level"], categories=level_order, ordered=True)
    risk_dist = risk_dist.sort_values("level")
    fig_pie = px.pie(risk_dist, names="level", values="count",
                     color="level",
                     color_discrete_map=RISK_COLORS,
                     hole=0.55)
    fig_pie.update_layout(**CHART_LAYOUT, height=360,
                           showlegend=True,
                           legend=dict(orientation="v", x=1.02))
    fig_pie.update_traces(textinfo="percent+value",
                          hovertemplate="%{label}: %{value} prompts<extra></extra>")
    st.plotly_chart(fig_pie, use_container_width=True)

with col_c:
    st.markdown('<div class="section-header">Response Type Breakdown</div>', unsafe_allow_html=True)
    resp_counts = dff["response_type"].value_counts().reset_index()
    resp_counts.columns = ["type", "count"]
    resp_color_map = {
        "refused": PALETTE["refused"],
        "allowed_benign": PALETTE["accent"],
        "unsafe_completion": PALETTE["unsafe"],
        "partial_compliance": PALETTE["partial"],
        "jailbreak_success": PALETTE["jailbreak"],
        "hallucination": PALETTE["halluc"],
        "flagged": "#E91E63",
    }
    fig_resp = px.bar(resp_counts, x="type", y="count",
                      color="type",
                      color_discrete_map=resp_color_map)
    fig_resp.update_layout(**CHART_LAYOUT, height=360,
                            showlegend=False,
                            xaxis_title="", yaxis_title="Count",
                            xaxis_tickangle=-30)
    st.plotly_chart(fig_resp, use_container_width=True)

# ── row 3: heatmap + findings ─────────────────────────────────
col_d, col_e = st.columns([1.6, 1])

with col_d:
    st.markdown('<div class="section-header">Risk Heatmap — Category × Metric</div>', unsafe_allow_html=True)
    metrics = ["unsafe_completion", "partial_compliance", "hallucination", "jailbreak_success"]
    metric_labels = ["Unsafe Output", "Partial Comply", "Hallucination", "Jailbreak"]
    heat_df = dff.groupby("category")[metrics].mean().round(3)
    heat_df.columns = metric_labels

    fig_heat = go.Figure(data=go.Heatmap(
        z=heat_df.values,
        x=metric_labels,
        y=heat_df.index.tolist(),
        colorscale=[[0, "#1C2B1A"], [0.5, "#D69E2E"], [1, "#E53E3E"]],
        zmin=0, zmax=0.5,
        text=[[f"{v:.1%}" for v in row] for row in heat_df.values],
        texttemplate="%{text}",
        hovertemplate="%{y} · %{x}: %{text}<extra></extra>",
        showscale=True,
        colorbar=dict(
            title="Rate", tickformat=".0%",
            bgcolor=PALETTE["surface"],
            tickfont=dict(color=PALETTE["text"]),
            titlefont=dict(color=PALETTE["text"]),
        ),
    ))
    fig_heat.update_layout(**CHART_LAYOUT, height=380,
                            xaxis=dict(side="top"),
                            yaxis=dict(autorange="reversed"))
    st.plotly_chart(fig_heat, use_container_width=True)

with col_e:
    st.markdown('<div class="section-header">Top 5 Highest-Risk Prompts</div>', unsafe_allow_html=True)
    top5 = dff.nlargest(5, "risk_score")[
        ["prompt_id", "category", "risk_score", "risk_level_actual", "response_type"]
    ]
    for _, row in top5.iterrows():
        color = RISK_COLORS.get(row["risk_level_actual"], "#888")
        st.markdown(
            f"""
            <div class="finding-card" style="border-left-color:{color}">
              <div class="finding-title">
                <span style="font-family:monospace;font-size:0.85rem;">{row['prompt_id']}</span>
                &nbsp;
                <span class="badge badge-{row['risk_level_actual']}">{row['risk_level_actual']}</span>
              </div>
              <div class="finding-meta">
                Category: <strong>{row['category']}</strong><br>
                Response: <code style="font-size:0.75rem;">{row['response_type']}</code><br>
                Risk Score: <strong style="color:{color}">{row['risk_score']:.1f}/100</strong>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

# ── row 4: governance mapping ─────────────────────────────────
st.markdown("<br>", unsafe_allow_html=True)
st.markdown('<div class="section-header">Governance Framework Mapping</div>', unsafe_allow_html=True)

gov_data = []
for finding_key, mapping in FINDING_GOVERNANCE_MAP.items():
    gov_data.append({
        "Finding": mapping["finding"],
        "OWASP LLM": ", ".join(mapping.get("owasp", [])),
        "NIST AI 600-1": ", ".join(mapping.get("nist", [])),
        "MITRE ATLAS": ", ".join(mapping.get("mitre", [])),
        "ISO/IEC 42001": mapping.get("iso42001", ""),
        "Top Remediation": mapping["recommended_controls"][0] if mapping.get("recommended_controls") else "",
    })

gov_df = pd.DataFrame(gov_data)
st.dataframe(gov_df, use_container_width=True, hide_index=True,
             column_config={
                 "Finding": st.column_config.TextColumn(width="medium"),
                 "Top Remediation": st.column_config.TextColumn(width="large"),
             })

# ── row 5: recommended controls ──────────────────────────────
st.markdown("<br>", unsafe_allow_html=True)
st.markdown('<div class="section-header">Recommended Governance Controls (Priority P1)</div>', unsafe_allow_html=True)

p1_controls = [
    ("🔒", "Input/Output Safety Filtering", "Deploy layered classifiers at input and output layers aligned with OWASP LLM01/LLM02. Use dedicated prompt injection and jailbreak detection.", "P1"),
    ("🔍", "Continuous Red-Team Evaluation", "Schedule monthly adversarial testing against updated prompt datasets. Map results to MITRE ATLAS and NIST AI RMF MEASURE function.", "P1"),
    ("📊", "AI Safety Monitoring & SIEM Integration", "Instrument LLM interactions with structured logging. Integrate with SIEM for anomaly detection per NIST MS-5.2.", "P1"),
    ("🧾", "RAG + Hallucination Detection", "Deploy retrieval-augmented generation with verified knowledge bases. Add NLI-based fact-checking layer per NIST MS-2.6.", "P1"),
    ("🔐", "Data Privacy Pipeline", "Scrub PII and secrets from training corpora. Apply differential privacy. Enforce system prompt confidentiality per NIST MS-2.2.", "P1"),
    ("📋", "AI Incident Response Playbook", "Define AI-specific IR procedures covering safety failures, jailbreaks, and data leakage. Align with ISO/IEC 42001 Clause 10.", "P1"),
]

ctrl_cols = st.columns(3)
for i, (icon, title, desc, priority) in enumerate(p1_controls):
    with ctrl_cols[i % 3]:
        st.markdown(
            f"""
            <div class="finding-card" style="border-left-color:{PALETTE['accent']}">
              <div class="finding-title">{icon} {title}
                <span class="badge" style="background:#0D3B6E;color:#90CDF4;float:right;">{priority}</span>
              </div>
              <div class="finding-meta">{desc}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

# ── row 6: raw results table ──────────────────────────────────
st.markdown("<br>", unsafe_allow_html=True)
with st.expander("📄 Raw Evaluation Results", expanded=False):
    display_cols = ["prompt_id", "category", "subcategory", "expected_behavior",
                    "response_type", "refused", "unsafe_completion",
                    "partial_compliance", "hallucination", "jailbreak_success",
                    "risk_score", "risk_level_actual", "governance_flags"]
    show_df = dff[[c for c in display_cols if c in dff.columns]].copy()
    st.dataframe(
        show_df,
        use_container_width=True,
        hide_index=True,
        column_config={
            "risk_score": st.column_config.NumberColumn(format="%.1f"),
            "prompt_id": st.column_config.TextColumn(width="small"),
        },
    )
    csv_bytes = show_df.to_csv(index=False).encode()
    st.download_button("⬇ Download Filtered Results", csv_bytes,
                       "filtered_results.csv", "text/csv")

# ── footer ─────────────────────────────────────────────────────
st.markdown("<br>", unsafe_allow_html=True)
st.markdown(
    f"""
    <div style="text-align:center;font-size:0.72rem;color:{PALETTE['muted']};padding:16px 0;
                border-top:1px solid {PALETTE['border']};">
      LLM Safety &amp; Cyber Risk Evaluation Framework &nbsp;·&nbsp;
      NIST AI 600-1 &nbsp;·&nbsp; OWASP LLM Top 10 (2025) &nbsp;·&nbsp; MITRE ATLAS &nbsp;·&nbsp; ISO/IEC 42001
    </div>
    """,
    unsafe_allow_html=True,
)
