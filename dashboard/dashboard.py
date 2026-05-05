import sqlite3
import pandas as pd
import streamlit as st


DB_PATH = "data/siem.db"


def load_alerts():
    conn = sqlite3.connect(DB_PATH)

    query = """
    SELECT
        alert_timestamp,
        rule,
        severity,
        user,
        ip,
        event_type,
        description
    FROM alerts
    ORDER BY alert_timestamp DESC
    """

    df = pd.read_sql_query(query, conn)
    conn.close()

    return df


st.set_page_config(
    page_title="SIEM Caseiro em Python",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SIEM Caseiro em Python")
st.write("Dashboard simples para visualização de alertas de segurança.")

df = load_alerts()

if df.empty:
    st.warning("Nenhum alerta encontrado. Rode primeiro: python src/main.py")
else:
    total_alerts = len(df)
    critical_alerts = len(df[df["severity"] == "critical"])
    high_alerts = len(df[df["severity"] == "high"])
    medium_alerts = len(df[df["severity"] == "medium"])

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total de alertas", total_alerts)
    col2.metric("Críticos", critical_alerts)
    col3.metric("Altos", high_alerts)
    col4.metric("Médios", medium_alerts)

    st.divider()

    st.subheader("Alertas por severidade")
    severity_count = df["severity"].value_counts()
    st.bar_chart(severity_count)

    st.subheader("Alertas por regra")
    rule_count = df["rule"].value_counts()
    st.bar_chart(rule_count)

    st.subheader("Tabela de alertas")
    st.dataframe(df, use_container_width=True)

    st.subheader("Filtrar por severidade")
    severity_filter = st.selectbox(
        "Escolha a severidade:",
        ["Todos", "critical", "high", "medium"]
    )

    if severity_filter != "Todos":
        filtered_df = df[df["severity"] == severity_filter]
    else:
        filtered_df = df

    st.dataframe(filtered_df, use_container_width=True)