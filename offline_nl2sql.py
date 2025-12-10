import streamlit as st
import pandas as pd
import psycopg2
from psycopg2.extras import RealDictCursor
import os
from dotenv import load_dotenv
import re

# Load environment variables
load_dotenv()

DB_NAME = os.getenv("DB_NAME", "cag_db")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASS = os.getenv("DB_PASS", "Pinku123")
DB_HOST = os.getenv("DB_HOST", "localhost")

st.set_page_config(page_title="CAG Audit Intelligence (Offline)", layout="wide")

def get_db_connection():
    """Establishes PostgreSQL connection."""
    try:
        conn = psycopg2.connect(
            dbname=DB_NAME,
            user=DB_USER,
            password=DB_PASS,
            host=DB_HOST
        )
        return conn
    except Exception as e:
        st.error(f"Database connection failed: {str(e)}")
        return None

def execute_safe_query(sql_query: str) -> tuple:
    """Execute query safely (SELECT only)."""
    if not sql_query.strip().upper().startswith("SELECT"):
        return False, "Security Error: Only SELECT queries allowed"
    
    dangerous = ['DROP', 'DELETE', 'INSERT', 'UPDATE', 'ALTER', 'CREATE', 'TRUNCATE']
    for keyword in dangerous:
        if keyword in sql_query.upper():
            return False, f"Security Error: '{keyword}' not allowed"
    
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        df = pd.read_sql_query(sql_query, conn)
        return True, df
    except Exception as e:
        return False, f"Query error: {str(e)}"
    finally:
        conn.close()

# Knowledge Base of Pre-defined Queries
QUERY_TEMPLATES = {
    "state_analysis": {
        "patterns": ["state", "states", "by state", "state wise", "state-wise"],
        "query": """
            SELECT 
                d.state_name as "State",
                COUNT(DISTINCT d.document_id) as "Total Reports",
                COUNT(o.observation_id) as "Total Observations",
                COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as "High Severity",
                COALESCE(ROUND(SUM(f.numeric_value)::numeric, 2), 0) as "Financial Impact (Crores)",
                COUNT(DISTINCT d.department_name) as "Departments Audited"
            FROM document_master d
            LEFT JOIN observations o ON d.document_id = o.document_id
            LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
            GROUP BY d.state_name
            ORDER BY "Financial Impact (Crores)" DESC;
        """,
        "summary_template": "Analysis across states:\n{summary}"
    },
    
    "department_analysis": {
        "patterns": ["department", "departments", "by department", "department wise"],
        "query": """
            SELECT 
                d.department_name as "Department",
                COUNT(o.observation_id) as "Total Observations",
                COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as "High Severity",
                COUNT(CASE WHEN o.severity = 'Medium' THEN 1 END) as "Medium Severity",
                COALESCE(ROUND(SUM(f.numeric_value)::numeric, 2), 0) as "Total Loss (Crores)",
                COALESCE(ROUND(AVG(f.numeric_value)::numeric, 2), 0) as "Avg Loss per Finding"
            FROM document_master d
            LEFT JOIN observations o ON d.document_id = o.document_id
            LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
            GROUP BY d.department_name
            ORDER BY "Total Loss (Crores)" DESC;
        """,
        "summary_template": "Department-wise analysis:\n{summary}"
    },
    
    "high_severity": {
        "patterns": ["high severity", "critical", "high priority", "serious"],
        "query": """
            SELECT 
                d.state_name as "State",
                d.department_name as "Department",
                ot.obs_type_name as "Type",
                o.observation_text as "Observation",
                COALESCE(ROUND(SUM(f.numeric_value)::numeric, 2), 0) as "Financial Impact (Crores)",
                o.status as "Status"
            FROM observations o
            JOIN document_master d ON o.document_id = d.document_id
            JOIN observation_type_master ot ON o.obs_type_id = ot.obs_type_id
            LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
            WHERE o.severity = 'High'
            GROUP BY d.state_name, d.department_name, ot.obs_type_name, 
                     o.observation_text, o.status
            ORDER BY "Financial Impact (Crores)" DESC;
        """,
        "summary_template": "High severity observations found:\n{summary}"
    },
    
    "observation_types": {
        "patterns": ["observation type", "types of observation", "irregularities", "categories"],
        "query": """
            SELECT 
                ot.obs_type_name as "Observation Type",
                COUNT(o.observation_id) as "Frequency",
                COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as "High Severity Count",
                COALESCE(ROUND(SUM(f.numeric_value)::numeric, 2), 0) as "Total Financial Impact",
                COALESCE(ROUND(AVG(f.numeric_value)::numeric, 2), 0) as "Average Impact",
                COUNT(CASE WHEN o.status = 'Pending' THEN 1 END) as "Pending Actions"
            FROM observation_type_master ot
            LEFT JOIN observations o ON ot.obs_type_id = o.obs_type_id
            LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
            GROUP BY ot.obs_type_name
            ORDER BY "Total Financial Impact" DESC;
        """,
        "summary_template": "Observation type analysis:\n{summary}"
    },
    
    "financial_year": {
        "patterns": ["financial year", "year wise", "yearly", "by year", "trend"],
        "query": """
            SELECT 
                d.financial_year_start || '-' || d.financial_year_end as "Financial Year",
                COUNT(DISTINCT d.document_id) as "Reports",
                COUNT(o.observation_id) as "Observations",
                COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as "High Severity",
                COALESCE(ROUND(SUM(f.numeric_value)::numeric, 2), 0) as "Financial Impact"
            FROM document_master d
            LEFT JOIN observations o ON d.document_id = o.document_id
            LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
            GROUP BY d.financial_year_start, d.financial_year_end
            ORDER BY d.financial_year_start DESC;
        """,
        "summary_template": "Financial year trend:\n{summary}"
    },
    
    "pending_observations": {
        "patterns": ["pending", "unresolved", "open", "not resolved"],
        "query": """
            SELECT 
                d.state_name as "State",
                d.department_name as "Department",
                ot.obs_type_name as "Type",
                o.severity as "Severity",
                o.observation_text as "Observation",
                COALESCE(ROUND(SUM(f.numeric_value)::numeric, 2), 0) as "Financial Impact"
            FROM observations o
            JOIN document_master d ON o.document_id = d.document_id
            JOIN observation_type_master ot ON o.obs_type_id = ot.obs_type_id
            LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
            WHERE o.status = 'Pending'
            GROUP BY d.state_name, d.department_name, ot.obs_type_name, 
                     o.severity, o.observation_text
            ORDER BY o.severity DESC, "Financial Impact" DESC;
        """,
        "summary_template": "Pending observations:\n{summary}"
    },
    
    "idle_assets": {
        "patterns": ["idle", "non-functional", "not working", "unused", "asset"],
        "query": """
            SELECT 
                d.state_name as "State",
                d.department_name as "Department",
                o.observation_text as "Observation",
                f.subject as "Asset/Entity",
                f.output_non_amount as "Status"
            FROM observations o
            JOIN document_master d ON o.document_id = d.document_id
            JOIN observation_facts f ON o.observation_id = f.observation_id
            WHERE o.obs_type_id = (SELECT obs_type_id FROM observation_type_master WHERE obs_type_name = 'Idle Asset')
               OR f.output_non_amount ILIKE '%non-functional%'
               OR f.output_non_amount ILIKE '%inactive%';
        """,
        "summary_template": "Idle/non-functional assets:\n{summary}"
    },
    
    "total_loss": {
        "patterns": ["total loss", "total amount", "overall loss", "sum"],
        "query": """
            SELECT 
                COUNT(DISTINCT d.document_id) as "Total Reports",
                COUNT(o.observation_id) as "Total Observations",
                COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as "High Severity Count",
                COALESCE(ROUND(SUM(f.numeric_value)::numeric, 2), 0) as "Total Financial Loss (Crores)",
                COALESCE(ROUND(AVG(f.numeric_value)::numeric, 2), 0) as "Average Loss per Finding"
            FROM document_master d
            LEFT JOIN observations o ON d.document_id = o.document_id
            LEFT JOIN observation_facts f ON o.observation_id = f.observation_id;
        """,
        "summary_template": "Overall statistics:\n{summary}"
    },
    
    "auditor_info": {
        "patterns": ["auditor", "auditors", "who audited", "conducted by"],
        "query": """
            SELECT 
                d.state_name as "State",
                d.department_name as "Department",
                d.auditors as "Auditors",
                d.financial_year_start || '-' || d.financial_year_end as "Financial Year",
                COUNT(o.observation_id) as "Observations Found"
            FROM document_master d
            LEFT JOIN observations o ON d.document_id = o.document_id
            WHERE d.auditors IS NOT NULL
            GROUP BY d.state_name, d.department_name, d.auditors, 
                     d.financial_year_start, d.financial_year_end;
        """,
        "summary_template": "Auditor information:\n{summary}"
    },
    
    "schemes": {
        "patterns": ["scheme", "schemes", "program", "programmes"],
        "query": """
            SELECT 
                d.state_name as "State",
                d.department_name as "Department",
                d.schemes as "Schemes",
                COUNT(o.observation_id) as "Observations",
                COALESCE(ROUND(SUM(f.numeric_value)::numeric, 2), 0) as "Financial Impact"
            FROM document_master d
            LEFT JOIN observations o ON d.document_id = o.document_id
            LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
            WHERE d.schemes IS NOT NULL
            GROUP BY d.state_name, d.department_name, d.schemes;
        """,
        "summary_template": "Scheme-wise analysis:\n{summary}"
    }
}

def match_query_template(user_question: str):
    """Match user question to pre-defined query templates."""
    question_lower = user_question.lower()
    
    # Try exact pattern matching first
    for key, template in QUERY_TEMPLATES.items():
        for pattern in template["patterns"]:
            if pattern in question_lower:
                return template
    
    # Check for specific keywords
    if any(word in question_lower for word in ["karnataka", "kerala"]):
        # State-specific query
        state_name = "Karnataka" if "karnataka" in question_lower else "Kerala"
        template = QUERY_TEMPLATES["state_analysis"].copy()
        template["query"] = template["query"].replace(
            "GROUP BY d.state_name",
            f"WHERE d.state_name = '{state_name}' GROUP BY d.state_name"
        )
        return template
    
    return None

def generate_summary(df: pd.DataFrame, template: str) -> str:
    """Generate natural language summary from DataFrame."""
    if len(df) == 0:
        return "No data found for this query."
    
    summary_parts = []
    
    # Generate bullet points for top results (max 5)
    for idx, row in df.head(5).iterrows():
        parts = []
        for col, val in row.items():
            if pd.notna(val):
                # Format numbers nicely
                if isinstance(val, (int, float)) and col != "State" and col != "Department":
                    if val >= 1:
                        parts.append(f"{col}: {val:,.2f}")
                    else:
                        parts.append(f"{col}: {val}")
                else:
                    parts.append(f"{col}: {val}")
        
        summary_parts.append("• " + ", ".join(parts))
    
    if len(df) > 5:
        summary_parts.append(f"\n... and {len(df) - 5} more results")
    
    summary = "\n".join(summary_parts)
    return template.format(summary=summary)

# Streamlit UI
st.title("🔍 CAG Audit Intelligence System (Offline)")
st.markdown("Ask questions about audit reports in natural language. **No internet required!**")

# Sidebar
with st.sidebar:
    st.header("📚 Available Queries")
    st.markdown("""
    **State Analysis:**
    - Show me analysis by state
    - State wise observations
    
    **Department Analysis:**
    - Department wise losses
    - Observations by department
    
    **Severity & Types:**
    - High severity observations
    - Observation types and categories
    
    **Financial:**
    - Total financial losses
    - Year wise trend
    
    **Status:**
    - Pending observations
    - Idle assets
    
    **Details:**
    - Auditor information
    - Scheme wise analysis
    """)
    
    st.markdown("---")
    if st.button("🔄 Refresh Connection"):
        conn = get_db_connection()
        if conn:
            conn.close()
            st.success("✅ Database connected")

# Main interface
st.markdown("### 💬 Ask Your Question")

# Sample question buttons
col1, col2, col3 = st.columns(3)
with col1:
    if st.button("📊 State Analysis"):
        st.session_state.question = "Show me analysis by state"
with col2:
    if st.button("🔴 High Severity"):
        st.session_state.question = "Show me high severity observations"
with col3:
    if st.button("💰 Total Loss"):
        st.session_state.question = "What is the total financial loss?"

# Text input
user_question = st.text_input(
    "Type your question:",
    value=st.session_state.get('question', ''),
    placeholder="e.g., Show me department wise losses"
)

if user_question:
    with st.spinner("🔍 Searching for answer..."):
        # Match to template
        template = match_query_template(user_question)
        
        if template:
            st.info(f"**Query Type Detected:** {template.get('summary_template', '').split(':')[0]}")
            
            # Show SQL (collapsible)
            with st.expander("🔍 View SQL Query"):
                st.code(template["query"], language="sql")
            
            # Execute query
            success, result = execute_safe_query(template["query"])
            
            if success:
                # Show summary
                summary = generate_summary(result, template["summary_template"])
                st.success("**Answer:**")
                st.markdown(summary)
                
                # Show data table
                st.markdown("---")
                st.subheader("📊 Detailed Data")
                st.dataframe(result, use_container_width=True)
                
                # Download option
                csv = result.to_csv(index=False)
                st.download_button(
                    label="📥 Download as CSV",
                    data=csv,
                    file_name="audit_analysis.csv",
                    mime="text/csv"
                )
            else:
                st.error(f"❌ {result}")
        else:
            st.warning("🤔 I couldn't match your question to a known query pattern.")
            st.markdown("""
            **Try questions like:**
            - Show me analysis by state
            - What are the high severity observations?
            - Department wise financial losses
            - Total financial loss across all departments
            - Pending observations
            - Idle or non-functional assets
            - Year wise trend
            """)

# Footer
st.markdown("---")
st.markdown("🔒 **Secure read-only access** • 💻 **Fully offline** • 🎯 **Pattern-based query matching**")