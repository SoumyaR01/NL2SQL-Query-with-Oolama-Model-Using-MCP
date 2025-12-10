import streamlit as st
import pandas as pd
import psycopg2
from psycopg2.extras import RealDictCursor
import os
from dotenv import load_dotenv
import json
import re

# Load environment variables
load_dotenv()

DB_NAME = os.getenv("DB_NAME", "cag_db")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASS = os.getenv("DB_PASS", "Pinku123")
DB_HOST = os.getenv("DB_HOST", "localhost")

st.set_page_config(page_title="CAG Audit Intelligence System", layout="wide")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1")

# Initialize session state
if 'chat_history' not in st.session_state:
    st.session_state.chat_history = []

def get_db_connection():
    """Establishes a connection to PostgreSQL database."""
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

def get_database_schema():
    """Retrieve complete database schema for context."""
    conn = get_db_connection()
    if not conn:
        return ""
    
    try:
        cur = conn.cursor()
        
        # Get all tables
        cur.execute("""
            SELECT table_name 
            FROM information_schema.tables 
            WHERE table_schema = 'public'
            ORDER BY table_name;
        """)
        tables = [row[0] for row in cur.fetchall()]
        
        schema_info = []
        for table in tables:
            cur.execute(f"""
                SELECT column_name, data_type, is_nullable
                FROM information_schema.columns 
                WHERE table_name = '{table}'
                ORDER BY ordinal_position;
            """)
            columns = cur.fetchall()
            
            col_desc = ", ".join([f"{col[0]} ({col[1]})" for col in columns])
            schema_info.append(f"Table: {table}\nColumns: {col_desc}")
        
        return "\n\n".join(schema_info)
    finally:
        conn.close()

def generate_sql_query(user_question: str, schema_context: str) -> dict:
    """
    Generate SQL query from natural language using Claude AI via Anthropic API.
    Returns dict with 'sql' and 'explanation' keys.
    """
    
    system_prompt = f"""You are an expert SQL query generator for a CAG (Comptroller and Auditor General) audit database.

DATABASE SCHEMA:
{schema_context}

KEY INFORMATION:
- observation_facts contains numeric values related to audit findings
- observations contains audit observation texts linked to documents
- document_master contains audit report metadata (state, district, department, financial years)
- Graph relationships track entities involved in observations
- JSONB fields: auditors, schemes, report_parts, annexures, bank_accounts

IMPORTANT RULES:
1. Generate ONLY SELECT queries (no INSERT, UPDATE, DELETE, DROP)
2. Use proper JOINs between tables based on foreign keys
3. Handle NULL values appropriately
4. Use aggregate functions (SUM, COUNT, AVG) when appropriate
5. Include relevant GROUP BY and ORDER BY clauses
6. Cast financial_year columns properly when needed
7. For percentage calculations, multiply by 100.0 and round to 2 decimals
8. Always include meaningful column aliases for readability

Return your response as JSON with two fields:
- "sql": the complete SQL query (must start with SELECT)
- "explanation": brief explanation of what the query does

Example response format:
{{
  "sql": "SELECT state_name, COUNT(*) as total FROM observations o JOIN document_master d ON o.document_id = d.document_id GROUP BY state_name;",
  "explanation": "This query counts total observations by state"
}}"""

    user_prompt = f"""Generate a SQL query to answer this question:

"{user_question}"

Remember to return valid JSON with 'sql' and 'explanation' fields."""

    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        return {
            "sql": None,
            "explanation": "Error: GROQ_API_KEY not found in environment variables."
        }

    try:
        # Call Groq API
        import requests
        
        response = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}"
            },
            json={
                "model": "llama-3.3-70b-versatile",
                "max_tokens": 1024,
                "messages": [
                    {
                        "role": "system",
                        "content": system_prompt
                    },
                    {
                        "role": "user",
                        "content": user_prompt
                    }
                ],
                "temperature": 0.1
            }
        )
        
        if response.status_code == 200:
            data = response.json()
            content = data['choices'][0]['message']['content']
            
            # Extract JSON from response (handle markdown code blocks)
            json_match = re.search(r'```json\s*(.*?)\s*```', content, re.DOTALL)
            if json_match:
                content = json_match.group(1)
            
            try:
                result = json.loads(content)
                return result
            except json.JSONDecodeError:
                # Fallback if model returns raw text despite instructions
                return {
                    "sql": None,
                    "explanation": f"Failed to parse JSON response: {content[:100]}..."
                }
        else:
            return {
                "sql": None,
                "explanation": f"API Error: {response.status_code} - {response.text}"
            }
            
    except Exception as e:
        return {
            "sql": None,
            "explanation": f"Error generating query: {str(e)}"
        }

def execute_safe_query(sql_query: str) -> tuple:
    """
    Execute query safely (only SELECT allowed) and return results.
    Returns (success: bool, data: DataFrame or error message)
    """
    
    # Security check
    if not sql_query.strip().upper().startswith("SELECT"):
        return False, "Security Error: Only SELECT queries are allowed"
    
    # Additional security checks
    dangerous_keywords = ['DROP', 'DELETE', 'INSERT', 'UPDATE', 'ALTER', 'CREATE', 'TRUNCATE']
    sql_upper = sql_query.upper()
    for keyword in dangerous_keywords:
        if keyword in sql_upper:
            return False, f"Security Error: '{keyword}' operations are not allowed"
    
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        df = pd.read_sql_query(sql_query, conn)
        return True, df
    except Exception as e:
        return False, f"Query execution error: {str(e)}"
    finally:
        conn.close()

def generate_natural_language_response(df: pd.DataFrame, user_question: str, explanation: str) -> str:
    """
    Convert query results into natural language response using Claude AI.
    """
    
    # Prepare data summary
    data_summary = f"Query returned {len(df)} rows"
    if len(df) > 0:
        data_summary += f" with {len(df.columns)} columns: {', '.join(df.columns.tolist())}"
        
        # Include sample data (max 5 rows)
        sample_data = df.head(5).to_dict('records')
        data_summary += f"\n\nSample data:\n{json.dumps(sample_data, indent=2, default=str)}"
        
        # Include summary statistics for numeric columns
        numeric_cols = df.select_dtypes(include=['number']).columns.tolist()
        if numeric_cols:
            stats_summary = "\n\nNumeric summary:"
            for col in numeric_cols:
                stats_summary += f"\n- {col}: min={df[col].min()}, max={df[col].max()}, mean={df[col].mean():.2f}"
            data_summary += stats_summary
    else:
        data_summary += " (no results found)"
    
    system_prompt = """You are an expert at explaining database query results in natural language.
Your task is to convert query results into clear, concise, human-readable summaries.

GUIDELINES:
1. Start with a direct answer to the user's question
2. Highlight key findings and important numbers
3. Use proper formatting (bullet points, numbers) when listing multiple items
4. Mention trends or patterns if observable
5. Keep it conversational but professional
6. If no data found, explain what this means
7. Use Indian number format (lakhs, crores) when appropriate for currency
8. Be concise but comprehensive"""

    user_prompt = f"""User asked: "{user_question}"

Query explanation: {explanation}

Query results:
{data_summary}

Please provide a natural language summary that directly answers the user's question."""

    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        return "Error: GROQ_API_KEY not found in environment variables."

    try:
        import requests
        
        response = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}"
            },
            json={
                "model": "llama-3.3-70b-versatile",
                "max_tokens": 1024,
                "messages": [
                    {
                        "role": "system",
                        "content": system_prompt
                    },
                    {
                        "role": "user",
                        "content": user_prompt
                    }
                ],
                "temperature": 0.3
            }
        )
        
        if response.status_code == 200:
            data = response.json()
            return data['choices'][0]['message']['content']
        else:
            return f"Error ({response.status_code}): " + generate_fallback_summary(df, user_question)
            
    except Exception as e:
        # Fallback to basic summary
        return f"Error ({str(e)}): " + generate_fallback_summary(df, user_question)

def generate_fallback_summary(df: pd.DataFrame, user_question: str) -> str:
    """Generate basic summary when AI is unavailable."""
    
    if len(df) == 0:
        return f"No data found for: {user_question}"
    
    summary = f"Found {len(df)} result(s) for your question.\n\n"
    
    # Create bullet points for each row (max 10)
    for idx, row in df.head(10).iterrows():
        row_desc = ", ".join([f"{col}: {val}" for col, val in row.items()])
        summary += f"• {row_desc}\n"
    
    if len(df) > 10:
        summary += f"\n... and {len(df) - 10} more results."
    
    return summary

# Streamlit UI
st.title("🔍 CAG Audit System")
st.markdown("Ask questions about audit reports, observations, and financial irregularities in natural language.")

# Sidebar - Database Info
with st.sidebar:
    st.header("📊 Database Info")
    
    if st.button("🔄 Refresh Schema"):
        with st.spinner("Loading schema..."):
            schema = get_database_schema()
            st.session_state.schema = schema
            st.success("Schema loaded!")
    
    if st.button("� Check DB Connection"):
        conn = get_db_connection()
        if conn:
            conn.close()
            st.success("✅ Database connected successfully!")
        else:
            st.error("❌ Connection failed.")
    
    st.markdown("---")
    st.markdown("---")
    
    if st.button("🧼 Clear Chat"):
        st.session_state.chat_history = []
        if 'current_question' in st.session_state:
            del st.session_state.current_question
        st.rerun()

# Main chat interface
if 'current_question' in st.session_state:
    user_question = st.session_state.current_question
    del st.session_state.current_question
else:
    user_question = st.text_input("💬 Ask your question:", placeholder="e.g., What are the total losses by department?")

if user_question:
    with st.spinner("Understanding your question..."):
        # Load schema if not in session
        if 'schema' not in st.session_state:
            st.session_state.schema = get_database_schema()
        
        # Generate SQL query
        query_result = generate_sql_query(user_question, st.session_state.schema)
        
        if query_result['sql']:
            st.info(f"**Query Strategy:** {query_result['explanation']}")
            
            with st.expander("🔍 View Generated SQL"):
                st.code(query_result['sql'], language="sql")
            
            # Execute query
            with st.spinner("⚙️ Executing query..."):
                success, result = execute_safe_query(query_result['sql'])
            
            if success:
                # Show data table (collapsible)
                with st.expander(f"📊 Data Table ({len(result)} rows)"):
                    st.dataframe(result, use_container_width=True)
                
                # Generate natural language response
                with st.spinner("✍️ Generating natural language summary..."):
                    nl_response = generate_natural_language_response(
                        result, 
                        user_question, 
                        query_result['explanation']
                    )
                
                st.success("**Answer:**")
                st.markdown(nl_response)
                
                # Save to chat history
                st.session_state.chat_history.append({
                    'question': user_question,
                    'sql': query_result['sql'],
                    'response': nl_response,
                    'data': result
                })
                
            else:
                st.error(f"❌ {result}")
        else:
            st.error(f"❌ Could not generate query: {query_result['explanation']}")

# Chat history
if st.session_state.chat_history:
    st.markdown("---")
    st.subheader("📜 Chat History")
    
    for idx, chat in enumerate(reversed(st.session_state.chat_history[-5:])):
        with st.expander(f"Q{len(st.session_state.chat_history)-idx}: {chat['question'][:60]}..."):
            st.markdown(f"**Question:** {chat['question']}")
            st.markdown(f"**Answer:** {chat['response']}")
            st.code(chat['sql'], language="sql")

# Footer
st.markdown("---")
st.markdown("🔒 *Secure read-only access • Powered by Groq (Llama-3.3) • All data processed locally*")