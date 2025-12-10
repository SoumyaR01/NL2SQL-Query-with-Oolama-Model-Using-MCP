from mcp.server.fastmcp import FastMCP
import psycopg2
from psycopg2.extras import RealDictCursor
import pandas as pd
import os
from dotenv import load_dotenv
import json
import re
import subprocess

# Load environment variables
load_dotenv()

DB_NAME = os.getenv("DB_NAME", "cag_db")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASS = os.getenv("DB_PASS", "Pinku123")
DB_HOST = os.getenv("DB_HOST", "localhost")
SQL_DUMP_FILENAME = os.getenv("SQL_DUMP_FILENAME", "cag_04122025 (1).sql")
SQL_DUMP_PATH = os.path.join(os.getcwd(), SQL_DUMP_FILENAME)

# Initialize MCP Server
mcp = FastMCP("cag-audit-intelligence")

def get_db_connection():
    """Establishes a connection to the PostgreSQL database."""
    try:
        conn = psycopg2.connect(
            dbname=DB_NAME,
            user=DB_USER,
            password=DB_PASS,
            host=DB_HOST
        )
        return conn
    except Exception as e:
        raise RuntimeError(f"Failed to connect to database: {str(e)}")

@mcp.tool()
def get_full_schema() -> str:
    """
    Returns the complete database schema with all tables, columns, data types,
    and foreign key relationships. Essential for query generation.
    """
    conn = get_db_connection()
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
        
        schema_parts = []
        
        for table in tables:
            # Get columns
            cur.execute(f"""
                SELECT column_name, data_type, is_nullable, column_default
                FROM information_schema.columns 
                WHERE table_name = '{table}'
                ORDER BY ordinal_position;
            """)
            columns = cur.fetchall()
            
            col_lines = []
            for col in columns:
                nullable = "NULL" if col[2] == "YES" else "NOT NULL"
                default = f" DEFAULT {col[3]}" if col[3] else ""
                col_lines.append(f"  - {col[0]}: {col[1]} {nullable}{default}")
            
            # Get foreign keys
            cur.execute(f"""
                SELECT
                    kcu.column_name,
                    ccu.table_name AS foreign_table_name,
                    ccu.column_name AS foreign_column_name
                FROM information_schema.table_constraints AS tc
                JOIN information_schema.key_column_usage AS kcu
                  ON tc.constraint_name = kcu.constraint_name
                JOIN information_schema.constraint_column_usage AS ccu
                  ON ccu.constraint_name = tc.constraint_name
                WHERE tc.constraint_type = 'FOREIGN KEY' 
                  AND tc.table_name = '{table}';
            """)
            fks = cur.fetchall()
            
            fk_lines = []
            for fk in fks:
                fk_lines.append(f"  - {fk[0]} -> {fk[1]}.{fk[2]}")
            
            table_desc = f"\nTable: {table}\nColumns:\n" + "\n".join(col_lines)
            if fk_lines:
                table_desc += "\nForeign Keys:\n" + "\n".join(fk_lines)
            
            schema_parts.append(table_desc)
        
        return "\n".join(schema_parts)
    finally:
        conn.close()

@mcp.tool()
def list_tables() -> str:
    """Lists all tables in the public schema."""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            SELECT table_name 
            FROM information_schema.tables 
            WHERE table_schema = 'public'
            ORDER BY table_name;
        """)
        tables = [row[0] for row in cur.fetchall()]
        return json.dumps({"tables": tables})
    finally:
        conn.close()

@mcp.tool()
def get_table_schema(table_name: str) -> str:
    """Returns detailed schema for a specific table including sample data."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        
        # Get column info
        cur.execute(f"""
            SELECT column_name, data_type, is_nullable
            FROM information_schema.columns 
            WHERE table_name = '{table_name}'
            ORDER BY ordinal_position;
        """)
        columns = cur.fetchall()
        
        if not columns:
            return json.dumps({"error": f"Table '{table_name}' not found"})
        
        # Get sample data
        cur.execute(f"SELECT * FROM {table_name} LIMIT 3;")
        samples = cur.fetchall()
        
        # Get row count
        cur.execute(f"SELECT COUNT(*) as count FROM {table_name};")
        count = cur.fetchone()['count']
        
        result = {
            "table": table_name,
            "columns": [dict(row) for row in columns],
            "row_count": count,
            "sample_data": [dict(row) for row in samples]
        }
        
        return json.dumps(result, indent=2, default=str)
    finally:
        conn.close()

@mcp.tool()
def execute_read_query(sql_query: str) -> str:
    """
    Executes a READ-ONLY SQL query (SELECT only) and returns results as JSON.
    
    Security: Only SELECT statements are allowed. All modification queries are blocked.
    """
    
    # Security validation
    sql_stripped = sql_query.strip().upper()
    
    if not sql_stripped.startswith("SELECT"):
        return json.dumps({
            "error": "Security violation: Only SELECT queries are allowed",
            "query": sql_query
        })
    
    # Check for dangerous keywords
    dangerous = ['DROP', 'DELETE', 'INSERT', 'UPDATE', 'ALTER', 'CREATE', 'TRUNCATE', 'GRANT', 'REVOKE']
    for keyword in dangerous:
        if keyword in sql_stripped:
            return json.dumps({
                "error": f"Security violation: '{keyword}' operations are not allowed",
                "query": sql_query
            })
    
    conn = get_db_connection()
    try:
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute(sql_query)
        rows = cur.fetchall()
        
        result = {
            "success": True,
            "row_count": len(rows),
            "data": [dict(row) for row in rows]
        }
        
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        return json.dumps({
            "success": False,
            "error": str(e),
            "query": sql_query
        })
    finally:
        conn.close()

@mcp.tool()
def analyze_observations_by_state() -> str:
    """
    Analyzes audit observations grouped by state with financial impact.
    Returns comprehensive statistics by state.
    """
    query = """
        SELECT 
            d.state_name,
            COUNT(DISTINCT d.document_id) as total_reports,
            COUNT(o.observation_id) as total_observations,
            COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as high_severity,
            COUNT(CASE WHEN o.severity = 'Medium' THEN 1 END) as medium_severity,
            COUNT(CASE WHEN o.severity = 'Low' THEN 1 END) as low_severity,
            COALESCE(SUM(f.numeric_value), 0) as total_financial_impact,
            COUNT(DISTINCT d.department_name) as departments_audited
        FROM document_master d
        LEFT JOIN observations o ON d.document_id = o.document_id
        LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
        GROUP BY d.state_name
        ORDER BY total_financial_impact DESC;
    """
    return execute_read_query(query)

@mcp.tool()
def analyze_observations_by_department() -> str:
    """
    Analyzes audit observations grouped by department with financial impact.
    """
    query = """
        SELECT 
            d.department_name,
            COUNT(o.observation_id) as total_observations,
            COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as high_severity,
            COALESCE(SUM(f.numeric_value), 0) as total_financial_impact,
            COALESCE(AVG(f.numeric_value), 0) as avg_financial_impact,
            MIN(d.financial_year_start) as earliest_audit_year,
            MAX(d.financial_year_end) as latest_audit_year
        FROM document_master d
        LEFT JOIN observations o ON d.document_id = o.document_id
        LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
        GROUP BY d.department_name
        ORDER BY total_financial_impact DESC;
    """
    return execute_read_query(query)

@mcp.tool()
def analyze_observation_types() -> str:
    """
    Analyzes different types of observations with their frequency and financial impact.
    """
    query = """
        SELECT 
            ot.obs_type_name,
            COUNT(o.observation_id) as frequency,
            COALESCE(SUM(f.numeric_value), 0) as total_financial_impact,
            COALESCE(AVG(f.numeric_value), 0) as avg_financial_impact,
            COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as high_severity_count,
            COUNT(CASE WHEN o.status = 'Pending' THEN 1 END) as pending_count
        FROM observation_type_master ot
        LEFT JOIN observations o ON ot.obs_type_id = o.obs_type_id
        LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
        GROUP BY ot.obs_type_name
        ORDER BY total_financial_impact DESC;
    """
    return execute_read_query(query)

@mcp.tool()
def get_high_severity_observations() -> str:
    """
    Retrieves all high severity observations with their details and financial impact.
    """
    query = """
        SELECT 
            o.observation_id,
            d.state_name,
            d.department_name,
            ot.obs_type_name,
            o.observation_text,
            o.severity,
            o.status,
            COALESCE(SUM(f.numeric_value), 0) as financial_impact,
            f.unit
        FROM observations o
        JOIN document_master d ON o.document_id = d.document_id
        JOIN observation_type_master ot ON o.obs_type_id = ot.obs_type_id
        LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
        WHERE o.severity = 'High'
        GROUP BY o.observation_id, d.state_name, d.department_name, 
                 ot.obs_type_name, o.observation_text, o.severity, o.status, f.unit
        ORDER BY financial_impact DESC;
    """
    return execute_read_query(query)

@mcp.tool()
def analyze_financial_years() -> str:
    """
    Analyzes observations and financial impact across different financial years.
    """
    query = """
        SELECT 
            d.financial_year_start || '-' || d.financial_year_end as financial_year,
            COUNT(DISTINCT d.document_id) as reports_count,
            COUNT(o.observation_id) as observations_count,
            COALESCE(SUM(f.numeric_value), 0) as total_financial_impact,
            COUNT(CASE WHEN o.severity = 'High' THEN 1 END) as high_severity_count
        FROM document_master d
        LEFT JOIN observations o ON d.document_id = o.document_id
        LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
        GROUP BY d.financial_year_start, d.financial_year_end
        ORDER BY d.financial_year_start DESC;
    """
    return execute_read_query(query)

@mcp.tool()
def search_observations(keyword: str) -> str:
    """
    Searches observations by keyword in observation text.
    Returns matching observations with their context.
    """
    query = f"""
        SELECT 
            o.observation_id,
            d.state_name,
            d.department_name,
            o.observation_text,
            o.severity,
            COALESCE(SUM(f.numeric_value), 0) as financial_impact
        FROM observations o
        JOIN document_master d ON o.document_id = d.document_id
        LEFT JOIN observation_facts f ON o.observation_id = f.observation_id
        WHERE LOWER(o.observation_text) LIKE LOWER('%{keyword}%')
        GROUP BY o.observation_id, d.state_name, d.department_name, 
                 o.observation_text, o.severity
        ORDER BY financial_impact DESC;
    """
    return execute_read_query(query)

@mcp.tool()
def get_entity_relationships(observation_id: int) -> str:
    """
    Retrieves entity relationships for a specific observation showing the knowledge graph.
    """
    query = f"""
        SELECT 
            e1.entity_name as subject,
            e1.entity_type as subject_type,
            p.predicate_name as relationship,
            e2.entity_name as object,
            e2.entity_type as object_type,
            o.observation_text
        FROM graph_relationships gr
        JOIN entity_master e1 ON gr.subject_entity_id = e1.entity_id
        JOIN predicate_master p ON gr.predicate_id = p.predicate_id
        JOIN entity_master e2 ON gr.object_entity_id = e2.entity_id
        JOIN observations o ON gr.observation_id = o.observation_id
        WHERE gr.observation_id = {observation_id};
    """
    return execute_read_query(query)

@mcp.tool()
def restore_database() -> str:
    """
    Restores the database from SQL dump file. Use this if database is empty or corrupted.
    """
    try:
        env = os.environ.copy()
        env['PGPASSWORD'] = DB_PASS
        
        # Drop and recreate database
        subprocess.run(
            ["psql", "-U", DB_USER, "-c", f"DROP DATABASE IF EXISTS {DB_NAME};"],
            env=env,
            check=False,
            capture_output=True
        )
        
        subprocess.run(
            ["psql", "-U", DB_USER, "-c", f"CREATE DATABASE {DB_NAME};"],
            env=env,
            check=True,
            capture_output=True
        )
        
        # Restore from dump
        result = subprocess.run(
            ["psql", "-U", DB_USER, "-d", DB_NAME, "-f", SQL_DUMP_PATH],
            env=env,
            check=True,
            capture_output=True,
            text=True
        )
        
        return json.dumps({
            "success": True,
            "message": "Database restored successfully",
            "database": DB_NAME
        })
        
    except subprocess.CalledProcessError as e:
        return json.dumps({
            "success": False,
            "error": str(e),
            "stderr": e.stderr
        })
    except Exception as e:
        return json.dumps({
            "success": False,
            "error": str(e)
        })

@mcp.tool()
def get_database_statistics() -> str:
    """
    Returns overall database statistics including record counts and data quality metrics.
    """
    query = """
        SELECT 
            (SELECT COUNT(*) FROM document_master) as total_documents,
            (SELECT COUNT(*) FROM observations) as total_observations,
            (SELECT COUNT(*) FROM observation_facts) as total_facts,
            (SELECT COUNT(*) FROM entity_master) as total_entities,
            (SELECT COUNT(*) FROM graph_relationships) as total_relationships,
            (SELECT COUNT(DISTINCT state_name) FROM document_master) as states_covered,
            (SELECT COUNT(DISTINCT department_name) FROM document_master) as departments_covered,
            (SELECT SUM(numeric_value) FROM observation_facts WHERE numeric_value IS NOT NULL) as total_financial_impact;
    """
    return execute_read_query(query)

if __name__ == "__main__":
    mcp.run()