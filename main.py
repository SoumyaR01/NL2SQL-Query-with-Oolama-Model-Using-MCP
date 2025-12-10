import os
import re
import io
import subprocess
import pandas as pd
import psycopg2
from psycopg2.extras import RealDictCursor
import sys

from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Configuration
SQL_DUMP_FILENAME = os.getenv("SQL_DUMP_FILENAME", "cag_04122025 (1).sql")
SQL_DUMP_PATH = os.path.join(os.getcwd(), SQL_DUMP_FILENAME)
DB_NAME = os.getenv("DB_NAME", "cag_db")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASS = os.getenv("DB_PASS", "Pinku123")
DB_HOST = os.getenv("DB_HOST", "localhost")

def parse_copy_blocks(sql_path):
    """
    Parse COPY ... FROM stdin; ... \\. blocks and return dict of DataFrames keyed by table name.
    Assumes tab-separated values (as in pg_dump).
    """
    if not os.path.exists(sql_path):
        print(f"Error: SQL dump file not found at {sql_path}")
        return {}

    with open(sql_path, "r", encoding="utf-8") as f:
        text = f.read()

    # Regex to capture COPY public.table_name (...) FROM stdin; ... \\.
    pattern = re.compile(
        r"COPY\s+public\.([a-z0-9_]+)\s*\(([^)]+)\)\s+FROM\s+stdin;(.+?)\\\.",
        re.DOTALL | re.IGNORECASE
    )

    tables = {}
    for m in pattern.finditer(text):
        table = m.group(1).strip()
        cols_raw = m.group(2).strip()
        cols = [c.strip() for c in re.split(r'\s*,\s*', cols_raw)]
        data_block = m.group(3).lstrip("\n")
        
        buf = io.StringIO(data_block)
        
        rows = []
        for line in buf:
            line = line.rstrip("\n\r")
            if line == "\\.":
                break
            rows.append(line.split("\t"))
            

        try:
            df = pd.DataFrame(rows, columns=cols)
        except Exception:

            df = pd.DataFrame(rows)

            df.columns = df.columns.astype(str)
            
        # Replace '\\N' with NaN
        df = df.replace({'\\N': pd.NA})
        tables[table] = df
        
    return tables

def process_dataframes(tables):
    """
    Process and type-cast specific tables (document_master, observations, observation_facts).
    """
    print("Parsed tables:", list(tables.keys()))
    
    # Process document_master
    if 'document_master' in tables:
        doc = tables['document_master'].copy()
        for col in ['financial_year_start', 'financial_year_end']:
            if col in doc.columns:
                doc[col] = pd.to_numeric(doc[col], errors='coerce').astype('Int64')
    else:
        doc = pd.DataFrame()

    # Process observations
    if 'observations' in tables:
        obs = tables['observations'].copy()
        if 'page_no' in obs.columns:
            obs['page_no'] = pd.to_numeric(obs['page_no'], errors='coerce').astype('Int64')
    else:
        obs = pd.DataFrame()

    # Process observation_facts
    if 'observation_facts' in tables:
        facts = tables['observation_facts'].copy()
        if 'numeric_value' in facts.columns:
            facts['numeric_value'] = facts['numeric_value'].astype(str).replace({'': None})
            facts['numeric_value'] = pd.to_numeric(facts['numeric_value'], errors='coerce')
    else:
        facts = pd.DataFrame()
        
    return doc, obs, facts

def analyze_merged_data(doc, obs, facts):
    """
    Merge tables and perform analysis (Query 1 and Query 2 from notebook).
    """
    if doc.empty or obs.empty or facts.empty:
        print("One or more tables missing; skipping analysis.")
        return

    # Merge: document_master <- observations <- observation_facts
    merged = facts.merge(obs, left_on='observation_id', right_on='observation_id', how='left', suffixes=('_fact', '_obs'))
    merged = merged.merge(doc, left_on='document_id', right_on='document_id', how='left', suffixes=('_obs', '_doc'))
    
    if merged.empty:
        print("Merged data empty; skipping queries.")
        return

    # Query 1: Percentage contribution by state for Motor Vehicles Dept in 2021
    print("\n--- Query 1: State Loss Motor Vehicles 2021-22 ---")
    q1_df = merged[
        (merged['department_name'] == 'Motor Vehicles Department') &
        (merged['financial_year_start_obs'].astype(str) == '2021')
    ].groupby('state_name', dropna=False).agg(
        total_numeric_value=pd.NamedAgg(column='numeric_value', aggfunc='sum'),
        count_rows=pd.NamedAgg(column='fact_id', aggfunc='count')
    ).reset_index()
    
    total_sum = q1_df['total_numeric_value'].sum()
    if total_sum == 0 or pd.isna(total_sum):
        q1_df['pct_of_state'] = 0.0
    else:
        q1_df['pct_of_state'] = (q1_df['total_numeric_value'] / total_sum) * 100
        
    q1_df = q1_df.sort_values('total_numeric_value', ascending=False)
    print(q1_df)
    q1_df.to_csv("state_loss_motor_vehicles_2021_22.csv", index=False)
    print("Saved state_loss_motor_vehicles_2021_22.csv")

    # Query 2: Department-wise summary stats for 2021
    print("\n--- Query 2: Department Summary 2021-22 ---")
    df_2021_22 = merged[merged['financial_year_start_obs'].astype(str) == '2021']
    
    dept_summary = df_2021_22.groupby('department_name', dropna=False).agg(
        mean_numeric=pd.NamedAgg(column='numeric_value', aggfunc='mean'),
        median_numeric=pd.NamedAgg(column='numeric_value', aggfunc=lambda x: x.dropna().median() if len(x.dropna()) > 0 else pd.NA),
        std_numeric=pd.NamedAgg(column='numeric_value', aggfunc=lambda x: x.dropna().std(ddof=0) if len(x.dropna()) > 0 else pd.NA),
        mode_numeric=pd.NamedAgg(column='numeric_value', aggfunc=lambda x: x.dropna().mode().iloc[0] if len(x.dropna().mode()) > 0 else pd.NA),
        min_numeric=pd.NamedAgg(column='numeric_value', aggfunc='min'),
        max_numeric=pd.NamedAgg(column='numeric_value', aggfunc='max'),
        count_facts=pd.NamedAgg(column='fact_id', aggfunc='count')
    ).reset_index()
    
    print(dept_summary)
    dept_summary.to_csv("department_summary_2021_22.csv", index=False)
    print("Saved department_summary_2021_22.csv")

def restore_database_postgres_cmd(sql_dump_path, db_name, db_pass):
    """
    Restore the SQL dump into a local Postgres database.
    Note: 'sudo' commands from the notebook are adapted for general execution 
    but may require permission/path adjustments on Windows.
    """
    print(f"\n--- Restoring SQL dump into local Postgres DB {db_name} ---")
    
    env = os.environ.copy()
    env['PGPASSWORD'] = db_pass

    try:
        # Drop DB
        print(f"Dropping database {db_name} if exists...")
        subprocess.run(["psql", "-U", "postgres", "-c", f"DROP DATABASE IF EXISTS {db_name};"], env=env, check=False)

        # Create DB
        print(f"Creating database {db_name}...")
        subprocess.run(["psql", "-U", "postgres", "-c", f"CREATE DATABASE {db_name};"], env=env, check=True)

        # Restore dump
        print(f"Restoring from {sql_dump_path}...")
        restore_cmd = ["psql", "-U", "postgres", "-d", db_name, "-f", sql_dump_path]
        subprocess.run(restore_cmd, env=env, check=True)
        print("Restore completed successfully.")
        
    except FileNotFoundError:
        print("Error: 'psql' command not found. Please ensure PostgreSQL is installed and added to PATH.")
    except subprocess.CalledProcessError as e:
        print(f"Database operation failed: {e}")

def run_db_aggregations(db_name, db_user, db_pass, db_host):
    """
    Run aggregate queries using psycopg2.
    """
    print("\n--- Running aggregate queries via psycopg2 ---")
    try:
        conn = psycopg2.connect(dbname=db_name, user=db_user, password=db_pass, host=db_host)
        cur = conn.cursor(cursor_factory=RealDictCursor)

        aggregate_queries = {
            "count_total_facts": "SELECT COUNT(*) AS total_facts FROM observation_facts;",
            "sum_numeric_value": "SELECT SUM(numeric_value) AS sum_numeric_value FROM observation_facts;",
            "avg_numeric_value": "SELECT AVG(numeric_value) AS avg_numeric_value FROM observation_facts;",
            "min_numeric_value": "SELECT MIN(numeric_value) AS min_numeric_value FROM observation_facts;",
            "max_numeric_value": "SELECT MAX(numeric_value) AS max_numeric_value FROM observation_facts;",
            "stddev_pop_numeric_value": "SELECT stddev_pop(numeric_value) AS stddev_population FROM observation_facts;",
            "var_pop_numeric_value": "SELECT var_pop(numeric_value) AS variance_population FROM observation_facts;",
            "median_numeric_value": """
                SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY numeric_value) AS median_numeric_value
                FROM observation_facts;
            """,
            "mode_numeric_value": """
                SELECT numeric_value AS mode_numeric_value, COUNT(*) AS freq
                FROM observation_facts
                WHERE numeric_value IS NOT NULL
                GROUP BY numeric_value
                ORDER BY COUNT(*) DESC
                LIMIT 1;
            """,
            "pct_null_numeric_value": """
                SELECT
                  COUNT(*) AS total_rows,
                  SUM(CASE WHEN numeric_value IS NULL THEN 1 ELSE 0 END) AS null_count,
                  ROUND(100.0 * SUM(CASE WHEN numeric_value IS NULL THEN 1 ELSE 0 END) / NULLIF(COUNT(*),0), 4) AS pct_null_numeric_value
                FROM observation_facts;
            """
        }

        for name, q in aggregate_queries.items():
            cur.execute(q)
            rows = cur.fetchall()
            df = pd.DataFrame(rows)
            print(f"\n>>> {name} >>>")
            print(df)
            csv_filename = f"{name}.csv"
            df.to_csv(csv_filename, index=False)
            print(f"Saved {csv_filename}")

        cur.close()
        conn.close()
        print("\nAll psycopg2 aggregate queries executed.")

    except psycopg2.Error as e:
        print(f"Database error: {e}")
    except Exception as e:
        print(f"Error connecting to database: {e}")

def main():
    print(f"Starting processing. Expected SQL dump at: {SQL_DUMP_PATH}")
    
    # 1. Parse SQL Dump
    tables = parse_copy_blocks(SQL_DUMP_PATH)
    
    if not tables:
        print("No tables parsed. Exiting.")
        return

    # 2. Process DataFrames
    doc, obs, facts = process_dataframes(tables)
    
    # 3. Analyze Data
    analyze_merged_data(doc, obs, facts)

    # 4. Optional: Restore and Query DB
    # Uncomment the following lines if you have Postgres installed locally and want to run the DB portion.
    restore_database_postgres_cmd(SQL_DUMP_PATH, DB_NAME, DB_PASS)
    run_db_aggregations(DB_NAME, DB_USER, DB_PASS, DB_HOST)

if __name__ == "__main__":
    main()
