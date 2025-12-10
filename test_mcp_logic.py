from mcp_server import list_tables, get_table_schema, execute_sql_query, restore_database
import os
from dotenv import load_dotenv

load_dotenv()

print("--- Testing MCP Tools ---")

# 1. Restore Database (Optional, but good to test)
print("\n[Test] Restoring Database...")
try:
    res = restore_database()
    print(f"Result: {res}")
except Exception as e:
    print(f"Error: {e}")

# 2. List Tables
print("\n[Test] Listing Tables...")
try:
    res = list_tables()
    print(f"Result: {res}")
except Exception as e:
    print(f"Error: {e}")

# 3. Get Schema
print("\n[Test] Get Schema for 'observation_facts'...")
try:
    res = get_table_schema("observation_facts")
    print(f"Result: {res}")
except Exception as e:
    print(f"Error: {e}")

# 4. Execute SQL
print("\n[Test] Execute SELECT query...")
try:
    query = "SELECT count(*) FROM observation_facts;"
    res = execute_sql_query(query)
    print(f"Result: {res}")
except Exception as e:
    print(f"Error: {e}")

print("\n--- Verification Complete ---")
