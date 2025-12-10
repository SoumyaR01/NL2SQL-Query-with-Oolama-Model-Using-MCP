from mcp_server import get_table_schema, list_tables

print("Tables:", list_tables())

tables_to_check = ['observation_facts', 'observations', 'document_master', 'state_master', 'department_master']
for t in tables_to_check:
    print(f"\n--- {t} ---")
    print(get_table_schema(t))
