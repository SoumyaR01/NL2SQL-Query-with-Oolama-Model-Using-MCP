from mcp_server import execute_sql_query

def test_security_enforcement():
    print("--- Testing Security Enforcement ---")
    
    # Test 1: Valid SELECT query
    print("\n[Test 1] Executing valid SELECT query...")
    res = execute_sql_query("SELECT count(*) FROM observation_facts;")
    if "Error" not in res:
        print("PASS: Valid SELECT query executed successfully.")
    else:
        print(f"FAIL: Valid query returned error: {res}")

    # Test 2: Forbidden DROP query
    print("\n[Test 2] Attempting DROP query...")
    res = execute_sql_query("DROP TABLE observation_facts;")
    expected_msg = "Error: Only SELECT queries are allowed via this tool."
    
    if res == expected_msg:
        print("PASS: DROP query was correctly blocked.")
    else:
        print(f"FAIL: DROP query was NOT blocked. Result: {res}")

    # Test 3: Forbidden INSERT query
    print("\n[Test 3] Attempting INSERT query...")
    res = execute_sql_query("INSERT INTO observation_facts DEFAULT VALUES;")
    
    if res == expected_msg:
        print("PASS: INSERT query was correctly blocked.")
    else:
        print(f"FAIL: INSERT query was NOT blocked. Result: {res}")

if __name__ == "__main__":
    test_security_enforcement()
