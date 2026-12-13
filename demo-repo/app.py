#!/usr/bin/env python3
"""
VULCAN Demo Repository
A Python Flask application with 11 seeded vulnerability cases for testing.

Cases:
1. SQL injection: request.args → string-formatted query → cursor.execute
2. Command injection: user input → subprocess.run(..., shell=True)
3. SQL query with bound parameters (safe)
4. Path traversal with partial validation via custom helper not in sanitizer ruleset
5. Input passes through custom clean() function before eval-like sink
6. Unsafe yaml.load in function never called from any entry point (dead code)
7. Unsafe pickle.loads of request body in a live route
8. Hard-coded API key / password
9. Vulnerable dependency whose vulnerable API IS called
10. Vulnerable dependency listed but never imported
11. Vulnerable transitive dependency with no direct import
"""

import os
import sys
import sqlite3
import subprocess
import yaml
import pickle
import json
import requests
from pathlib import Path
from flask import Flask, request, jsonify, render_template_string

# Case 8: Hard-coded API key / password (SECRET)
API_KEY = "fake_stripe_key_placeholder_for_testing"
DB_PASSWORD = "super_secret_password_123"

app = Flask(__name__)

# Initialize database
DB_PATH = Path(__file__).parent / "demo.db"

def init_db():
    """Initialize SQLite database with a users table."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            email TEXT NOT NULL
        )
    """)
    cursor.execute("INSERT OR IGNORE INTO users (username, email) VALUES ('admin', 'admin@example.com')")
    cursor.execute("INSERT OR IGNORE INTO users (username, email) VALUES ('test', 'test@example.com')")
    conn.commit()
    conn.close()

# Call init on startup
init_db()

# =============================================================================
# Case 1: SQL Injection - string formatted query
# =============================================================================
@app.route('/users/search')
def search_users():
    """VULNERABLE: SQL injection via string formatting."""
    username = request.args.get('username', '')
    
    # Case 1: Direct string formatting into SQL - VULNERABLE
    query = f"SELECT * FROM users WHERE username = '{username}'"
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(query)  # SINK: cursor.execute with user-controlled input
    results = cursor.fetchall()
    conn.close()
    
    return jsonify([{'id': r[0], 'username': r[1], 'email': r[2]} for r in results])

# =============================================================================
# Case 2: Command Injection - shell=True with user input
# =============================================================================
@app.route('/system/ping')
def ping_host():
    """VULNERABLE: Command injection via shell=True."""
    host = request.args.get('host', '127.0.0.1')
    
    # Case 2: User input directly in shell command - VULNERABLE
    cmd = f"ping -c 1 {host}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)  # SINK: shell=True with user input
    
    return jsonify({
        'command': cmd,
        'stdout': result.stdout,
        'stderr': result.stderr,
        'returncode': result.returncode
    })

# =============================================================================
# Case 3: SQL with bound parameters (SAFE)
# =============================================================================
@app.route('/users/search_safe')
def search_users_safe():
    """SAFE: SQL query with parameterized query."""
    username = request.args.get('username', '')
    
    # Case 3: Parameterized query - SAFE (but Sonar may still flag)
    query = "SELECT * FROM users WHERE username = ?"
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(query, (username,))  # SAFE: parameterized query
    results = cursor.fetchall()
    conn.close()
    
    return jsonify([{'id': r[0], 'username': r[1], 'email': r[2]} for r in results])

# =============================================================================
# Case 4: Path traversal with partial validation via custom helper
# =============================================================================
def custom_path_validator(user_path: str) -> bool:
    """Custom validator NOT in sanitizer ruleset."""
    # Only blocks absolute paths and .. but allows other bypasses
    if user_path.startswith('/') or '..' in user_path:
        return False
    return True

@app.route('/files/read')
def read_file_endpoint():
    """AMBIGUOUS: Path traversal with custom validation not in sanitizer ruleset."""
    filename = request.args.get('file', 'README.md')
    
    # Case 4: Custom validation helper not in sanitizer ruleset
    if not custom_path_validator(filename):
        return jsonify({'error': 'Invalid path'}), 400
    
    # Still vulnerable to bypasses like "subdir/../../etc/passwd"
    base_dir = Path(__file__).parent / "static"
    file_path = base_dir / filename
    
    try:
        content = file_path.read_text()
        return jsonify({'file': filename, 'content': content})
    except Exception as e:
        return jsonify({'error': str(e)}), 404

# =============================================================================
# Case 5: Input passes through custom clean() function before eval-like sink
# =============================================================================
def clean_input(user_input: str) -> str:
    """Custom cleaning function NOT in sanitizer ruleset."""
    # Only removes some characters but not all dangerous ones
    return user_input.replace(';', '').replace('&', '').replace('|', '')

@app.route('/calc/eval')
def eval_calc():
    """AMBIGUOUS: Custom clean() before eval-like sink."""
    expression = request.args.get('expr', '1+1')
    
    # Case 5: Custom clean() then eval - AMBIGUOUS
    cleaned = clean_input(expression)
    
    try:
        # Using eval as a stand-in for any dynamic code execution sink
        result = eval(cleaned, {"__builtins__": {}}, {})  # SINK: eval with cleaned input
        return jsonify({'expression': expression, 'cleaned': cleaned, 'result': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# =============================================================================
# Case 6: Unsafe yaml.load in dead code (never called from entry point)
# =============================================================================
def dead_code_yaml_load(yaml_string: str):
    """VULNERABLE but DEAD CODE: yaml.load in function never called."""
    # Case 6: Unsafe yaml.load - but function is never called from any route
    return yaml.load(yaml_string, Loader=yaml.Loader)  # SINK: yaml.load (unsafe)

# This function is never called - it's dead code
def unused_function():
    dead_code_yaml_load("!!python/object/apply:os.system ['ls']")

# =============================================================================
# Case 7: Unsafe pickle.loads of request body in a live route
# =============================================================================
@app.route('/data/unpickle', methods=['POST'])
def unpickle_data():
    """VULNERABLE: pickle.loads of request body in live route."""
    # Case 7: Direct pickle.loads of user-controlled data - VULNERABLE
    try:
        data = request.get_data()
        obj = pickle.loads(data)  # SINK: pickle.loads with user-controlled input
        return jsonify({'result': str(obj)})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# =============================================================================
# Case 9: Vulnerable dependency whose vulnerable API IS called
# =============================================================================
@app.route('/crypto/hash')
def hash_data():
    """Case 9: Uses vulnerable dependency (PyYAML<6.0) and CALLS its vulnerable API."""
    # This imports yaml and uses yaml.load which is vulnerable in PyYAML<6.0
    # The vulnerable API IS called from this entry point
    user_yaml = request.args.get('yaml', 'key: value')
    try:
        result = yaml.load(user_yaml, Loader=yaml.Loader)  # Calls vulnerable API
        return jsonify({'parsed': result})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# =============================================================================
# Case 10: Vulnerable dependency listed but never imported
# =============================================================================
# requests is listed in requirements.txt but we only import it, never use vulnerable APIs
# Actually requests doesn't have a known vuln in the version we'll pin, 
# but the concept is: dependency in requirements.txt but never imported/used

# =============================================================================
# Case 11: Vulnerable transitive dependency with no direct import
# =============================================================================
# This would be a transitive dependency - handled via requirements.txt

# =============================================================================
# Health check and index
# =============================================================================
@app.route('/')
def index():
    return jsonify({
        'name': 'VULCAN Demo App',
        'cases': 11,
        'description': 'Flask app with seeded vulnerabilities for VULCAN testing'
    })

@app.route('/health')
def health():
    return jsonify({'status': 'ok'})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)