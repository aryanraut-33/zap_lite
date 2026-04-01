"""
ZAP-Lite — Vulnerable Test Server (DVWA-Lite)
===============================================
A deliberately vulnerable Flask app for testing ZAP-Lite locally.
Run this on port 9090, then point ZAP-Lite at http://localhost:9090

This server has:
  • A SQLi-vulnerable search page (?id=1 — injected directly into SQL)
  • A login form (POST-based injection point)
  • Links between pages for the crawler to follow

WARNING: This is INTENTIONALLY INSECURE. Never deploy this on a real network.
"""

from flask import Flask, request
import sqlite3
import os

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(__file__), 'test_vuln.db')


def init_db():
    """Create a tiny SQLite database with sample data."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)')
    c.execute('CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT, price REAL)')
    # Insert sample data
    c.execute("INSERT OR IGNORE INTO users VALUES (1, 'admin', 'admin@test.com')")
    c.execute("INSERT OR IGNORE INTO users VALUES (2, 'alice', 'alice@test.com')")
    c.execute("INSERT OR IGNORE INTO users VALUES (3, 'bob', 'bob@test.com')")
    c.execute("INSERT OR IGNORE INTO products VALUES (1, 'Widget', 9.99)")
    c.execute("INSERT OR IGNORE INTO products VALUES (2, 'Gadget', 19.99)")
    conn.commit()
    conn.close()


@app.route('/')
def index():
    """Homepage with links — the crawler will find these."""
    return '''<!DOCTYPE html>
    <html><head><title>Vulnerable Test App</title></head>
    <body>
        <h1>DVWA-Lite — Vulnerable Test App</h1>
        <p>This app is intentionally vulnerable for testing ZAP-Lite.</p>
        <ul>
            <li><a href="/users?id=1">View User (SQLi vulnerable)</a></li>
            <li><a href="/search?q=test">Search (SQLi vulnerable)</a></li>
            <li><a href="/products?category=1">Products (SQLi vulnerable)</a></li>
            <li><a href="/login">Login Form (POST injection)</a></li>
        </ul>
    </body></html>'''


@app.route('/users')
def users():
    """VULNERABLE: User ID is injected directly into SQL query."""
    user_id = request.args.get('id', '1')
    conn = sqlite3.connect(DB_PATH)
    try:
        # VULNERABLE: Direct string concatenation — no parameterization!
        query = f"SELECT * FROM users WHERE id = {user_id}"
        cursor = conn.execute(query)
        rows = cursor.fetchall()
        result = ''.join(f'<p>ID: {r[0]}, Name: {r[1]}, Email: {r[2]}</p>' for r in rows)
        return f'''<html><body>
            <h1>User Lookup</h1>
            <p>Query: <code>{query}</code></p>
            {result if result else '<p>No user found</p>'}
            <a href="/">Back</a>
        </body></html>'''
    except Exception as e:
        # VULNERABLE: Raw error message exposed — reveals SQL syntax errors
        return f'''<html><body>
            <h1>Error</h1>
            <p>You have an error in your SQL syntax: {e}</p>
            <p>Query was: <code>{query}</code></p>
            <a href="/">Back</a>
        </body></html>''', 500


@app.route('/search')
def search():
    """VULNERABLE: Search query injected into SQL."""
    q = request.args.get('q', '')
    conn = sqlite3.connect(DB_PATH)
    try:
        # VULNERABLE: Direct string interpolation into SQL
        query = f"SELECT * FROM users WHERE name LIKE '%{q}%'"
        cursor = conn.execute(query)
        rows = cursor.fetchall()
        result = ''.join(f'<p>{r[1]} ({r[2]})</p>' for r in rows)
        return f'''<html><body>
            <h1>Search Results for "{q}"</h1>
            {result if result else '<p>No results</p>'}
            <a href="/">Back</a>
        </body></html>'''
    except Exception as e:
        return f'''<html><body>
            <h1>Database Error</h1>
            <p>Warning: mysql_fetch(): {e}</p>
            <a href="/">Back</a>
        </body></html>''', 500


@app.route('/products')
def products():
    """VULNERABLE: Category ID injected into SQL."""
    cat = request.args.get('category', '1')
    conn = sqlite3.connect(DB_PATH)
    try:
        query = f"SELECT * FROM products WHERE id = {cat}"
        cursor = conn.execute(query)
        rows = cursor.fetchall()
        result = ''.join(f'<p>{r[1]} — ${r[2]}</p>' for r in rows)
        return f'''<html><body>
            <h1>Products</h1>
            {result if result else '<p>No products found</p>'}
            <a href="/">Back</a>
        </body></html>'''
    except Exception as e:
        return f'''<html><body>
            <h1>SQL Error</h1>
            <p>You have an error in your SQL syntax: {e}</p>
            <a href="/">Back</a>
        </body></html>''', 500


@app.route('/login', methods=['GET', 'POST'])
def login():
    """VULNERABLE: Login form with POST-based SQL injection."""
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        conn = sqlite3.connect(DB_PATH)
        try:
            # VULNERABLE: Classic login bypass via SQL injection
            query = f"SELECT * FROM users WHERE name = '{username}' AND email = '{password}'"
            cursor = conn.execute(query)
            user = cursor.fetchone()
            if user:
                return f'<html><body><h1>Welcome, {user[1]}!</h1><a href="/">Home</a></body></html>'
            else:
                return '<html><body><h1>Login Failed</h1><a href="/login">Try again</a></body></html>'
        except Exception as e:
            return f'''<html><body>
                <h1>Error</h1>
                <p>You have an error in your SQL syntax: {e}</p>
            </body></html>''', 500
    else:
        return '''<html><body>
            <h1>Login</h1>
            <form method="POST" action="/login">
                <input name="username" placeholder="Username"><br><br>
                <input name="password" type="password" placeholder="Password"><br><br>
                <button type="submit">Login</button>
            </form>
            <a href="/">Back</a>
        </body></html>'''


if __name__ == '__main__':
    init_db()
    print("\n" + "=" * 50)
    print("  DVWA-Lite — Vulnerable Test Server")
    print("  FOR TESTING ZAP-LITE ONLY")
    print("=" * 50)
    print("  Running on http://localhost:9090")
    print("  Point ZAP-Lite at: http://localhost:9090/")
    print("=" * 50 + "\n")
    app.run(debug=True, host='127.0.0.1', port=9090)
