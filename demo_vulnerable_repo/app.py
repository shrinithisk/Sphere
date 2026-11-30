import os
import sqlite3
import json

# FAKE DEMO SECRETS (Deliberate high-entropy credentials for Sphere SAST secret detection demonstration)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY1234567890"


def get_db():
    conn = sqlite3.connect(":memory:")
    c = conn.cursor()
    c.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    c.execute("INSERT INTO users (username, role) VALUES ('admin', 'superuser')")
    c.execute("INSERT INTO users (username, role) VALUES ('alice', 'developer')")
    conn.commit()
    return conn


def query_user(username: str):
    conn = get_db()
    cursor = conn.cursor()
    # SQL Injection flaw (Semgrep detection target)
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()
    if user:
        return {"id": user[0], "username": user[1], "role": user[2]}
    return None


class SimpleApp:
    def __init__(self):
        self.debug = True  # Insecure debug mode flag

    def handle_request(self, path: str, params: dict):
        if path == "/health":
            return 200, {"status": "healthy"}
        elif path == "/user":
            username = params.get("username", "")
            user = query_user(username)
            if user:
                return 200, user
            return 404, {"error": "User not found"}
        return 404, {"error": "Not Found"}


app = SimpleApp()

if __name__ == "__main__":
    print("Demo Vulnerable App starting with debug:", app.debug)
