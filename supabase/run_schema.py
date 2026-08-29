"""
Runs schema.sql directly against your Supabase Postgres database.

Usage (in PowerShell, from your QRL-mvp folder):
    $env:DATABASE_URL = "paste your POSTGRES_URL value here"
    python run_schema.py

This reads the connection string from an environment variable you set
yourself, directly in your own terminal -- it is never typed into this
chat, never sent anywhere else, and this script does not log or print it.
"""
import os
import sys

try:
    import psycopg2
except ImportError:
    print("psycopg2 is not installed. Run this first:")
    print("    pip install psycopg2-binary")
    sys.exit(1)

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if not DATABASE_URL:
    print("ERROR: DATABASE_URL environment variable is not set.")
    print("In PowerShell, run this first (with your real value):")
    print('    $env:DATABASE_URL = "your POSTGRES_URL value from Supabase"')
    sys.exit(1)

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")
if not os.path.exists(SCHEMA_PATH):
    print(f"ERROR: schema.sql not found at {SCHEMA_PATH}")
    print("Make sure schema.sql is in the same folder as this script (your QRL-mvp\\supabase\\ folder).")
    sys.exit(1)

with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
    sql = f.read()

print(f"Connecting to database... (schema.sql is {len(sql)} characters)")
try:
    conn = psycopg2.connect(DATABASE_URL)
    conn.autocommit = True
    cur = conn.cursor()
    print("Connected. Running schema.sql...")
    cur.execute(sql)
    print("SUCCESS: schema.sql ran without errors.")
    cur.close()
    conn.close()
except Exception as e:
    print("ERROR while running schema.sql:")
    print(f"  {type(e).__name__}: {e}")
    sys.exit(1)
