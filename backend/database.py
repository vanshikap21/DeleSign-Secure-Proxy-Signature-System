"""
database.py
-----------
Handles MySQL database connection using credentials from .env file.
All other modules import get_db_connection() from here.
"""

import mysql.connector
import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

def get_db_connection():
    """
    Creates and returns a new MySQL database connection.
    Credentials are loaded from the .env configuration file.
    """
    try:
        connection = mysql.connector.connect(
            host     = os.getenv('DB_HOST',     'localhost'),
            port     = int(os.getenv('DB_PORT', 3306)),
            user     = os.getenv('DB_USER',     'root'),
            password = os.getenv('DB_PASSWORD', ''),
            database = os.getenv('DB_NAME',     'proxy_signature_db'),
            autocommit=True
        )
        return connection
    except mysql.connector.Error as err:
        print(f"[DB ERROR] {err}")
        raise


def init_db():
    """
    Reads and executes schema.sql to create tables if they don't exist.
    Called once on application startup.
    """
    schema_path = os.path.join(os.path.dirname(__file__), '..', 'sql', 'schema.sql')
    if not os.path.exists(schema_path):
        print("[DB] schema.sql not found, skipping init.")
        return

    conn   = get_db_connection()
    cursor = conn.cursor()
    with open(schema_path, 'r') as f:
        sql_script = f.read()

    # Execute each statement separately (MySQL connector requires this)
    statements = [s.strip() for s in sql_script.split(';') if s.strip()]
    for stmt in statements:
        try:
            cursor.execute(stmt)
        except mysql.connector.Error as e:
            # Ignore "already exists" errors during re-init
            if e.errno not in (1007, 1050):   # DB exists / Table exists
                print(f"[DB INIT WARNING] {e}")

    cursor.close()
    conn.close()
    print("[DB] Database initialised successfully.")
