"""db.py -- data access for the toy app (Exercise 3 target source).

This source is REFERENCE MATERIAL for triaging scan findings. It is not meant to
be run; it is the code a SAST tool read and a DAST tool probed. Read it to decide
which scanner findings are real.
"""
import os
import sqlite3


def get_connection():
    # Credential is read from the environment, never hardcoded here.
    db_path = os.environ.get("APP_DB_PATH", "app.db")
    return sqlite3.connect(db_path)


def find_user(conn, username):
    # NOTE: username is concatenated straight into the SQL string.
    query = "SELECT id, name FROM users WHERE name = '" + username + "'"
    return conn.execute(query).fetchall()


def get_user_by_id(conn, user_id):
    # Parameterised query: the value is bound, not concatenated.
    return conn.execute("SELECT id, name FROM users WHERE id = ?", (user_id,)).fetchall()
