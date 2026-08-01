"""
Small MySQL connection helper built on mysql-connector-python.

Every query in app.py goes through get_db(), and ALL queries use
parameterized placeholders (%s) - never raw string formatting - to prevent
SQL injection.
"""

import mysql.connector
from mysql.connector import pooling
from config import Config

_pool = None


def _get_pool():
    global _pool
    if _pool is None:
        _pool = pooling.MySQLConnectionPool(
            pool_name="otp_pool",
            pool_size=5,
            host=Config.MYSQL_HOST,
            port=Config.MYSQL_PORT,
            user=Config.MYSQL_USER,
            password=Config.MYSQL_PASSWORD,
            database=Config.MYSQL_DB,
        )
    return _pool


def get_db():
    """Return a live connection from the pool. Caller is responsible for closing it."""
    return _get_pool().get_connection()
