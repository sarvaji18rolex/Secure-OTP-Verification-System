"""
One-off helper: promote an already-registered, already-verified user to admin.

Usage:
    python make_admin.py you@example.com
"""

import sys
from utils.db import get_db


def main():
    if len(sys.argv) != 2:
        print("Usage: python make_admin.py <email>")
        sys.exit(1)

    email = sys.argv[1].strip().lower()
    db = get_db()
    cur = db.cursor()
    try:
        cur.execute("UPDATE users SET is_admin=1 WHERE email=%s", (email,))
        db.commit()
        if cur.rowcount:
            print(f"'{email}' is now an admin.")
        else:
            print(f"No user found with email '{email}'. Register and verify first.")
    finally:
        cur.close()
        db.close()


if __name__ == "__main__":
    main()
