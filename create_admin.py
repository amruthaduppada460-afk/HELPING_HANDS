import os
import sqlite3
from werkzeug.security import generate_password_hash

database = os.environ.get(
    "DATABASE_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "helping_hands.db")
)
email = os.environ.get("ADMIN_EMAIL")
new_password = os.environ.get("ADMIN_PASSWORD")

if not email or not new_password:
    raise SystemExit("Set ADMIN_EMAIL and ADMIN_PASSWORD before running this script.")

hashed_password = generate_password_hash(new_password)

with sqlite3.connect(database) as conn:
    result = conn.execute(
        "UPDATE users SET password = ? WHERE email = ?",
        (hashed_password, email)
    )
    if result.rowcount == 0:
        raise SystemExit("No user was found with the supplied ADMIN_EMAIL.")

print("Admin password updated successfully.")