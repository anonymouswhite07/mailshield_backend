import sqlite3
import datetime

DB_FILE = "mailshield.db"

def migrate_db():
    print(f"Migrating {DB_FILE} to include new SaaS configuration columns...")
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    # List of new columns to add
    new_columns = [
        ("sensitivity_threshold", "REAL", 0.70),
        ("link_interception_enabled", "BOOLEAN", 1),
        ("bec_strict_mode", "BOOLEAN", 0),
        ("urgency_weight", "REAL", 0.25),
        ("financial_weight", "REAL", 0.30),
        ("authority_weight", "REAL", 0.35),
        ("domain_mismatch_weight", "REAL", 0.40),
        ("updated_at", "TIMESTAMP", None)
    ]
    
    for col_name, col_type, default_val in new_columns:
        try:
            sql = f"ALTER TABLE user_settings ADD COLUMN {col_name} {col_type}"
            if default_val is not None:
                sql += f" DEFAULT {default_val}"
            cursor.execute(sql)
            print(f"Added column: {col_name}")
        except sqlite3.OperationalError as e:
            if "duplicate column" in str(e).lower():
                print(f"Column {col_name} already exists. Skipping.")
            else:
                print(f"Error adding {col_name}: {e}")

    conn.commit()
    conn.close()
    print("Migration complete!")

if __name__ == "__main__":
    migrate_db()
