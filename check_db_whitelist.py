from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from models import User, TrustedDomain, Base

# Setup DB connection
SQLALCHEMY_DATABASE_URL = "sqlite:///./mailshield.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def check_whitelist():
    db = SessionLocal()
    try:
        print("--- Checking Whitelist Entries ---")
        entries = db.query(TrustedDomain).all()
        if not entries:
            print("No trusted domains found in database.")
        else:
            for entry in entries:
                u = db.query(User).filter(User.id == entry.user_id).first()
                u_email = u.email if u else "Unknown"
                print(f"User: {u_email} | Domain: '{entry.domain}'")
                
        print("\n--- Checking Users ---")
        users = db.query(User).all()
        for u in users:
            print(f"User: {u.email} (ID: {u.id})")
            
    finally:
        db.close()

if __name__ == "__main__":
    check_whitelist()
