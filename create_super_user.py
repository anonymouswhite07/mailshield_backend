from database import SessionLocal
from models import User
from auth import get_password_hash

def create_user():
    db = SessionLocal()
    
    # Check if user exists
    existing = db.query(User).filter(User.email == "admin@mailshield.ai").first()
    if existing:
        print("User admin@mailshield.ai already exists.")
        return

    # Create new user
    user = User(
        email="admin@mailshield.ai",
        hashed_password=get_password_hash("admin123"),
        name="Administrator"
    )

    try:
        db.add(user)
        db.commit()
        print("Default user created successfully!")
        print("Email: admin@mailshield.ai")
        print("Password: admin123")
    except Exception as e:
        db.rollback()
        print(f"Failed to create user: {e}")
    finally:
        db.close()

if __name__ == "__main__":
    create_user()
