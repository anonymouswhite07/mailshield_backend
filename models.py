from sqlalchemy import Column, Integer, String, Boolean, Float, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime

Base = declarative_base()

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    
    # Relationships
    logs = relationship("EmailLog", back_populates="user")
    settings = relationship("UserSettings", back_populates="user", uselist=False)

class EmailLog(Base):
    __tablename__ = "email_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    sender = Column(String, index=True)
    subject = Column(String)
    risk_score = Column(Float)
    classification = Column(String)
    timestamp = Column(DateTime, default=datetime.utcnow)
    
    user = relationship("User", back_populates="logs")

class UserSettings(Base):
    __tablename__ = "user_settings"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), unique=True)
    sensitivity_level = Column(String, default="standard") # standard, high, paranoid
    domain_trust_enabled = Column(Boolean, default=True)
    notifications_enabled = Column(Boolean, default=True)
    autoblock_enabled = Column(Boolean, default=False)
    
    user = relationship("User", back_populates="settings")
