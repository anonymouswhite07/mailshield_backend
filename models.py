from sqlalchemy import Column, Integer, String, Boolean, Float, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from database import Base
from datetime import datetime

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    
    # Relationships
    logs = relationship("EmailLog", back_populates="user")
    settings = relationship("UserSettings", back_populates="user", uselist=False)
    trusted_domains = relationship("TrustedDomain", back_populates="user")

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
    sensitivity_level = Column(String, default="Medium")
    sensitivity_threshold = Column(Float, default=0.70)
    
    # Feature Flags
    domain_trust_enabled = Column(Boolean, default=True)
    notifications_enabled = Column(Boolean, default=True)
    autoblock_enabled = Column(Boolean, default=False)
    link_interception_enabled = Column(Boolean, default=True)
    bec_strict_mode = Column(Boolean, default=False)

    # Risk Weights (Default Balanced)
    urgency_weight = Column(Float, default=0.25)
    financial_weight = Column(Float, default=0.30)
    authority_weight = Column(Float, default=0.35) # Maps to Fear/Authority
    domain_mismatch_weight = Column(Float, default=0.40) # Maps to Spoofing

    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    user = relationship("User", back_populates="settings")

class TrustedDomain(Base):
    __tablename__ = "trusted_domains_db"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    domain = Column(String, index=True)
    added_at = Column(DateTime, default=datetime.utcnow)
    
    user = relationship("User", back_populates="trusted_domains")

# Add back-reference to User model (Monkey-patching since User is defined above)
User.trusted_domains = relationship("TrustedDomain", back_populates="user")

