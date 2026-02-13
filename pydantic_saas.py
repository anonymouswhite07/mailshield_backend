# --- New Pydantic Models for SaaS Features ---

class TrustedDomainCreate(BaseModel):
    domain: str

class TrustedDomainResponse(BaseModel):
    id: int
    domain: str
    added_at: datetime

    class Config:
        orm_mode = True

class UserSettingsUpdate(BaseModel):
    sensitivity_level: str
    domain_trust_enabled: bool
    notifications_enabled: bool
    autoblock_enabled: bool

class LogOverride(BaseModel):
    override_status: str # "SAFE" or "PHISHING"

class AnalyticsSummary(BaseModel):
    total_scanned: int
    high_risk: int
    suspicious: int
    safe: int
    manual_overrides: int
    recent_trend: list[dict] # {date: str, count: int}

# --- Import TrustedDomain Model ---
# (Usually done at top, but ensure it's imported)
from models import TrustedDomain
