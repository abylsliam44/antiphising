from __future__ import annotations

from datetime import datetime
from sqlalchemy import String, Text, Integer, DateTime, ForeignKey, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from db.session import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    
    # Relationships
    scan_history: Mapped[list["ScanResult"]] = relationship("ScanResult", back_populates="user")


class ScanResult(Base):
    __tablename__ = "scan_results"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=True)
    session_id: Mapped[str] = mapped_column(String(100), nullable=True, index=True)  # Session ID for non-registered users
    input_type: Mapped[str] = mapped_column(String(20))  # 'url' or 'text'
    input_content: Mapped[str] = mapped_column(Text)
    score: Mapped[int] = mapped_column(Integer)
    label: Mapped[str] = mapped_column(String(20))  # 'safe', 'suspicious', 'phishing'
    reasons: Mapped[dict] = mapped_column(JSON)  # List of reasons as JSON
    detailed_analysis: Mapped[dict] = mapped_column(JSON, nullable=True)  # Detailed AI analysis
    ai_confidence: Mapped[str] = mapped_column(String(100), nullable=True)  # AI confidence level
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    
    # Relationships
    user: Mapped["User"] = relationship("User", back_populates="scan_history")
