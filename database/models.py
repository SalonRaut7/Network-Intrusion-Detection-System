"""
models.py — SQLAlchemy ORM models for the NIDS logging database.

Each detected security event is persisted as an `AlertEvent` row so it
can be queried later by the API and displayed on the dashboard.
"""

from datetime import datetime, timezone

from sqlalchemy import Column, DateTime, Integer, String, Text
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class AlertEvent(Base):
    """Represents a single detected intrusion / suspicious-activity event."""

    __tablename__ = "alert_events"

    event_id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    attack_type = Column(String(50), nullable=False, index=True)   # e.g. "Port Scan"
    source_ip = Column(String(45), nullable=False, index=True)     # IPv4 or IPv6
    destination_ip = Column(String(45), nullable=True)
    severity = Column(String(10), nullable=False, default="MEDIUM")  # LOW / MEDIUM / HIGH / CRITICAL
    description = Column(Text, nullable=True)

    def __repr__(self) -> str:
        return (
            f"<AlertEvent(id={self.event_id}, type={self.attack_type!r}, "
            f"src={self.source_ip}, sev={self.severity})>"
        )

    def to_dict(self) -> dict:
        """Serialise the event for JSON responses."""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "attack_type": self.attack_type,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "severity": self.severity,
            "description": self.description,
        }
