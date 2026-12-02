
from sqlalchemy import (
    Column, Integer, String, Text, Float, DateTime,
    ForeignKey, UniqueConstraint
)
from sqlalchemy.orm import relationship
from datetime import datetime, timezone

from backend.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class Submission(Base):
    __tablename__ = "submissions"

    id = Column(Integer, primary_key=True, index=True)
    submission_type = Column(String(30), nullable=False)
    content_type = Column(String(30), nullable=False)
    title = Column(String(200), nullable=True)
    content = Column(Text, nullable=True)
    status = Column(String(30), default="submitted")
    created_at = Column(DateTime(timezone=True), default=utc_now)

    analyses = relationship(
        "Analysis",
        back_populates="submission",
        cascade="all, delete-orphan"
    )

    indicators = relationship(
        "SubmissionIndicator",
        back_populates="submission",
        cascade="all, delete-orphan"
    )


class Indicator(Base):
    __tablename__ = "indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(30), nullable=False)
    normalized_value = Column(String(500), nullable=False)
    display_value = Column(String(200), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    __table_args__ = (
        UniqueConstraint(
            "indicator_type",
            "normalized_value",
            name="unique_indicator"
        ),
    )

    submissions = relationship(
        "SubmissionIndicator",
        back_populates="indicator",
        cascade="all, delete-orphan"
    )


class SubmissionIndicator(Base):
    __tablename__ = "submission_indicators"

    id = Column(Integer, primary_key=True, index=True)
    submission_id = Column(
        Integer,
        ForeignKey("submissions.id"),
        nullable=False
    )
    indicator_id = Column(
        Integer,
        ForeignKey("indicators.id"),
        nullable=False
    )

    __table_args__ = (
        UniqueConstraint(
            "submission_id",
            "indicator_id",
            name="unique_submission_indicator"
        ),
    )

    submission = relationship(
        "Submission",
        back_populates="indicators"
    )

    indicator = relationship(
        "Indicator",
        back_populates="submissions"
    )


class Analysis(Base):
    __tablename__ = "analyses"

    id = Column(Integer, primary_key=True, index=True)
    submission_id = Column(
        Integer,
        ForeignKey("submissions.id"),
        nullable=False
    )
    prediction = Column(String(50), nullable=False)
    risk_score = Column(Float, nullable=False)
    risk_level = Column(String(30), nullable=False)
    explanation = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    submission = relationship(
        "Submission",
        back_populates="analyses"
    )


class Relationship(Base):
    __tablename__ = "relationships"

    id = Column(Integer, primary_key=True, index=True)
    source_submission_id = Column(
        Integer,
        ForeignKey("submissions.id"),
        nullable=False
    )
    target_submission_id = Column(
        Integer,
        ForeignKey("submissions.id"),
        nullable=False
    )
    relationship_type = Column(String(50), nullable=False)
    evidence_summary = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    __table_args__ = (
        UniqueConstraint(
            "source_submission_id",
            "target_submission_id",
            "relationship_type",
            name="unique_relationship"
        ),
    )
