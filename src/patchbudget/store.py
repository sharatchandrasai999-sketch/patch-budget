"""SQLite store using SQLAlchemy. One table for scans, one for
findings, linked by scan id. The store is a plain file, so the
database is a file swap, not a migration.
"""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import Engine, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    """Declarative base for the SQLite tables."""


class ScanRow(Base):
    """One stored scan."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column(unique=True)
    target: Mapped[str] = mapped_column()
    created_at: Mapped[str] = mapped_column()
    payload: Mapped[str] = mapped_column(Text)


class FindingRow(Base):
    """One stored finding, linked to its scan."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[str] = mapped_column()
    cve_id: Mapped[str] = mapped_column()
    package: Mapped[str] = mapped_column()
    reachability: Mapped[str] = mapped_column()
    payload: Mapped[str] = mapped_column(Text)


def _engine(path: Path) -> Engine:
    path.parent.mkdir(parents=True, exist_ok=True)
    return create_engine(f"sqlite:///{path}", future=True)


def save_scan(path: Path, result: object) -> None:
    """Save a ScanResult and its findings."""
    from .schemas import ScanResult

    assert isinstance(result, ScanResult)
    engine = _engine(path)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        payload = result.model_dump_json()
        session.add(
            ScanRow(
                scan_id=result.scan_id,
                target=result.target,
                created_at=result.created_at.isoformat(),
                payload=payload,
            )
        )
        for finding in result.findings:
            session.add(
                FindingRow(
                    scan_id=result.scan_id,
                    cve_id=finding.cve_id,
                    package=finding.package,
                    reachability=finding.reachability.value,
                    payload=finding.model_dump_json(),
                )
            )
        session.commit()
    finally:
        session.close()


def list_scans(path: Path) -> list[dict[str, object]]:
    """Return stored scans, newest first, as plain dicts."""
    engine = _engine(path)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        rows = session.query(ScanRow).order_by(ScanRow.id.desc()).all()
        return [json.loads(str(row.payload)) for row in rows]
    finally:
        session.close()


def get_scan(path: Path, scan_id: str) -> dict[str, object] | None:
    """Return one stored scan by id, or None."""
    engine = _engine(path)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        row = session.query(ScanRow).filter(ScanRow.scan_id == scan_id).first()
        return json.loads(str(row.payload)) if row is not None else None
    finally:
        session.close()
