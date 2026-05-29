"""Database engine and session setup for local SQLite storage."""

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from security_control_plane.storage.schema import Base


def create_database_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine for the configured database URL."""

    return create_engine(database_url, echo=False, future=True)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a SQLAlchemy session factory bound to an engine."""

    return sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def initialise_database(engine: Engine) -> None:
    """Create all storage tables for the current schema."""

    Base.metadata.create_all(bind=engine)


def create_in_memory_database() -> tuple[Engine, sessionmaker[Session]]:
    """Create an in-memory SQLite database and session factory for tests."""

    engine = create_database_engine("sqlite:///:memory:")
    initialise_database(engine)
    return engine, create_session_factory(engine)
