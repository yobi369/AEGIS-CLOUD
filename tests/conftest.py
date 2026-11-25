import pytest
from sqlalchemy.orm import Session, sessionmaker

from aegis_cloud.db import build_engine
from aegis_cloud.models import Base


@pytest.fixture
def db_session():
    engine = build_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as session:
        yield session
    engine.dispose()
