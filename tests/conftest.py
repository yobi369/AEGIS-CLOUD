import os

import pytest
from sqlalchemy.orm import Session, sessionmaker

from aegis_cloud.db import build_engine
from aegis_cloud.models import Base


@pytest.fixture
def db_session():
    database_url = os.environ.get("AEGIS_TEST_DATABASE_URL", "sqlite://")
    engine = build_engine(database_url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as session:
        yield session
    Base.metadata.drop_all(engine)
    engine.dispose()
