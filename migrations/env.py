from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from aegis_cloud.broker_authorization_key_model import BrokerAuthorizationKey  # noqa: F401
from aegis_cloud.broker_authorization_nonce_model import BrokerAuthorizationNonce  # noqa: F401
from aegis_cloud.broker_job_event_model import BrokerJobEvent  # noqa: F401
from aegis_cloud.broker_job_persistence_model import BrokerJob  # noqa: F401
from aegis_cloud.broker_quarantine_model import (  # noqa: F401
    BrokerQuarantineCase,
    BrokerQuarantineReleaseAuthorization,
)
from aegis_cloud.broker_recovery_evidence_model import BrokerRecoveryEvidence  # noqa: F401
from aegis_cloud.broker_recovery_lease_model import BrokerRecoveryLease  # noqa: F401
from aegis_cloud.config import get_settings
from aegis_cloud.models import Base
from aegis_cloud.response_proposals import ResponseProposal  # noqa: F401

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

config.set_main_option("sqlalchemy.url", get_settings().database_url.replace("%", "%%"))
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
