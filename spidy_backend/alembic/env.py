from logging.config import fileConfig
from alembic import context
from sqlalchemy import engine_from_config, pool
from spidy_backend.app.core.config import get_settings
from spidy_backend.app.db.base import Base
import spidy_backend.app.db.models.domain  # noqa: F401
config = context.config
if config.config_file_name: fileConfig(config.config_file_name)
target_metadata = Base.metadata
def _url():
    value = get_settings().database_dsn
    if not value: raise RuntimeError("A SPIDY database configuration is required to run Alembic.")
    return value
def run_migrations_offline():
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction(): context.run_migrations()
def run_migrations_online():
    section = config.get_section(config.config_ini_section) or {}; section["sqlalchemy.url"] = _url()
    connectable = engine_from_config(section, prefix="sqlalchemy.", poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction(): context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
