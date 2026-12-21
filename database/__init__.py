"""Database package for DataGuard."""

from .db import get_db_connection, init_db, close_db

__all__ = ["get_db_connection", "init_db", "close_db"]
