
import pytest
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.database.connection import engine


def test_database_connection():
    try:
        with engine.connect() as connection:
            result = connection.execute(text("SELECT 1"))
            assert result.scalar() == 1

    except SQLAlchemyError:
        pytest.fail(
            "Database connection failed. Check PostgreSQL and configuration.",
            pytrace=False
        )


if __name__ == "__main__":
    test_database_connection()
