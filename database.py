import os
from sqlmodel import SQLModel, create_engine, Session
from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is not set in .env")

# echo=True prints every SQL statement to the terminal — great for learning,
# turn it off in production.
engine = create_engine(DATABASE_URL, echo=True)


def create_db_and_tables():
    """Called once at startup to create all tables if they don't exist."""
    SQLModel.metadata.create_all(engine)


def get_session():
    """FastAPI dependency that opens a DB session per request, then closes it."""
    with Session(engine) as session:
        yield session
