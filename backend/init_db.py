from app.models import SecurityEvent, Alert
from app.database.connection import engine
from app.database.base import Base

def init_database():
    Base.metadata.create_all(bind=engine)
    print("Database created successfully!")

if __name__ == "__main__":
    init_database()