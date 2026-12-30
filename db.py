import os

import psycopg2
from dotenv import load_dotenv

load_dotenv()


def get_connection():
    """Neon database ka naya connection deta hai."""
    url = os.getenv("DATABASE_URL")
    if not url:
        raise RuntimeError("DATABASE_URL .env file mein nahi mili")
    return psycopg2.connect(url)