
import os
import sqlite3
import hashlib
import hmac
import secrets
import time

from fastapi import FastAPI, HTTPException, Response, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr, Field


# =====================================
# 1. APPLICATION SETUP
# =====================================

app = FastAPI(
    title="EduMind Account API",
    description="Authentication and User Statistics API",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:5501",
        "http://localhost:5501"
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"]
)


# =====================================
# 2. DATABASE CONFIGURATION
# =====================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATABASE = os.path.join(
    BASE_DIR,
    "edumind_users.db"
)

SESSION_SECRET = os.getenv("SESSION_SECRET")

if not SESSION_SECRET:
    raise RuntimeError(
        "Please set SESSION_SECRET before starting the server."
    )


def get_connection():

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection


def create_database():

    connection = get_connection()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            email TEXT UNIQUE NOT NULL,

            password_hash TEXT NOT NULL,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP

        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS sessions (

            token_hash TEXT PRIMARY KEY,

            user_id INTEGER NOT NULL,

            expires_at INTEGER NOT NULL,

            FOREIGN KEY(user_id) REFERENCES users(id)

        )
    """)

    connection.commit()

    connection.close()


create_database()


# =====================================
# 3. PASSWORD SECURITY
# =====================================

def hash_password(password: str) -> str:

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        310000
    )

    return salt.hex() + ":" + password_hash.hex()


def verify_password(password: str, stored_hash: str) -> bool:

    try:

        salt_hex, hash_hex = stored_hash.split(":")

        salt = bytes.fromhex(salt_hex)

        calculated_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            310000
        )

        return hmac.compare_digest(
            calculated_hash.hex(),
            hash_hex
        )

    except (ValueError, TypeError):

        return False


# =====================================
# 4. SESSION SECURITY
# =====================================

SESSION_DURATION = 7 * 24 * 60 * 60


def hash_token(token: str) -> str:

    return hmac.new(
        SESSION_SECRET.encode("utf-8"),
        token.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def create_session(user_id: int) -> str:

    token = secrets.token_urlsafe(32)

    token_hash = hash_token(token)

    expires_at = int(time.time()) + SESSION_DURATION

    connection = get_connection()

    connection.execute(
        """
        INSERT INTO sessions
        (token_hash, user_id, expires_at)
        VALUES (?, ?, ?)
        """,
        (token_hash, user_id, expires_at)
    )

    connection.commit()

    connection.close()

    return token


def set_session_cookie(response: Response, token: str):

    response.set_cookie(
        key="edumind_session",
        value=token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=SESSION_DURATION,
        path="/"
    )


def get_current_user(request: Request):

    token = request.cookies.get("edumind_session")

    if not token:

        raise HTTPException(
            status_code=401,
            detail="Please sign in."
        )

    connection = get_connection()

    session = connection.execute(
        """
        SELECT users.id, users.email

        FROM sessions

        JOIN users
        ON users.id = sessions.user_id

        WHERE sessions.token_hash = ?

        AND sessions.expires_at > ?
        """,
        (hash_token(token), int(time.time()))
    ).fetchone()

    connection.close()

    if not session:

        raise HTTPException(
            status_code=401,
            detail="Session expired. Please sign in again."
        )

    return session


# =====================================
# 5. REQUEST MODELS
# =====================================

class RegisterData(BaseModel):

    email: EmailStr

    password: str = Field(
        min_length=8,
        max_length=128
    )


class LoginData(BaseModel):

    email: EmailStr

    password: str = Field(
        min_length=1,
        max_length=128
    )


# =====================================
# 6. USER REGISTRATION
# =====================================

@app.post("/auth/register")
def register(data: RegisterData, response: Response):

    email = str(data.email).strip().lower()

    password = data.password

    connection = get_connection()

    try:

        cursor = connection.execute(
            """
            INSERT INTO users
            (email, password_hash)
            VALUES (?, ?)
            """,
            (email, hash_password(password))
        )

        user_id = cursor.lastrowid

        connection.commit()

    except sqlite3.IntegrityError:

        connection.close()

        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists."
        )

    connection.close()

    token = create_session(user_id)

    set_session_cookie(response, token)

    return {
        "message": "Account created successfully.",
        "email": email
    }


# =====================================
# 7. USER LOGIN
# =====================================

@app.post("/auth/login")
def login(data: LoginData, response: Response):

    email = str(data.email).strip().lower()

    connection = get_connection()

    user = connection.execute(
        "SELECT * FROM users WHERE email = ?",
        (email,)
    ).fetchone()

    connection.close()

    if not user or not verify_password(
        data.password,
        user["password_hash"]
    ):

        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password."
        )

    token = create_session(user["id"])

    set_session_cookie(response, token)

    return {
        "message": "Login successful.",
        "email": email
    }


# =====================================
# 8. CHECK CURRENT USER
# =====================================

@app.get("/auth/me")
def check_login(request: Request):

    user = get_current_user(request)

    return {
        "logged_in": True,
        "email": user["email"]
    }


# =====================================
# 9. USER LOGOUT
# =====================================

@app.post("/auth/logout")
def logout(request: Request, response: Response):

    token = request.cookies.get("edumind_session")

    if token:

        connection = get_connection()

        connection.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (hash_token(token),)
        )

        connection.commit()

        connection.close()

    response.delete_cookie(
        key="edumind_session",
        path="/",
        httponly=True,
        secure=False,
        samesite="lax"
    )

    return {
        "message": "Signed out successfully."
    }


# =====================================
# 10. USER COUNT
# =====================================

@app.get("/stats/users")
def get_user_count():

    connection = get_connection()

    result = connection.execute(
        "SELECT COUNT(*) AS total_users FROM users"
    ).fetchone()

    connection.close()

    return {
        "total_users": result["total_users"],
        "message": "EduMind user statistics"
    }


# =====================================
# 11. USER STATISTICS
# =====================================

@app.get("/stats")
def get_statistics():

    connection = get_connection()

    total_users = connection.execute(
        "SELECT COUNT(*) FROM users"
    ).fetchone()[0]

    total_sessions = connection.execute(
        """
        SELECT COUNT(*)
        FROM sessions
        WHERE expires_at > ?
        """,
        (int(time.time()),)
    ).fetchone()[0]

    connection.close()

    return {
        "platform": "EduMind",
        "total_users": total_users,
        "active_sessions": total_sessions,
        "status": "running"
    }


# =====================================
# 12. HOME TEST
# =====================================

@app.get("/")
def home():

    return {
        "message": "EduMind Account Backend is running!",
        "status": "success"
    }
