
import os
import sqlite3
import hashlib
import hmac
import secrets
import time

from fastapi import FastAPI, HTTPException, Response, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# -----------------------------
# Application Setup
# -----------------------------

app = FastAPI(title="EduMind Account API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:5501",
        "http://localhost:5501"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "edumind_users.db")

SESSION_SECRET = os.getenv("SESSION_SECRET")

if not SESSION_SECRET:
    raise RuntimeError("Please set SESSION_SECRET before starting the server.")

# -----------------------------
# Database Setup
# -----------------------------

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

# -----------------------------
# Password Security
# -----------------------------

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


# -----------------------------
# Session Security
# -----------------------------

def hash_token(token: str) -> str:
    return hmac.new(
        SESSION_SECRET.encode("utf-8"),
        token.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    token_hash = hash_token(token)
    expires_at = int(time.time()) + (7 * 24 * 60 * 60)

    connection = get_connection()

    connection.execute(
        "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (token_hash, user_id, expires_at)
    )

    connection.commit()
    connection.close()

    return token


def get_current_user(request: Request):
    token = request.cookies.get("edumind_session")

    if not token:
        raise HTTPException(status_code=401, detail="Please sign in.")

    connection = get_connection()

    session = connection.execute("""
        SELECT users.id, users.email
        FROM sessions
        JOIN users ON users.id = sessions.user_id
        WHERE sessions.token_hash = ?
        AND sessions.expires_at > ?
    """, (hash_token(token), int(time.time()))).fetchone()

    connection.close()

    if not session:
        raise HTTPException(status_code=401, detail="Session expired.")

    return session


# -----------------------------
# Request Models
# -----------------------------

class RegisterData(BaseModel):
    email: str
    password: str


class LoginData(BaseModel):
    email: str
    password: str


# -----------------------------
# Register
# -----------------------------

@app.post("/auth/register")
def register(data: RegisterData, response: Response):

    email = data.email.strip().lower()
    password = data.password

    if len(email) > 254 or "@" not in email:
        raise HTTPException(status_code=400, detail="Invalid email address.")

    if len(password) < 8 or len(password) > 128:
        raise HTTPException(
            status_code=400,
            detail="Password must contain 8 to 128 characters."
        )

    connection = get_connection()

    try:
        cursor = connection.execute(
            "INSERT INTO users (email, password_hash) VALUES (?, ?)",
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

    response.set_cookie(
        key="edumind_session",
        value=token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=7 * 24 * 60 * 60,
        path="/"
    )

    return {
        "message": "Account created successfully.",
        "email": email
    }


# -----------------------------
# Login
# -----------------------------

@app.post("/auth/login")
def login(data: LoginData, response: Response):

    email = data.email.strip().lower()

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

    response.set_cookie(
        key="edumind_session",
        value=token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=7 * 24 * 60 * 60,
        path="/"
    )

    return {
        "message": "Login successful.",
        "email": email
    }


# -----------------------------
# Check Login
# -----------------------------

@app.get("/auth/me")
def check_login(request: Request):

    user = get_current_user(request)

    return {
        "logged_in": True,
        "email": user["email"]
    }


# -----------------------------
# Logout
# -----------------------------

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

    return {"message": "Signed out successfully."}


# -----------------------------
# Home Test
# -----------------------------

@app.get("/")
def home():
    return {
        "message": "EduMind Account Backend is running!"
    }
