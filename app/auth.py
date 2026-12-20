"""Database-backed authentication and role-based authorization."""
import argparse
import getpass
import hashlib
import hmac
import logging
import re
import secrets
import sys
from contextlib import contextmanager
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from common import db

log = logging.getLogger("desk-auth")
router = APIRouter(prefix="/api")
bearer = HTTPBearer(auto_error=False)

Role = Literal["viewer", "operator", "admin"]
USERNAME_PATTERN = r"^[a-z0-9][a-z0-9_.-]{2,63}$"
SESSION_SECONDS = 8 * 60 * 60
PASSWORD_ROUNDS = 600_000
VIEW_PERMISSIONS = frozenset({"tickets:read", "notifications:read"})
OPERATOR_PERMISSIONS = VIEW_PERMISSIONS | {"tickets:create", "tickets:update"}
ROLE_PERMISSIONS = {
    "viewer": VIEW_PERMISSIONS,
    "operator": OPERATOR_PERMISSIONS,
    "admin": OPERATOR_PERMISSIONS | {"tickets:delete", "diagnostics:read", "users:manage"},
}
USER_FIELDS = "id, username, role, active, created_at"
# Do equivalent password work when a username is not found.
DUMMY_HASH = f"pbkdf2_sha256${PASSWORD_ROUNDS}${'00' * 16}${'00' * 32}"


class LoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=USERNAME_PATTERN)
    password: SecretStr = Field(min_length=1, max_length=128)


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(pattern=USERNAME_PATTERN)
    password: SecretStr = Field(min_length=12, max_length=128)
    role: Role


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role
    active: bool
    password: SecretStr | None = Field(default=None, min_length=12, max_length=128)


def password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PASSWORD_ROUNDS)
    return f"pbkdf2_sha256${PASSWORD_ROUNDS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt, digest = stored.split("$")
        if algorithm != "pbkdf2_sha256" or int(rounds) != PASSWORD_ROUNDS:
            return False
        calculated = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(rounds))
        return hmac.compare_digest(calculated, bytes.fromhex(digest))
    except (ValueError, TypeError):
        return False


def unauthorized():
    return HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})


def token_hash(credentials: HTTPAuthorizationCredentials | None) -> str:
    if credentials is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", credentials.credentials):
        raise unauthorized()
    return hashlib.sha256(credentials.credentials.encode("ascii")).hexdigest()


def authenticate(conn, digest: str):
    user = conn.execute("""
        SELECT u.id, u.username, u.role FROM desk_sessions s
        JOIN desk_users u ON u.id = s.user_id
        WHERE s.token_hash = %s AND s.expires_at > now() AND u.active
    """, (digest,)).fetchone()
    if user is None:
        raise unauthorized()
    return {**user, "session_hash": digest}


def identity(user):
    return {"id": user["id"], "username": user["username"], "role": user["role"],
            "permissions": sorted(ROLE_PERMISSIONS[user["role"]])}


def check_permission(user, permission):
    if permission not in ROLE_PERMISSIONS.get(user["role"], ()):
        log.info("access_denied user_id=%s permission=%s", user["id"], permission)
        raise HTTPException(403, "Permission denied")


def current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    digest = token_hash(credentials)
    with db() as conn:
        return authenticate(conn, digest)


def require(permission):
    def authorized(user=Depends(current_user)):
        check_permission(user, permission)
        return user
    return authorized


manage_users = require("users:manage")


@contextmanager
def admin_write(actor):
    # Serialize account changes, including attempts to disable the final
    # administrator. Revalidate the actor inside this transaction.
    with db() as conn:
        conn.execute("LOCK TABLE desk_users IN SHARE ROW EXCLUSIVE MODE")
        check_permission(authenticate(conn, actor["session_hash"]), "users:manage")
        yield conn


@router.post("/auth/login")
def login(body: LoginInput):
    with db() as conn:
        user = conn.execute("""
            SELECT id, username, role, active, password_hash FROM desk_users
            WHERE username = %s FOR UPDATE
        """, (body.username,)).fetchone()
        valid = verify_password(body.password.get_secret_value(), user["password_hash"] if user else DUMMY_HASH)
        if not valid or user is None or not user["active"]:
            log.info("login_failed")
            raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        conn.execute("DELETE FROM desk_sessions WHERE expires_at <= now()")
        conn.execute("""
            INSERT INTO desk_sessions(token_hash, user_id, expires_at)
            VALUES (%s, %s, now() + %s * interval '1 second')
        """, (digest, user["id"], SESSION_SECONDS))
    log.info("login_succeeded user_id=%s", user["id"])
    return {"access_token": token, "token_type": "bearer", "expires_in": SESSION_SECONDS,
            "user": identity(user)}


@router.get("/auth/me")
def me(user=Depends(current_user)):
    return identity(user)


@router.post("/auth/logout", status_code=204)
def logout(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    digest = token_hash(credentials)
    with db() as conn:
        conn.execute("DELETE FROM desk_sessions WHERE token_hash = %s", (digest,))
    return Response(status_code=204)


@router.get("/users")
def users(actor=Depends(manage_users)):
    with db() as conn:
        return conn.execute(f"SELECT {USER_FIELDS} FROM desk_users ORDER BY username").fetchall()


@router.post("/users", status_code=201)
def create_user(body: UserCreate, actor=Depends(manage_users)):
    hashed = password_hash(body.password.get_secret_value())
    with admin_write(actor) as conn:
        user = conn.execute(f"""
            INSERT INTO desk_users(username, password_hash, role) VALUES (%s, %s, %s)
            ON CONFLICT (username) DO NOTHING RETURNING {USER_FIELDS}
        """, (body.username, hashed, body.role)).fetchone()
        if user is None:
            raise HTTPException(409, "Username already exists")
    log.info("user_created actor_id=%s user_id=%s role=%s", actor["id"], user["id"], user["role"])
    return user


@router.put("/users/{user_id}")
def update_user(user_id: int, body: UserUpdate, actor=Depends(manage_users)):
    hashed = password_hash(body.password.get_secret_value()) if body.password is not None else None
    with admin_write(actor) as conn:
        old = conn.execute(f"SELECT {USER_FIELDS} FROM desk_users WHERE id = %s", (user_id,)).fetchone()
        if old is None:
            raise HTTPException(404, "User not found")
        if old["role"] == "admin" and old["active"] and (body.role != "admin" or not body.active):
            count = conn.execute("SELECT count(*) AS total FROM desk_users WHERE role = 'admin' AND active").fetchone()
            if count["total"] <= 1:
                raise HTTPException(409, "At least one active administrator is required")
        user = conn.execute(f"""
            UPDATE desk_users SET role = %s, active = %s, password_hash = coalesce(%s, password_hash)
            WHERE id = %s RETURNING {USER_FIELDS}
        """, (body.role, body.active, hashed, user_id)).fetchone()
        if body.role != old["role"] or body.active != old["active"] or hashed is not None:
            conn.execute("DELETE FROM desk_sessions WHERE user_id = %s", (user_id,))
    log.info("user_updated actor_id=%s user_id=%s role=%s active=%s", actor["id"], user_id, body.role, body.active)
    return user


def bootstrap_admin(username: str, password: str):
    if not re.fullmatch(USERNAME_PATTERN, username) or not 12 <= len(password) <= 128:
        raise ValueError("Use a lowercase username of 3-64 characters and a password of 12-128 characters")
    hashed = password_hash(password)
    with db() as conn:
        conn.execute("LOCK TABLE desk_users IN SHARE ROW EXCLUSIVE MODE")
        if conn.execute("SELECT 1 FROM desk_users LIMIT 1").fetchone() is not None:
            raise ValueError("Accounts already exist; use the administrator interface")
        conn.execute("INSERT INTO desk_users(username,password_hash,role) VALUES (%s,%s,'admin')", (username, hashed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Create the first administrator in an empty account table")
    parser.add_argument("command", choices=["bootstrap-admin"])
    parser.add_argument("--username", default="admin")
    args = parser.parse_args()
    if not sys.stdin.isatty():
        parser.error("Run interactively with a terminal to enter the password privately")
    password = getpass.getpass("Administrator password: ")
    if password != getpass.getpass("Repeat password: "):
        parser.error("Passwords do not match")
    try:
        bootstrap_admin(args.username, password)
    except ValueError as exc:
        parser.error(str(exc))
    print("Administrator created")
