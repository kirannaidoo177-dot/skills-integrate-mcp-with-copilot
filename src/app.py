"""
High School Management System API

A super simple FastAPI application that allows students to view and sign up
for extracurricular activities at Mergington High School.
"""

import hmac
import os
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.auth import (
    SESSION_TTL_SECONDS,
    create_session,
    read_session,
    validate_password_hash,
    verify_password,
)

app = FastAPI(
    title="Mergington High School API",
    description="API for viewing and signing up for extracurricular activities",
)

# Mount the static files directory
current_dir = Path(__file__).parent
app.mount("/static", StaticFiles(directory=os.path.join(Path(__file__).parent,
          "static")), name="static")

SESSION_COOKIE = "activities_session"
CSRF_COOKIE = "activities_csrf"
SESSION_COOKIE_MAX_AGE = SESSION_TTL_SECONDS


class LoginRequest(BaseModel):
    username: str
    password: str


def auth_configuration() -> tuple[str, str, bytes]:
    username = os.getenv("ADMIN_USERNAME", "").strip()
    password_hash = os.getenv("ADMIN_PASSWORD_HASH", "")
    session_secret = os.getenv("SESSION_SECRET", "")
    if not username or not password_hash or not session_secret:
        raise HTTPException(
            status_code=503,
            detail="Administrator authentication is not configured",
        )
    try:
        validate_password_hash(password_hash)
    except ValueError as error:
        raise HTTPException(
            status_code=503,
            detail="ADMIN_PASSWORD_HASH is invalid; generate a new password hash",
        ) from error
    secret = session_secret.encode("utf-8")
    if len(secret) < 32:
        raise HTTPException(
            status_code=503,
            detail="SESSION_SECRET must contain at least 32 characters",
        )
    return username, password_hash, secret


def cookie_secure() -> bool:
    return os.getenv("SESSION_COOKIE_SECURE", "true").lower() not in {
        "false", "0", "no"
    }


def require_admin(request: Request) -> dict[str, object]:
    configured_username, _, secret = auth_configuration()
    token = request.cookies.get(SESSION_COOKIE, "")
    session = read_session(token, secret)
    if session is None or not hmac.compare_digest(
        str(session["sub"]).encode("utf-8"), configured_username.encode("utf-8")
    ):
        raise HTTPException(status_code=401, detail="Administrator sign-in required")

    csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
    csrf_header = request.headers.get("X-CSRF-Token", "")
    session_csrf = str(session["csrf"])
    if (
        not csrf_cookie
        or not csrf_header
        or not hmac.compare_digest(
            csrf_cookie.encode("utf-8"), session_csrf.encode("utf-8")
        )
        or not hmac.compare_digest(
            csrf_header.encode("utf-8"), session_csrf.encode("utf-8")
        )
    ):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")
    return session


# In-memory activity database
activities = {
    "Chess Club": {
        "description": "Learn strategies and compete in chess tournaments",
        "schedule": "Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 12,
        "participants": ["michael@mergington.edu", "daniel@mergington.edu"]
    },
    "Programming Class": {
        "description": "Learn programming fundamentals and build software projects",
        "schedule": "Tuesdays and Thursdays, 3:30 PM - 4:30 PM",
        "max_participants": 20,
        "participants": ["emma@mergington.edu", "sophia@mergington.edu"]
    },
    "Gym Class": {
        "description": "Physical education and sports activities",
        "schedule": "Mondays, Wednesdays, Fridays, 2:00 PM - 3:00 PM",
        "max_participants": 30,
        "participants": ["john@mergington.edu", "olivia@mergington.edu"]
    },
    "Soccer Team": {
        "description": "Join the school soccer team and compete in matches",
        "schedule": "Tuesdays and Thursdays, 4:00 PM - 5:30 PM",
        "max_participants": 22,
        "participants": ["liam@mergington.edu", "noah@mergington.edu"]
    },
    "Basketball Team": {
        "description": "Practice and play basketball with the school team",
        "schedule": "Wednesdays and Fridays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["ava@mergington.edu", "mia@mergington.edu"]
    },
    "Art Club": {
        "description": "Explore your creativity through painting and drawing",
        "schedule": "Thursdays, 3:30 PM - 5:00 PM",
        "max_participants": 15,
        "participants": ["amelia@mergington.edu", "harper@mergington.edu"]
    },
    "Drama Club": {
        "description": "Act, direct, and produce plays and performances",
        "schedule": "Mondays and Wednesdays, 4:00 PM - 5:30 PM",
        "max_participants": 20,
        "participants": ["ella@mergington.edu", "scarlett@mergington.edu"]
    },
    "Math Club": {
        "description": "Solve challenging problems and participate in math competitions",
        "schedule": "Tuesdays, 3:30 PM - 4:30 PM",
        "max_participants": 10,
        "participants": ["james@mergington.edu", "benjamin@mergington.edu"]
    },
    "Debate Team": {
        "description": "Develop public speaking and argumentation skills",
        "schedule": "Fridays, 4:00 PM - 5:30 PM",
        "max_participants": 12,
        "participants": ["charlotte@mergington.edu", "henry@mergington.edu"]
    }
}


@app.get("/")
def root():
    return RedirectResponse(url="/static/index.html")


@app.get("/auth/session")
def get_session(request: Request):
    has_auth_configuration = any(
        os.getenv(name)
        for name in ("ADMIN_USERNAME", "ADMIN_PASSWORD_HASH", "SESSION_SECRET")
    )
    if not has_auth_configuration:
        return {"authenticated": False, "auth_configured": False}

    configured_username, _, secret = auth_configuration()
    session = read_session(request.cookies.get(SESSION_COOKIE, ""), secret)
    authenticated = session is not None and hmac.compare_digest(
        str(session["sub"]).encode("utf-8"), configured_username.encode("utf-8")
    )
    return {"authenticated": authenticated, "auth_configured": True}


@app.post("/auth/login")
def login(credentials: LoginRequest, response: Response):
    username, password_hash, secret = auth_configuration()
    username_matches = hmac.compare_digest(
        credentials.username.encode("utf-8"), username.encode("utf-8")
    )
    password_matches = verify_password(credentials.password, password_hash)
    if not username_matches or not password_matches:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token, csrf_token = create_session(username, secret)
    secure_cookie = cookie_secure()
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_COOKIE_MAX_AGE,
        httponly=True,
        secure=secure_cookie,
        samesite="strict",
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        max_age=SESSION_COOKIE_MAX_AGE,
        httponly=False,
        secure=secure_cookie,
        samesite="strict",
        path="/",
    )
    return {"message": "Signed in", "role": "admin"}


@app.post("/auth/logout")
def logout(response: Response):
    secure_cookie = cookie_secure()
    response.delete_cookie(
        SESSION_COOKIE,
        secure=secure_cookie,
        httponly=True,
        samesite="strict",
        path="/",
    )
    response.delete_cookie(
        CSRF_COOKIE,
        secure=secure_cookie,
        httponly=False,
        samesite="strict",
        path="/",
    )
    return {"message": "Signed out"}


@app.get("/activities")
def get_activities():
    return activities


@app.post("/activities/{activity_name}/signup")
def signup_for_activity(
    activity_name: str, email: str, _: dict[str, object] = Depends(require_admin)
):
    """Sign up a student for an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is not already signed up
    if email in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is already signed up"
        )

    # Add student
    activity["participants"].append(email)
    return {"message": f"Signed up {email} for {activity_name}"}


@app.delete("/activities/{activity_name}/unregister")
def unregister_from_activity(
    activity_name: str, email: str, _: dict[str, object] = Depends(require_admin)
):
    """Unregister a student from an activity"""
    # Validate activity exists
    if activity_name not in activities:
        raise HTTPException(status_code=404, detail="Activity not found")

    # Get the specific activity
    activity = activities[activity_name]

    # Validate student is signed up
    if email not in activity["participants"]:
        raise HTTPException(
            status_code=400,
            detail="Student is not signed up for this activity"
        )

    # Remove student
    activity["participants"].remove(email)
    return {"message": f"Unregistered {email} from {activity_name}"}
