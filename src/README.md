# Mergington High School Activities API

A super simple FastAPI application that allows students to view and sign up for extracurricular activities.

## Features

- View all available extracurricular activities
- Staff sign-in with administrator-only registration management

## Getting Started

1. Install the dependencies from the repository root:

   ```
   pip install fastapi uvicorn
   ```

2. Configure the administrator username, password hash, and session signing secret.
   Generate a password hash (the command prompts for the password twice):

   ```
   python -m src.auth
   ```

   Set the resulting hash and a random secret in the environment. For local HTTP
   development, disable the Secure cookie flag; use Secure cookies over HTTPS:

   ```
   export ADMIN_USERNAME=teacher
   export ADMIN_PASSWORD_HASH='<hash printed by the command above>'
   export SESSION_SECRET="$(openssl rand -hex 32)"
   export SESSION_COOKIE_SECURE=false
   ```

3. Run the application from the repository root:

   ```
   uvicorn src.app:app --reload
   ```

4. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description |
| ------ | ----------------------------------------------------------------- | ----------- |
| GET    | `/activities`                                                     | Publicly view activities and participants |
| GET    | `/auth/session`                                                   | Check whether administrator sign-in is configured and active |
| POST   | `/auth/login`                                                     | Sign in as the configured administrator |
| POST   | `/auth/logout`                                                    | Clear the administrator session |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Administrator-only registration; requires the session CSRF token |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Administrator-only unregister; requires the session CSRF token |

When authentication is not configured, public activity viewing remains
available, but sign-in and registration changes are disabled. The session cookie
is HTTP-only, signed, and expires after eight hours. Do not commit the password
hash or session secret to source control.

## Data Model

The application uses a simple data model with meaningful identifiers:

1. **Activities** - Uses activity name as identifier:

   - Description
   - Schedule
   - Maximum number of participants allowed
   - List of student emails who are signed up

2. **Students** - Uses email as identifier:
   - Name
   - Grade level

All data is stored in memory, which means data will be reset when the server restarts.
