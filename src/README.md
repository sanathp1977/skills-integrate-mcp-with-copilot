# Mergington High School Activities

A FastAPI application that lets students view activities and lets teachers manage signups.

## Features

- View all available extracurricular activities
- Teacher-only signup and unregister actions
- Teacher login using locally configured, hashed credentials

## Getting Started

1. Install the dependencies:

   ```
   pip install -r ../requirements.txt
   ```

2. Create a teacher account. The password is entered interactively and stored as a salted PBKDF2 hash in the ignored `teachers.json` file:

   ```
   python create_teacher.py advisor
   ```

   Run the command again to change that teacher's password. `teachers.example.json` documents the expected file structure.

3. Set a stable session signing key before deploying. For local development, an ephemeral key is generated when this setting is omitted, and teacher sessions will be cleared on restart:

   ```
   export SESSION_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
   ```

4. Run the application from this directory:

   ```
   uvicorn app:app --reload
   ```

5. Open your browser and go to:
   - API documentation: http://localhost:8000/docs
   - Alternative documentation: http://localhost:8000/redoc

## API Endpoints

| Method | Endpoint                                                          | Description                                                    |
| ------ | ----------------------------------------------------------------- | -------------------------------------------------------------- |
| GET    | `/activities`                                                     | Public activity details and participant lists                 |
| GET    | `/auth/status`                                                    | Check the current browser's teacher login status              |
| POST   | `/auth/login`                                                     | Log in using a configured teacher username and password       |
| POST   | `/auth/logout`                                                    | Clear the current teacher session                              |
| POST   | `/activities/{activity_name}/signup?email=student@mergington.edu` | Add a participant (teacher login required)                     |
| DELETE | `/activities/{activity_name}/unregister?email=student@mergington.edu` | Remove a participant (teacher login required)              |

## Data Model

Teacher accounts are stored locally in `teachers.json`, which is excluded from version control. Passwords are salted PBKDF2 hashes; do not commit the credentials file. The session cookie is HttpOnly, SameSite=Strict, and expires after eight hours. Configure a stable `SESSION_SECRET_KEY` for deployments, and serve production traffic over HTTPS.

Activities are held in memory and reset when the server restarts. Each activity uses its name as an identifier and stores:

- Description
- Schedule
- Maximum number of participants allowed
- List of student emails who are signed up
