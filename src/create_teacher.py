"""Create or update a teacher login in the local teachers.json file."""

import argparse
import json
import os
from getpass import getpass
from pathlib import Path

from app import hash_password


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("username", help="Username for the teacher account")
    args = parser.parse_args()

    username = args.username.strip()
    if not username:
        parser.error("username must not be empty")

    password = getpass("Teacher password: ")
    if not password:
        parser.error("password must not be empty")
    if password != getpass("Confirm password: "):
        parser.error("passwords do not match")

    credentials_path = Path(__file__).with_name("teachers.json")
    try:
        configuration = (
            json.loads(credentials_path.read_text(encoding="utf-8"))
            if credentials_path.exists()
            else {"teachers": []}
        )
    except json.JSONDecodeError as error:
        parser.error(f"{credentials_path} contains invalid JSON: {error}")

    if (
        not isinstance(configuration, dict)
        or not isinstance(configuration.get("teachers"), list)
    ):
        parser.error(f"{credentials_path} must contain a 'teachers' list")

    teachers = configuration["teachers"]
    matching_teacher = None
    for teacher in teachers:
        if (
            not isinstance(teacher, dict)
            or not isinstance(teacher.get("username"), str)
            or not isinstance(teacher.get("password_hash"), str)
        ):
            parser.error(f"{credentials_path} contains an invalid teacher entry")
        if teacher["username"] == username:
            matching_teacher = teacher

    if matching_teacher is None:
        teachers.append(
            {"username": username, "password_hash": hash_password(password)}
        )
        action = "Created"
    else:
        matching_teacher["password_hash"] = hash_password(password)
        action = "Updated"

    try:
        credentials_path.write_text(
            json.dumps(configuration, indent=2) + "\n", encoding="utf-8"
        )
        os.chmod(credentials_path, 0o600)
    except OSError as error:
        parser.error(f"could not write {credentials_path}: {error}")

    print(f"{action} teacher account for {username} in {credentials_path}")


if __name__ == "__main__":
    main()
