"""Assign ownerless EX1 projects after an operator verifies their owner."""

import argparse

from sqlalchemy import update
from sqlmodel import Session, select

from app.auth import User
from app.main import create_app, initialize_database
from app.projects import ApiProject


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "username", help="Existing account that owns all legacy projects"
    )
    args = parser.parse_args()
    engine = create_app().state.engine
    try:
        initialize_database(engine)
        with Session(engine) as session:
            user = session.exec(
                select(User).where(User.username == args.username.strip().lower())
            ).first()
            if user is None:
                parser.error("Account not found. Register the intended owner first.")
            statement = (
                update(ApiProject)
                .where(ApiProject.owner_id.is_(None))
                .values(owner_id=user.id)
                .returning(ApiProject.id)
            )
            ids = session.exec(statement).scalars().all()
            session.commit()
            print(f"Assigned {len(ids)} legacy projects to {user.username}.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
