from __future__ import annotations

import argparse
import asyncio

from app.db.init_db import initialize_database
from app.db.session import AsyncSessionLocal


async def _create_api_key(name: str, scopes: list[str]) -> None:
    from sqlalchemy import select

    from app.core.security import generate_api_key
    from app.db.models import ApiKey, Organization

    async with AsyncSessionLocal() as session:
        org = await session.scalar(select(Organization).limit(1))
        if org is None:
            raise SystemExit("database has no organization; run init-db first")
        full, prefix, hashed = generate_api_key()
        session.add(
            ApiKey(
                organization_id=org.id,
                name=name,
                key_prefix=prefix,
                key_hash=hashed,
                scopes=scopes,
            )
        )
        await session.commit()
        print(full)


def main() -> None:
    parser = argparse.ArgumentParser(prog="aegisasm")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db")
    key_parser = sub.add_parser("create-api-key")
    key_parser.add_argument("--name", default="scanner")
    key_parser.add_argument("--scopes", default="scan:ingest")
    args = parser.parse_args()
    if args.command == "init-db":
        asyncio.run(initialize_database())
        print("database initialized")
    elif args.command == "create-api-key":
        asyncio.run(_create_api_key(args.name, [s.strip() for s in args.scopes.split(",")]))


if __name__ == "__main__":
    main()
