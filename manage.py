#!/usr/bin/env python3
"""Turnstile management CLI (operator escape hatch; no redeploy needed).

Requires DATABASE_URL in the environment (same as the app).

Examples:
  python3 manage.py db-init
  python3 manage.py seed-user github:mrodden --approver
  python3 manage.py seed-user github:maryam
  python3 manage.py mint-key github:maryam work-laptop
  python3 manage.py approve <user_id>
  python3 manage.py reject <user_id>
  python3 manage.py promote <user_id> approver
  python3 manage.py list-users
  python3 manage.py revoke <user_id>
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from app.db import Base, SessionLocal, engine
from app.models import ApiKey, User, audit
from app.security import generate_key


def db_init() -> None:
    Base.metadata.create_all(bind=engine)
    print("schema ready")


def _resolve_user(db, who: str) -> User:
    if ":" in who:
        provider, subject = who.split(":", 1)
        user = db.query(User).filter_by(provider=provider.lower(), subject=subject.lower()).one_or_none()
    else:
        user = db.get(User, who)
    if user is None:
        sys.exit(f"no such user: {who}")
    return user


def mint_key(who: str, name: str) -> None:
    plaintext, key_hash, prefix = generate_key()
    with SessionLocal() as db:
        user = _resolve_user(db, who)
        key = ApiKey(user_id=user.id, name=name, key_hash=key_hash, key_prefix=prefix)
        db.add(key)
        audit(db, "key_created", actor=user.id, target=user.id, detail={"prefix": prefix})
        db.commit()
        print(f"created key for {user.provider}:{user.subject}:")
        print(plaintext)
        print("(shown once)")


def seed_user(identifier: str, approver: bool) -> None:
    if ":" not in identifier:
        sys.exit("identifier must be provider:value, e.g. github:mrodden")
    provider, subject = identifier.split(":", 1)
    provider = provider.lower()
    subject = subject.lower()
    with SessionLocal() as db:
        user = db.query(User).filter_by(provider=provider, subject=subject).one_or_none()
        if user is None:
            user = User(provider=provider, subject=subject, username=subject, status="active")
            db.add(user)
        user.status = "active"
        user.role = "approver" if approver else "user"
        user.approved_at = user.approved_at or datetime.now(timezone.utc)
        audit(db, "seed_user", detail={"identifier": identifier, "role": user.role})
        db.commit()
        print(f"{user.id} {provider}:{subject} -> active/{user.role}")


def set_status(user_id: str, status: str, action: str) -> None:
    with SessionLocal() as db:
        user = db.get(User, user_id)
        if user is None:
            sys.exit("no such user")
        user.status = status
        if status == "active":
            user.approved_at = user.approved_at or datetime.now(timezone.utc)
        audit(db, action, target=user.id)
        db.commit()
        print(f"{user.id} -> {status}")


def promote(user_id: str, role: str) -> None:
    with SessionLocal() as db:
        user = db.get(User, user_id)
        if user is None:
            sys.exit("no such user")
        user.role = role
        audit(db, "role_change", target=user.id, detail={"role": role})
        db.commit()
        print(f"{user.id} -> role {role}")


def list_users() -> None:
    with SessionLocal() as db:
        for u in db.query(User).order_by(User.created_at).all():
            print(f"{u.id}  {u.provider}:{u.subject}  {u.status}  {u.role}  approved={u.approved_by or '-'}")


def main() -> None:
    p = argparse.ArgumentParser(prog="manage.py", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("db-init")
    s = sub.add_parser("seed-user")
    s.add_argument("identifier")
    s.add_argument("--approver", action="store_true")
    m = sub.add_parser("mint-key")
    m.add_argument("user")
    m.add_argument("name")
    for name, action in (("approve", "access_approved"), ("reject", "access_rejected"), ("revoke", "access_revoked")):
        x = sub.add_parser(name)
        x.add_argument("user_id")
    pro = sub.add_parser("promote")
    pro.add_argument("user_id")
    pro.add_argument("role", choices=["approver", "user"])
    sub.add_parser("list-users")
    args = p.parse_args()
    if args.cmd == "db-init":
        db_init()
    elif args.cmd == "seed-user":
        seed_user(args.identifier, args.approver)
    elif args.cmd == "mint-key":
        mint_key(args.user, args.name)
    elif args.cmd in ("approve", "reject", "revoke"):
        status = {"approve": "active", "reject": "rejected", "revoke": "rejected"}[args.cmd]
        set_status(args.user_id, status, args.cmd)
    elif args.cmd == "promote":
        promote(args.user_id, args.role)
    elif args.cmd == "list-users":
        list_users()


if __name__ == "__main__":
    main()
