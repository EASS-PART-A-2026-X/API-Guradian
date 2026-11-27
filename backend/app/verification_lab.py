"""Trusted, synthetic, read-only fixture. Never imports uploaded source."""

import hashlib
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="API Guardian isolated verification lab")
OWNER_TOKEN = "guardian-demo-owner-token-2026"
OTHER_TOKEN = "guardian-demo-other-token-2026"
RECORD = {
    "id": 1,
    "owner_id": "owner-a",
    "guardian_canary": "guardian-demo-private-marker-2026",
}


def actor(authorization):
    if authorization == "Bearer " + OWNER_TOKEN:
        return "owner-a"
    if authorization == "Bearer " + OTHER_TOKEN:
        return "other-b"
    raise HTTPException(401, "Invalid demo credential")


def record(record_id):
    if record_id != 1:
        raise HTTPException(404)
    return RECORD


@app.get("/.well-known/api-guardian-lab")
def attestation():
    archive = (
        Path(__file__).resolve().parents[1] / "examples" / "verification-lab-source.zip"
    )
    return {
        "api_guardian_lab": True,
        "read_only": True,
        "source_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
    }


@app.get("/me")
def me(authorization: str | None = Header(default=None)):
    return {"id": actor(authorization)}


@app.get("/records/{record_id}")
def protected(record_id: int, authorization: str | None = Header(default=None)):
    user = actor(authorization)
    item = record(record_id)
    if item["owner_id"] != user:
        raise HTTPException(403)
    return item


@app.get("/vulnerable/records/{record_id}")
def missing_ownership(record_id: int, authorization: str | None = Header(default=None)):
    actor(authorization)
    return record(record_id)


@app.get("/anonymous/records/{record_id}")
def missing_authentication(record_id: int):
    return record(record_id)


@app.get("/broken-token/records/{record_id}")
def broken_token(record_id: int, authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401)
    return record(record_id)
