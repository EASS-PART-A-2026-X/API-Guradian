"""Verify a running Compose stack through its frontend proxy, across restarts.

Uses only synthetic fixture code and newly generated disposable accounts.
Run with the backend's Python environment; no application server is started here.
"""

import argparse
import json
import re
import secrets
from pathlib import Path

import httpx2 as httpx

ROOT = Path(__file__).resolve().parents[1]


def call(client, method, path, expected=200, **kwargs):
    response = client.request(method, "/api" + path, **kwargs)
    if response.status_code != expected:
        raise AssertionError(
            f"{method} {path}: expected {expected}, got {response.status_code}: {response.text[:500]}"
        )
    return response.json() if response.content else None


def client(base_url):
    return httpx.Client(
        base_url=base_url, headers={"X-API-Guardian": "1"}, timeout=190, trust_env=False
    )


def verify_frontend(c):
    response = c.get("/")
    assert response.status_code == 200 and '<div id="root">' in response.text
    assert c.get("/app").text == response.text
    assets = re.findall(r'(?:src|href)="(/assets/[^\"]+)"', response.text)
    assert assets
    for asset in assets:
        assert c.get(asset).status_code == 200, asset
    assert call(c, "GET", "/health") == {"status": "ok"}


def create(base_url, state_path, ai):
    if state_path.exists():
        raise SystemExit("State file already exists; use verify or a new --state path.")
    prefix = "docker_" + secrets.token_hex(5)
    accounts = {
        role: {"username": f"{prefix}_{role}", "password": secrets.token_urlsafe(24)}
        for role in ("owner", "admin", "member")
    }
    state = {"base_url": base_url, "accounts": accounts}
    with (
        client(base_url) as owner,
        client(base_url) as admin,
        client(base_url) as member,
    ):
        verify_frontend(owner)
        for role, c in (("owner", owner), ("admin", admin), ("member", member)):
            state[role + "_id"] = call(
                c, "POST", "/auth/register", 201, json=accounts[role]
            )["id"]
        company = call(
            owner, "POST", "/companies", 201, json={"name": "Docker persistence check"}
        )
        cid = state["company_id"] = company["id"]
        for role, c in (("admin", admin), ("member", member)):
            call(
                owner,
                "POST",
                f"/companies/{cid}/invitations",
                201,
                json={"username": accounts[role]["username"]},
            )
            call(c, "POST", f"/company-invitations/{cid}/accept")
        call(
            owner,
            "PUT",
            f"/companies/{cid}/members/{state['admin_id']}",
            json={"role": "admin"},
        )
        private = call(
            owner, "POST", "/projects", 201, json={"name": "Personal Docker check"}
        )
        state["private_project_id"] = private["id"]
        project = call(
            member,
            "POST",
            "/projects",
            201,
            json={"name": "Shared Docker check", "company_id": cid},
        )
        pid = state["project_id"] = project["id"]
        call(member, "GET", f"/projects/{private['id']}", 404)
        call(member, "DELETE", f"/projects/{pid}", 403)
        call(
            admin,
            "PUT",
            f"/companies/{cid}/members/{state['member_id']}",
            403,
            json={"role": "admin"},
        )
        analysis = call(
            member,
            "PUT",
            f"/projects/{pid}/source-analysis",
            content=(ROOT / "frontend/tests/fixtures/security-review.zip").read_bytes(),
            headers={"Content-Type": "application/zip"},
        )
        finding = analysis["code_findings"][0]
        fid, sha = finding["id"], analysis["sha256"]
        state.update(finding_id=fid, source_sha256=sha)
        comment = call(
            member,
            "POST",
            f"/projects/{pid}/findings/{fid}/comments",
            201,
            json={
                "source_sha256": sha,
                "content": "Synthetic persisted Docker discussion.",
            },
        )
        state["comment_id"] = comment["id"]
        report = call(
            admin,
            "POST",
            "/workspace/reports",
            201,
            json={"title": "Docker persisted report"},
            headers={"X-Company-ID": str(cid)},
        )
        state["report_id"] = report["id"]
        assert [p["id"] for p in call(owner, "GET", "/projects")] == [private["id"]]
        assert [
            p["id"]
            for p in call(
                member, "GET", "/projects", headers={"X-Company-ID": str(cid)}
            )
        ] == [pid]
        if ai:
            status = call(member, "GET", "/ai/status")
            assert status["ready"], status["detail"]
            params = {"finding_id": fid, "source_sha256": sha}
            preview = call(member, "GET", f"/projects/{pid}/ai-context", params=params)
            result = call(
                member,
                "POST",
                f"/projects/{pid}/ai-review",
                json={
                    **params,
                    "context_sha256": preview["context_sha256"],
                    "allow_source_review": True,
                },
            )
            state["ai_review"] = result
            assert result["response"]["provider"] == status["provider"]
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "phase": "create",
                "passed": True,
                "accounts": 3,
                "company_roles": ["owner", "admin", "member"],
                "source_and_discussion": True,
                "saved_report": True,
                "ai_review": ai,
            }
        )
    )


def verify(base_url, state_path):
    state = json.loads(state_path.read_text(encoding="utf-8"))
    cid, pid, fid = state["company_id"], state["project_id"], state["finding_id"]
    for role in ("owner", "admin", "member"):
        with client(base_url) as c:
            verify_frontend(c)
            call(c, "POST", "/auth/login", json=state["accounts"][role])
            company = call(c, "GET", f"/companies/{cid}")
            assert company["role"] == role and len(company["members"]) == 3
            assert (
                call(c, "GET", f"/projects/{pid}/source-analysis")["sha256"]
                == state["source_sha256"]
            )
            discussion = call(c, "GET", f"/projects/{pid}/findings/{fid}/discussion")
            assert discussion["comments"][0]["id"] == state["comment_id"]
            assert (
                call(c, "GET", f"/workspace/reports/{state['report_id']}")["title"]
                == "Docker persisted report"
            )
            if role == "member":
                call(c, "GET", f"/projects/{state['private_project_id']}", 404)
                call(c, "DELETE", f"/projects/{pid}", 403)
            if "ai_review" in state:
                preview = call(
                    c,
                    "GET",
                    f"/projects/{pid}/ai-context",
                    params={"finding_id": fid, "source_sha256": state["source_sha256"]},
                )
                assert preview["saved_review"] == state["ai_review"]
    print(
        json.dumps(
            {
                "phase": "verify",
                "passed": True,
                "accounts_and_roles_persisted": True,
                "source_comments_reports_persisted": True,
                "permissions_enforced": True,
                "ai_review_persisted": "ai_review" in state,
            }
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("create", "verify"))
    parser.add_argument("--base-url", default="http://127.0.0.1:55173")
    parser.add_argument(
        "--state", type=Path, default=ROOT / ".ex2-cache/docker-smoke-state.json"
    )
    parser.add_argument(
        "--ai",
        action="store_true",
        help="Generate one real AI review of synthetic fixture code during create",
    )
    args = parser.parse_args()
    if args.phase == "create":
        create(args.base_url, args.state, args.ai)
    else:
        verify(args.base_url, args.state)


if __name__ == "__main__":
    main()
