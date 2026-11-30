from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.main import create_app


def test_trusted_proxy_preserves_independent_authentication_buckets(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'proxy.db'}")
    wrapper = ProxyHeadersMiddleware(app, trusted_hosts="172.30.81.0/24")
    with TestClient(wrapper, client=("172.30.81.3", 9000)) as client:
        for i in range(21):
            response = client.post(
                "/auth/login",
                headers={"X-API-Guardian": "1", "X-Forwarded-For": "203.0.113.10"},
                json={"username": "absent_user", "password": "incorrect-password-123"},
            )
            assert response.status_code == (401 if i < 20 else 429)
        assert (
            client.post(
                "/auth/register",
                headers={"X-API-Guardian": "1", "X-Forwarded-For": "203.0.113.20"},
                json={
                    "username": "separate_client",
                    "password": "separate-password-123",
                },
            ).status_code
            == 201
        )


def test_untrusted_peer_cannot_evade_throttling_with_forged_forwarding_headers(
    tmp_path,
):
    app = create_app(f"sqlite:///{tmp_path / 'untrusted.db'}")
    wrapper = ProxyHeadersMiddleware(app, trusted_hosts="172.30.81.0/24")
    with TestClient(wrapper, client=("192.0.2.4", 9000)) as client:
        for i in range(21):
            response = client.post(
                "/auth/login",
                headers={
                    "X-API-Guardian": "1",
                    "X-Forwarded-For": f"203.0.113.{i + 1}",
                },
                json={"username": "absent_user", "password": "incorrect-password-123"},
            )
            assert response.status_code == (401 if i < 20 else 429)
