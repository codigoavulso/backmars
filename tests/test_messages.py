from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

import pytest

os.environ["WEBMARS_USERS_ENV"] = "development"

from app import create_app  # noqa: E402
from db import get_db  # noqa: E402


@pytest.fixture()
def app(tmp_path):
    application = create_app({
        "TESTING": True,
        "DATABASE": str(tmp_path / "messages.db"),
        "SECRET_KEY": "test-secret-key-for-messages-suite",
    })
    yield application


def _register_and_login(client, username: str, email: str, password: str = "secret1234"):
    resp = client.post("/api/register", json={
        "username": username,
        "email": email,
        "password": password,
    })
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()["user"]


def test_lookup_by_id_and_username(app):
    alice_client = app.test_client()
    alice = _register_and_login(alice_client, "alice", "alice@example.com")
    bob = _register_and_login(app.test_client(), "bob", "bob@example.com")

    assert alice_client.get(f"/api/messages/users/lookup?q={bob['id']}").get_json()["user"] == {
        "id": bob["id"],
        "username": "bob",
    }
    assert alice_client.get(f"/api/messages/users/lookup?q=#{bob['id']}").get_json()["user"]["id"] == bob["id"]
    assert alice_client.get("/api/messages/users/lookup?q=BOB").get_json()["user"]["id"] == bob["id"]
    assert alice_client.get("/api/messages/users/lookup?q=@bob").get_json()["user"]["id"] == bob["id"]
    assert alice_client.get("/api/messages/users/lookup?q=nobody").status_code == 404
    assert alice["id"] != bob["id"]


def test_send_read_burn_after_read_and_isolation(app):
    alice_c = app.test_client()
    bob_c = app.test_client()
    carol_c = app.test_client()
    alice = _register_and_login(alice_c, "alice", "alice@example.com")
    bob = _register_and_login(bob_c, "bob", "bob@example.com")
    _register_and_login(carol_c, "carol", "carol@example.com")

    # Enforce 1000-character limit
    assert alice_c.post("/api/messages", json={
        "recipientId": bob["id"],
        "body": "x" * 1001,
    }).status_code == 400

    # Enforce retention bounds
    assert alice_c.post("/api/messages", json={
        "recipientId": bob["id"], "body": "bad days", "expireAfterDays": 91,
    }).status_code == 400
    assert alice_c.post("/api/messages", json={
        "recipientId": bob["id"], "body": "bad mins", "deleteAfterReadMinutes": 1441,
    }).status_code == 400

    # Send with both retention timers enabled (7d after send, 5m after read)
    sent = alice_c.post("/api/messages", json={
        "recipientUsername": "bob",
        "body": "Hello Bob!",
        "expireAfterDays": 7,
        "deleteAfterReadMinutes": 5,
    })
    assert sent.status_code == 201
    msg = sent.get_json()["message"]
    assert msg["readAt"] is None
    assert msg["expireAfterDays"] == 7
    assert msg["deleteAfterReadMinutes"] == 5

    # Disable both timers
    no_exp = alice_c.post("/api/messages", json={
        "recipientId": bob["id"],
        "body": "Keep forever",
        "expireAfterDays": None,
        "deleteAfterReadMinutes": None,
    })
    assert no_exp.status_code == 201
    assert no_exp.get_json()["message"]["expiresAt"] is None

    # Carol cannot fetch Alice's attachment or delete Alice's message
    assert carol_c.get(f"/api/messages/{msg['id']}/attachment").status_code == 404
    assert carol_c.delete(f"/api/messages/{msg['id']}").status_code == 404

    # Bob reads the conversation -> marks unread as read and shortens expiresAt
    thread = bob_c.get(f"/api/messages/conversations/{alice['id']}")
    assert thread.status_code == 200
    body = thread.get_json()
    assert body["markedReadCount"] == 2
    read_msg = next(m for m in body["messages"] if m["id"] == msg["id"])
    assert read_msg["readAt"] is not None
    expires_dt = datetime.fromisoformat(read_msg["expiresAt"])
    assert expires_dt - datetime.now(timezone.utc) <= timedelta(minutes=6)


def test_attachments_symbolic_and_private_copy(app):
    alice_c = app.test_client()
    bob_c = app.test_client()
    _register_and_login(alice_c, "alice", "alice@example.com")
    bob = _register_and_login(bob_c, "bob", "bob@example.com")

    pub = alice_c.post("/api/messages", json={
        "recipientId": bob["id"],
        "body": "",
        "attachment": {"kind": "public", "slug": "demo-app", "revision": 2, "title": "Demo App"},
    })
    assert pub.status_code == 201
    assert pub.get_json()["message"]["attachment"] == {
        "kind": "public", "slug": "demo-app", "revision": 2, "title": "Demo App"
    }

    ex = alice_c.post("/api/messages", json={
        "recipientId": bob["id"],
        "body": "Try this example",
        "attachment": {"kind": "example", "exampleId": "factorial", "title": "Factorial"},
    })
    assert ex.status_code == 201

    priv = alice_c.post("/api/messages", json={
        "recipientId": bob["id"],
        "body": "Full copy attached",
        "attachment": {
            "kind": "private",
            "name": "lab1",
            "project": {
                "kind": "webmars-public-project",
                "version": 1,
                "name": "lab1",
                "files": [{"path": "main.s", "source": ".text\nmain:\n jr $ra\n"}],
            },
        },
    })
    assert priv.status_code == 201
    priv_id = priv.get_json()["message"]["id"]

    # Bob fetches full private copy via attachment endpoint
    att = bob_c.get(f"/api/messages/{priv_id}/attachment")
    assert att.status_code == 200
    assert att.get_json()["attachment"]["project"]["files"][0]["path"] == "main.s"

    # Sender deletes for everyone
    assert alice_c.delete(f"/api/messages/{priv_id}?forEveryone=1").status_code == 200
    with app.app_context():
        row = get_db().execute("SELECT id FROM direct_messages WHERE id = ?", (priv_id,)).fetchone()
        assert row is None
