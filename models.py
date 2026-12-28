from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from db import get_db


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _parse_project_json(payload: str) -> dict[str, Any]:
    try:
        value = json.loads(payload or "{}")
        return value if isinstance(value, dict) else {}
    except json.JSONDecodeError:
        return {}


def _user_dict(row: Any) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "createdAt": row["created_at"],
        "emailVerified": bool(row["email_verified_at"]),
    }


def project_etag(name: str, project_json: str) -> str:
    # Derived from the stored content rather than from updated_at, which only has
    # second resolution: two saves inside the same second would otherwise share a
    # version token and one could overwrite the other unnoticed.
    digest = hashlib.sha256()
    digest.update(str(name).encode("utf-8"))
    digest.update(b"\0")
    digest.update(str(project_json).encode("utf-8"))
    return digest.hexdigest()[:32]


def _project_dict(row: Any, *, include_document: bool = False, include_etag: bool = False) -> dict[str, Any] | None:
    if row is None:
        return None
    project = {
        "id": row["id"],
        "userId": row["user_id"],
        "name": row["name"],
        "createdAt": row["created_at"],
        "updatedAt": row["updated_at"],
        "clientProjectId": row["client_project_id"] if "client_project_id" in row.keys() else None,
        "deletedAt": row["deleted_at"] if "deleted_at" in row.keys() else None,
    }
    if include_document:
        document = _parse_project_json(row["project_json"])
        project["project"] = document
        payload = document.get("project") if isinstance(document, dict) and isinstance(document.get("project"), dict) else document
        files = payload.get("files", []) if isinstance(payload, dict) else []
        if isinstance(files, dict):
            file_count = len(files)
            size_bytes = sum(len(str(source).encode("utf-8")) for source in files.values())
        elif isinstance(files, list):
            file_count = len(files)
            size_bytes = sum(len(str(entry.get("source", "")).encode("utf-8")) for entry in files if isinstance(entry, dict))
        else:
            file_count = 0
            size_bytes = 0
        project["fileCount"] = file_count
        project["sizeBytes"] = size_bytes
    else:
        try:
            document = _parse_project_json(row["project_json"])
            payload = document.get("project") if isinstance(document, dict) and isinstance(document.get("project"), dict) else document
            files = payload.get("files", []) if isinstance(payload, dict) else []
            project["fileCount"] = len(files) if isinstance(files, (dict, list)) else 0
            project["sizeBytes"] = len(str(row["project_json"]).encode("utf-8"))
        except Exception:
            project["fileCount"] = 0
            project["sizeBytes"] = 0
    if include_document or include_etag:
        project["etag"] = project_etag(row["name"], row["project_json"])
    return project


def get_project_etag(user_id: int, project_id: int) -> str | None:
    row = get_db().execute(
        "SELECT name, project_json FROM projects WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
        (project_id, user_id),
    ).fetchone()
    if row is None:
        return None
    return project_etag(row["name"], row["project_json"])


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    row = get_db().execute(
        "SELECT id, username, email, created_at, email_verified_at FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return _user_dict(row)


def get_user_by_username(username: str) -> dict[str, Any] | None:
    row = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(row) if row else None


def update_user_username(user_id: int, username: str) -> dict[str, Any] | None:
    get_db().execute("UPDATE users SET username = ? WHERE id = ?", (username, user_id))
    get_db().commit()
    return get_user_by_id(user_id)


def get_user_by_email(email: str) -> dict[str, Any] | None:
    row = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    return dict(row) if row else None


def create_user(username: str, email: str, password_hash: str) -> dict[str, Any]:
    now = utc_now()
    cursor = get_db().execute(
        """
        INSERT INTO users (username, email, password_hash, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (username, email, password_hash, now),
    )
    get_db().commit()
    return get_user_by_id(int(cursor.lastrowid)) or {}


def update_user_password_hash(user_id: int, password_hash: str) -> None:
    get_db().execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (password_hash, user_id),
    )
    get_db().commit()


def list_projects_for_user(user_id: int, *, include_documents: bool = False) -> list[dict[str, Any]]:
    rows = get_db().execute(
        """
        SELECT id, user_id, client_project_id, name, project_json, created_at, updated_at, deleted_at
        FROM projects
        WHERE user_id = ? AND deleted_at IS NULL
        ORDER BY updated_at DESC, id DESC
        """,
        (user_id,),
    ).fetchall()
    return [
        _project_dict(row, include_document=include_documents, include_etag=True)
        for row in rows
        if row is not None
    ]


def list_projects_page_for_user(
    user_id: int,
    *,
    offset: int = 0,
    limit: int = 50,
    query: str = "",
    include_documents: bool = False,
    scope: str = "active",
    sort: str = "updated",
    order: str = "desc",
) -> tuple[list[dict[str, Any]], bool, int]:
    """Return a bounded metadata page for the unified project manager.

    The legacy list endpoint remains unchanged for older clients. New clients
    must be able to search and page without downloading every document, so this
    query filters and limits rows before serialization.
    """
    safe_offset = max(0, int(offset))
    safe_limit = max(1, min(100, int(limit)))
    needle = str(query or "").strip()
    scope_value = str(scope or "active").strip().lower()
    deleted_clause = "deleted_at IS NULL" if scope_value != "trash" else "deleted_at IS NOT NULL"
    where = f"user_id = ? AND {deleted_clause}"
    args: list[Any] = [user_id]
    if needle:
        where += " AND (name LIKE ? COLLATE NOCASE OR project_json LIKE ? COLLATE NOCASE)"
        pattern = f"%{needle}%"
        args.extend([pattern, pattern])
    sort_columns = {"updated": "updated_at", "name": "name COLLATE NOCASE", "created": "created_at"}
    sort_column = sort_columns.get(str(sort or "updated").strip().lower(), sort_columns["updated"])
    direction = "ASC" if str(order or "desc").strip().lower() == "asc" else "DESC"
    rows = get_db().execute(
        f"""
        SELECT id, user_id, client_project_id, name, project_json, created_at, updated_at, deleted_at
        FROM projects
        WHERE {where}
        ORDER BY {sort_column} {direction}, id DESC
        LIMIT ? OFFSET ?
        """,
        (*args, safe_limit + 1, safe_offset),
    ).fetchall()
    has_more = len(rows) > safe_limit
    page = rows[:safe_limit]
    return (
        [
            _project_dict(row, include_document=include_documents, include_etag=True)
            for row in page
            if row is not None
        ],
        has_more,
        safe_offset + len(page),
    )


def get_project(user_id: int, project_id: int, *, include_deleted: bool = False) -> dict[str, Any] | None:
    row = get_db().execute(
        "SELECT * FROM projects WHERE id = ? AND user_id = ? "
        + ("" if include_deleted else "AND deleted_at IS NULL"),
        (project_id, user_id),
    ).fetchone()
    return _project_dict(row, include_document=True)


def get_project_by_client_id(
    user_id: int,
    client_project_id: str,
    *,
    include_deleted: bool = False,
) -> dict[str, Any] | None:
    row = get_db().execute(
        "SELECT * FROM projects WHERE user_id = ? AND client_project_id = ? "
        + ("" if include_deleted else "AND deleted_at IS NULL"),
        (user_id, client_project_id),
    ).fetchone()
    return _project_dict(row, include_document=True)


def create_project(user_id: int, name: str, project: dict[str, Any], *, client_project_id: str | None = None) -> dict[str, Any]:
    now = utc_now()
    cursor = get_db().execute(
        """
        INSERT INTO projects (user_id, client_project_id, name, project_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, client_project_id, name, json.dumps(project, ensure_ascii=False), now, now),
    )
    get_db().commit()
    return get_project(user_id, int(cursor.lastrowid)) or {}


def update_project(
    user_id: int,
    project_id: int,
    *,
    name: str | None = None,
    project: dict[str, Any] | None = None,
    expected_etag: str,
) -> tuple[str, dict[str, Any] | None]:
    existing = get_db().execute(
        "SELECT name, project_json FROM projects WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
        (project_id, user_id),
    ).fetchone()
    if existing is None:
        return "missing", None
    current_etag = project_etag(existing["name"], existing["project_json"])
    if expected_etag != "*" and expected_etag != current_etag:
        return "stale", get_project(user_id, project_id)
    next_name = name or existing["name"]
    next_payload = json.dumps(project, ensure_ascii=False) if project is not None else existing["project_json"]
    if expected_etag == "*":
        cursor = get_db().execute(
            """
            UPDATE projects SET name = ?, project_json = ?, updated_at = ?
            WHERE id = ? AND user_id = ? AND deleted_at IS NULL
            """,
            (next_name, next_payload, utc_now(), project_id, user_id),
        )
    else:
        # Compare the exact row that produced the ETag in the UPDATE itself. A
        # second writer changing it after our SELECT makes rowcount zero instead
        # of slipping through a check-then-write race.
        cursor = get_db().execute(
            """
            UPDATE projects SET name = ?, project_json = ?, updated_at = ?
            WHERE id = ? AND user_id = ? AND deleted_at IS NULL AND name = ? AND project_json = ?
            """,
            (
                next_name,
                next_payload,
                utc_now(),
                project_id,
                user_id,
                existing["name"],
                existing["project_json"],
            ),
        )
    if cursor.rowcount != 1:
        get_db().rollback()
        return "stale", get_project(user_id, project_id)
    get_db().commit()
    return "updated", get_project(user_id, project_id)


def _reserve_address_attempt(
    table: str,
    client_address: str,
    window_seconds: int,
    maximum: int,
) -> int | None:
    """Atomically reserve one rate-limit slot and return its row id.

    Counting and recording in separate transactions lets a concurrent burst
    pass the same old count before any request records itself.  A short
    immediate transaction serializes only this inexpensive bookkeeping; the
    password hasher and the rest of the request run after the lock is released.
    """
    statements = {
        "login_attempts": (
            "DELETE FROM login_attempts WHERE created_at < ?",
            "SELECT COUNT(*) AS total FROM login_attempts WHERE client_address = ? AND created_at >= ?",
            "INSERT INTO login_attempts (client_address, created_at) VALUES (?, ?)",
        ),
        "registration_attempts": (
            "DELETE FROM registration_attempts WHERE created_at < ?",
            "SELECT COUNT(*) AS total FROM registration_attempts WHERE client_address = ? AND created_at >= ?",
            "INSERT INTO registration_attempts (client_address, created_at) VALUES (?, ?)",
        ),
    }
    if table not in statements:
        raise ValueError("Unknown attempt table.")
    delete_sql, count_sql, insert_sql = statements[table]
    now = datetime.now(timezone.utc).replace(microsecond=0)
    now_text = now.isoformat()
    since = (now - timedelta(seconds=max(1, int(window_seconds)))).isoformat()
    connection = get_db()
    connection.execute("BEGIN IMMEDIATE")
    try:
        connection.execute(delete_sql, (since,))
        row = connection.execute(count_sql, (client_address, since)).fetchone()
        if int(row["total"] if row else 0) >= max(1, int(maximum)):
            connection.commit()
            return None
        cursor = connection.execute(insert_sql, (client_address, now_text))
        connection.commit()
        return int(cursor.lastrowid)
    except Exception:
        connection.rollback()
        raise


def reserve_login_attempt(client_address: str, window_seconds: int, maximum: int) -> int | None:
    return _reserve_address_attempt(
        "login_attempts", client_address, window_seconds, maximum
    )


def discard_login_attempt(attempt_id: int) -> None:
    get_db().execute("DELETE FROM login_attempts WHERE id = ?", (attempt_id,))
    get_db().commit()


def reserve_registration_attempt(
    client_address: str, window_seconds: int, maximum: int
) -> int | None:
    return _reserve_address_attempt(
        "registration_attempts", client_address, window_seconds, maximum
    )


def get_user_session_version(user_id: int) -> int | None:
    row = get_db().execute(
        "SELECT session_version FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    return int(row["session_version"]) if row is not None else None


def replace_user_password_and_revoke_sessions(user_id: int, password_hash: str) -> int:
    get_db().execute(
        """
        UPDATE users
        SET password_hash = ?, session_version = session_version + 1
        WHERE id = ?
        """,
        (password_hash, user_id),
    )
    get_db().commit()
    return int(get_user_session_version(user_id) or 0)


def mark_email_verified(user_id: int) -> dict[str, Any] | None:
    get_db().execute(
        "UPDATE users SET email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?",
        (utc_now(), user_id),
    )
    get_db().commit()
    return get_user_by_id(user_id)


def generate_account_code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def account_code_digest(code: str, secret: str) -> str:
    return hmac.new(
        str(secret).encode("utf-8"),
        str(code).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def create_account_code(
    user_id: int,
    purpose: str,
    code_hash: str,
    ttl_seconds: int,
    address: str,
    *,
    user_limit: int | None = None,
    address_limit: int | None = None,
    window_seconds: int = 3600,
) -> int | None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    now_text = now.isoformat()
    connection = get_db()
    connection.execute("BEGIN IMMEDIATE")
    try:
        if user_limit is not None or address_limit is not None:
            since = (
                now - timedelta(seconds=max(1, int(window_seconds)))
            ).isoformat()
            if user_limit is not None:
                row = connection.execute(
                    """
                    SELECT COUNT(*) AS total FROM account_codes
                    WHERE user_id = ? AND purpose = ? AND created_at >= ?
                    """,
                    (user_id, purpose, since),
                ).fetchone()
                if int(row["total"] if row else 0) >= max(1, int(user_limit)):
                    connection.commit()
                    return None
            if address_limit is not None:
                row = connection.execute(
                    """
                    SELECT COUNT(*) AS total FROM account_codes
                    WHERE request_address = ? AND purpose = ? AND created_at >= ?
                    """,
                    (address, purpose, since),
                ).fetchone()
                if int(row["total"] if row else 0) >= max(1, int(address_limit)):
                    connection.commit()
                    return None
        connection.execute(
            """
            UPDATE account_codes SET consumed_at = ?
            WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL
            """,
            (now_text, user_id, purpose),
        )
        cursor = connection.execute(
            """
            INSERT INTO account_codes
                (user_id, purpose, code_hash, expires_at, attempts, created_at, consumed_at, request_address)
            VALUES (?, ?, ?, ?, 0, ?, NULL, ?)
            """,
            (
                user_id,
                purpose,
                code_hash,
                (now + timedelta(seconds=ttl_seconds)).isoformat(),
                now_text,
                address,
            ),
        )
        connection.commit()
        return int(cursor.lastrowid)
    except Exception:
        connection.rollback()
        raise


def consume_account_code(code_id: int) -> None:
    get_db().execute(
        "UPDATE account_codes SET consumed_at = COALESCE(consumed_at, ?) WHERE id = ?",
        (utc_now(), code_id),
    )
    get_db().commit()


def verify_and_consume_account_code(
    user_id: int,
    purpose: str,
    code: str,
    secret: str,
    max_attempts: int,
) -> bool:
    connection = get_db()
    connection.execute("BEGIN IMMEDIATE")
    valid, code_id, now = _evaluate_account_code(
        connection, user_id, purpose, code, secret, max_attempts
    )
    if valid and code_id is not None:
        connection.execute(
            "UPDATE account_codes SET consumed_at = ? WHERE id = ?",
            (now, code_id),
        )
    connection.commit()
    return valid


def _evaluate_account_code(
    connection: Any,
    user_id: int,
    purpose: str,
    code: str,
    secret: str,
    max_attempts: int,
) -> tuple[bool, int | None, str]:
    row = connection.execute(
        """
        SELECT id, code_hash, expires_at, attempts
        FROM account_codes
        WHERE user_id = ? AND purpose = ? AND consumed_at IS NULL
        ORDER BY created_at DESC, id DESC
        LIMIT 1
        """,
        (user_id, purpose),
    ).fetchone()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    now_text = now.isoformat()
    if row is None:
        return False, None, now_text
    attempts = int(row["attempts"] or 0)
    expires = datetime.fromisoformat(str(row["expires_at"]))
    if attempts >= max_attempts or expires < now:
        connection.execute(
            "UPDATE account_codes SET consumed_at = ? WHERE id = ?",
            (now_text, row["id"]),
        )
        return False, int(row["id"]), now_text
    valid = hmac.compare_digest(str(row["code_hash"]), account_code_digest(code, secret))
    if not valid:
        next_attempts = attempts + 1
        connection.execute(
            "UPDATE account_codes SET attempts = ?, consumed_at = ? WHERE id = ?",
            (next_attempts, now_text if next_attempts >= max_attempts else None, row["id"]),
        )
    return valid, int(row["id"]), now_text


def reset_password_with_account_code(
    user_id: int,
    code: str,
    secret: str,
    max_attempts: int,
    password_hash_factory: Callable[[], str],
) -> int | None:
    connection = get_db()
    connection.execute("BEGIN IMMEDIATE")
    try:
        valid, code_id, now = _evaluate_account_code(
            connection, user_id, "password_reset", code, secret, max_attempts
        )
        if not valid or code_id is None:
            connection.commit()
            return None
        # Password hashing is intentionally delayed until after the cheap,
        # attempt-limited code check. Keeping the write transaction open makes
        # code consumption and the password update atomic; valid resets are
        # rare, while invalid requests never receive expensive scrypt work.
        password_hash = password_hash_factory()
        connection.execute(
            "UPDATE account_codes SET consumed_at = ? WHERE id = ?",
            (now, code_id),
        )
        cursor = connection.execute(
            """
            UPDATE users
            SET password_hash = ?, session_version = session_version + 1
            WHERE id = ?
            """,
            (password_hash, user_id),
        )
        if cursor.rowcount != 1:
            connection.rollback()
            return None
        row = connection.execute(
            "SELECT session_version FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        connection.commit()
        return int(row["session_version"]) if row is not None else None
    except Exception:
        connection.rollback()
        raise


def verify_email_with_account_code(
    user_id: int,
    code: str,
    secret: str,
    max_attempts: int,
) -> bool:
    connection = get_db()
    connection.execute("BEGIN IMMEDIATE")
    try:
        valid, code_id, now = _evaluate_account_code(
            connection, user_id, "email_verification", code, secret, max_attempts
        )
        if not valid or code_id is None:
            connection.commit()
            return False
        connection.execute(
            "UPDATE account_codes SET consumed_at = ? WHERE id = ?",
            (now, code_id),
        )
        cursor = connection.execute(
            "UPDATE users SET email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?",
            (now, user_id),
        )
        if cursor.rowcount != 1:
            connection.rollback()
            return False
        connection.commit()
        return True
    except Exception:
        connection.rollback()
        raise


def purge_old_account_codes(retention_seconds: int = 86400) -> None:
    cutoff = (
        datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=retention_seconds)
    ).isoformat()
    get_db().execute("DELETE FROM account_codes WHERE created_at < ?", (cutoff,))
    get_db().commit()


def _publication_metadata_snapshot(source: Any) -> dict[str, Any]:
    if hasattr(source, "keys"):
        record = {key: source[key] for key in source.keys()}
    else:
        record = dict(source or {})
    raw_tags = record.get("tags", record.get("tags_json", []))
    if isinstance(raw_tags, str):
        try:
            raw_tags = json.loads(raw_tags or "[]")
        except json.JSONDecodeError:
            raw_tags = []
    status = str(record.get("status", "unlisted"))
    return {
        "title": str(record.get("title", "")),
        "description": str(record.get("description", "")),
        "instructions": str(record.get("instructions", "")),
        "tags": raw_tags if isinstance(raw_tags, list) else [],
        "language": str(record.get("language", "en")),
        "difficulty": str(record.get("difficulty", "beginner")),
        "kind": str(record.get("kind", "example")),
        "license": str(record.get("license", "unspecified")),
        "status": status if status in {"published", "unlisted"} else "unlisted",
    }


def _publication_dict(
    row: Any,
    *,
    include_project: bool = False,
    immutable_revision: bool = False,
) -> dict[str, Any] | None:
    if row is None:
        return None
    try:
        tags = json.loads(row["tags_json"] or "[]")
    except json.JSONDecodeError:
        tags = []
    metadata = {
        "title": row["title"],
        "description": row["description"],
        "instructions": row["instructions"],
        "tags": tags if isinstance(tags, list) else [],
        "language": row["language"],
        "difficulty": row["difficulty"],
        "kind": row["kind"],
        "license": row["license"],
        "status": row["status"],
    }
    if immutable_revision and "metadata_json" in row.keys():
        try:
            snapshot = json.loads(row["metadata_json"] or "{}")
        except json.JSONDecodeError:
            snapshot = {}
        if isinstance(snapshot, dict) and snapshot:
            metadata.update(_publication_metadata_snapshot(snapshot))
    revision_number = (
        int(row["revision"])
        if immutable_revision and "revision" in row.keys() and row["revision"] is not None
        else int(row["latest_revision"] or 0)
    )
    publication = {
        "slug": row["slug"],
        **metadata,
        "latestRevision": revision_number,
        "createdAt": row["created_at"],
        "updatedAt": (
            row["revision_created_at"]
            if immutable_revision and "revision_created_at" in row.keys()
            else row["updated_at"]
        ),
        "author": {"username": row["username"]},
    }
    if "revision" in row.keys() and row["revision"] is not None:
        publication["revision"] = int(row["revision"])
        publication["webmarsVersion"] = str(row["webmars_version"] or "")
        publication["revisionCreatedAt"] = row["revision_created_at"]
        if include_project:
            publication["project"] = _parse_project_json(row["project_json"])
    return publication


def list_publications(
    *,
    query: str = "",
    limit: int = 50,
    offset: int = 0,
    owner_id: int | None = None,
    author: str = "",
    kind: str = "",
    language: str = "",
    difficulty: str = "",
    sort: str = "updated",
    order: str = "desc",
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    values: list[Any] = []
    if owner_id is None:
        clauses.append("p.status = 'published'")
    else:
        clauses.append("p.owner_id = ?")
        values.append(owner_id)
    normalized_query = str(query or "").strip().lower()
    if normalized_query:
        clauses.append(
            "(LOWER(p.slug) LIKE ? OR LOWER(p.title) LIKE ? OR LOWER(p.description) LIKE ? OR LOWER(p.tags_json) LIKE ? OR LOWER(u.username) LIKE ?)"
        )
        pattern = f"%{normalized_query}%"
        values.extend([pattern, pattern, pattern, pattern, pattern])
    normalized_author = str(author or "").strip().lower()
    if normalized_author:
        clauses.append("LOWER(u.username) LIKE ?")
        values.append(f"%{normalized_author}%")
    for field, value in (("p.kind", kind), ("p.language", language), ("p.difficulty", difficulty)):
        normalized = str(value or "").strip().lower()
        if normalized:
            clauses.append(f"LOWER({field}) = ?")
            values.append(normalized)
    sort_columns = {
        "updated": "p.updated_at",
        "title": "p.title COLLATE NOCASE",
        "author": "u.username COLLATE NOCASE",
        "created": "p.created_at",
    }
    sort_column = sort_columns.get(str(sort or "updated").strip().lower(), sort_columns["updated"])
    direction = "ASC" if str(order or "desc").strip().lower() == "asc" else "DESC"
    values.extend([max(1, limit), max(0, offset)])
    rows = get_db().execute(
        f"""
        SELECT p.*, u.username
        FROM publications p
        JOIN users u ON u.id = p.owner_id
        WHERE {' AND '.join(clauses)}
        ORDER BY {sort_column} {direction}, p.id DESC
        LIMIT ? OFFSET ?
        """,
        values,
    ).fetchall()
    return [publication for row in rows if (publication := _publication_dict(row))]


def list_publication_revisions(
    slug: str,
    *,
    limit: int = 50,
    offset: int = 0,
    owner_id: int | None = None,
) -> list[dict[str, Any]]:
    clauses = ["p.slug = ? COLLATE NOCASE"]
    values: list[Any] = [slug]
    if owner_id is None:
        clauses.append("p.status IN ('published', 'unlisted')")
    else:
        clauses.append("(p.status IN ('published', 'unlisted') OR p.owner_id = ?)")
        values.append(owner_id)
    values.extend([max(1, limit), max(0, offset)])
    rows = get_db().execute(
        f"""
        SELECT p.*, u.username, r.revision, r.project_json, r.metadata_json,
               r.webmars_version, r.created_at AS revision_created_at
        FROM publications p
        JOIN users u ON u.id = p.owner_id
        JOIN publication_revisions r ON r.publication_id = p.id
        WHERE {' AND '.join(clauses)}
        ORDER BY r.revision DESC
        LIMIT ? OFFSET ?
        """,
        values,
    ).fetchall()
    return [publication for row in rows if (publication := _publication_dict(row, immutable_revision=True))]


def get_publication(slug: str, revision: int | None = None, *, include_archived_for_owner: int | None = None) -> dict[str, Any] | None:
    if include_archived_for_owner is not None:
        status_clause = ""
    elif revision is not None:
        # Archiving removes the mutable latest URL and catalogue listing, but a
        # numbered revision remains a durable teaching reference. A future
        # administrator-only `removed` state is the explicit takedown escape.
        status_clause = "AND p.status != 'removed'"
    else:
        status_clause = "AND p.status IN ('published', 'unlisted')"
    owner_clause = "AND p.owner_id = ?" if include_archived_for_owner is not None else ""
    values: list[Any] = [slug]
    if include_archived_for_owner is not None:
        values.append(include_archived_for_owner)
    values.append(revision)
    row = get_db().execute(
        f"""
        SELECT p.*, u.username, r.revision, r.project_json, r.metadata_json, r.webmars_version,
               r.created_at AS revision_created_at
        FROM publications p
        JOIN users u ON u.id = p.owner_id
        JOIN publication_revisions r ON r.publication_id = p.id
        WHERE p.slug = ? COLLATE NOCASE {status_clause} {owner_clause}
          AND r.revision = COALESCE(?, p.latest_revision)
        LIMIT 1
        """,
        values,
    ).fetchone()
    return _publication_dict(
        row,
        include_project=True,
        immutable_revision=revision is not None,
    )


def create_publication(owner_id: int, metadata: dict[str, Any], project: dict[str, Any], webmars_version: str) -> dict[str, Any]:
    connection = get_db()
    now = utc_now()
    connection.execute("BEGIN IMMEDIATE")
    cursor = connection.execute(
        """
        INSERT INTO publications
            (owner_id, slug, title, description, instructions, tags_json, language,
             difficulty, kind, license, status, latest_revision, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
        """,
        (
            owner_id, metadata["slug"], metadata["title"], metadata["description"],
            metadata["instructions"], json.dumps(metadata["tags"], ensure_ascii=False),
            metadata["language"], metadata["difficulty"], metadata["kind"],
            metadata["license"], metadata["status"], now, now,
        ),
    )
    publication_id = int(cursor.lastrowid)
    connection.execute(
        """
        INSERT INTO publication_revisions
            (publication_id, revision, project_json, metadata_json, webmars_version, created_at)
        VALUES (?, 1, ?, ?, ?, ?)
        """,
        (
            publication_id,
            json.dumps(project, ensure_ascii=False),
            json.dumps(_publication_metadata_snapshot(metadata), ensure_ascii=False),
            webmars_version,
            now,
        ),
    )
    connection.commit()
    return get_publication(metadata["slug"], include_archived_for_owner=owner_id) or {}


def create_publication_revision(owner_id: int, slug: str, project: dict[str, Any], webmars_version: str) -> tuple[str, dict[str, Any] | None]:
    connection = get_db()
    connection.execute("BEGIN IMMEDIATE")
    row = connection.execute(
        "SELECT * FROM publications WHERE slug = ? COLLATE NOCASE",
        (slug,),
    ).fetchone()
    if row is None:
        connection.rollback()
        return "missing", None
    if int(row["owner_id"]) != int(owner_id):
        connection.rollback()
        return "forbidden", None
    if str(row["status"]) not in {"published", "unlisted"}:
        connection.rollback()
        return "archived", None
    next_revision = int(row["latest_revision"] or 0) + 1
    now = utc_now()
    connection.execute(
        """
        INSERT INTO publication_revisions
            (publication_id, revision, project_json, metadata_json, webmars_version, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            row["id"],
            next_revision,
            json.dumps(project, ensure_ascii=False),
            json.dumps(_publication_metadata_snapshot(row), ensure_ascii=False),
            webmars_version,
            now,
        ),
    )
    connection.execute(
        "UPDATE publications SET latest_revision = ?, updated_at = ? WHERE id = ?",
        (next_revision, now, row["id"]),
    )
    connection.commit()
    return "created", get_publication(slug, next_revision, include_archived_for_owner=owner_id)


def update_publication_metadata(owner_id: int, slug: str, metadata: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    existing = get_db().execute(
        "SELECT id, owner_id FROM publications WHERE slug = ? COLLATE NOCASE",
        (slug,),
    ).fetchone()
    if existing is None:
        return "missing", None
    if int(existing["owner_id"]) != int(owner_id):
        return "forbidden", None
    get_db().execute(
        """
        UPDATE publications
        SET title = ?, description = ?, instructions = ?, tags_json = ?, language = ?,
            difficulty = ?, kind = ?, license = ?, status = ?, updated_at = ?
        WHERE id = ?
        """,
        (
            metadata["title"], metadata["description"], metadata["instructions"],
            json.dumps(metadata["tags"], ensure_ascii=False), metadata["language"],
            metadata["difficulty"], metadata["kind"], metadata["license"],
            metadata["status"], utc_now(), existing["id"],
        ),
    )
    get_db().commit()
    return "updated", get_publication(slug, include_archived_for_owner=owner_id)


def delete_project(user_id: int, project_id: int, *, expected_etag: str) -> tuple[str, dict[str, Any] | None]:
    existing = get_db().execute(
        "SELECT name, project_json FROM projects WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
        (project_id, user_id),
    ).fetchone()
    if existing is None:
        return "missing", None
    current_etag = project_etag(existing["name"], existing["project_json"])
    if expected_etag != "*" and expected_etag != current_etag:
        return "stale", get_project(user_id, project_id)
    if expected_etag == "*":
        cursor = get_db().execute(
            "DELETE FROM projects WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
            (project_id, user_id),
        )
    else:
        cursor = get_db().execute(
            """
            DELETE FROM projects
            WHERE id = ? AND user_id = ? AND deleted_at IS NULL AND name = ? AND project_json = ?
            """,
            (project_id, user_id, existing["name"], existing["project_json"]),
        )
    if cursor.rowcount != 1:
        get_db().rollback()
        return "stale", get_project(user_id, project_id)
    get_db().commit()
    return "deleted", None


def trash_project(user_id: int, project_id: int, *, expected_etag: str) -> tuple[str, dict[str, Any] | None]:
    existing = get_db().execute(
        "SELECT name, project_json FROM projects WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
        (project_id, user_id),
    ).fetchone()
    if existing is None:
        return "missing", None
    current_etag = project_etag(existing["name"], existing["project_json"])
    if expected_etag != "*" and expected_etag != current_etag:
        return "stale", get_project(user_id, project_id)
    cursor = get_db().execute(
        "UPDATE projects SET deleted_at = ?, updated_at = ? "
        "WHERE id = ? AND user_id = ? AND deleted_at IS NULL",
        (utc_now(), utc_now(), project_id, user_id),
    )
    if cursor.rowcount != 1:
        get_db().rollback()
        return "stale", get_project(user_id, project_id)
    get_db().commit()
    return "trashed", get_project(user_id, project_id, include_deleted=True)


def restore_project(user_id: int, project_id: int, *, expected_etag: str) -> tuple[str, dict[str, Any] | None]:
    existing = get_db().execute(
        "SELECT name, project_json FROM projects WHERE id = ? AND user_id = ? AND deleted_at IS NOT NULL",
        (project_id, user_id),
    ).fetchone()
    if existing is None:
        return "missing", None
    current_etag = project_etag(existing["name"], existing["project_json"])
    if expected_etag != "*" and expected_etag != current_etag:
        return "stale", get_project(user_id, project_id, include_deleted=True)
    cursor = get_db().execute(
        "UPDATE projects SET deleted_at = NULL, updated_at = ? "
        "WHERE id = ? AND user_id = ? AND deleted_at IS NOT NULL",
        (utc_now(), project_id, user_id),
    )
    if cursor.rowcount != 1:
        get_db().rollback()
        return "stale", get_project(user_id, project_id, include_deleted=True)
    get_db().commit()
    return "restored", get_project(user_id, project_id)


def purge_project(user_id: int, project_id: int, *, expected_etag: str) -> tuple[str, dict[str, Any] | None]:
    existing = get_db().execute(
        "SELECT name, project_json FROM projects WHERE id = ? AND user_id = ? AND deleted_at IS NOT NULL",
        (project_id, user_id),
    ).fetchone()
    if existing is None:
        return "missing", None
    current_etag = project_etag(existing["name"], existing["project_json"])
    if expected_etag != "*" and expected_etag != current_etag:
        return "stale", get_project(user_id, project_id, include_deleted=True)
    cursor = get_db().execute(
        "DELETE FROM projects WHERE id = ? AND user_id = ? AND deleted_at IS NOT NULL",
        (project_id, user_id),
    )
    if cursor.rowcount != 1:
        get_db().rollback()
        return "stale", get_project(user_id, project_id, include_deleted=True)
    get_db().commit()
    return "deleted", None


def _parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _format_attachment_summary(kind: str, raw_json: str | None) -> dict[str, Any] | None:
    if kind == "none" or not raw_json:
        return None
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    if kind == "private":
        return {
            "kind": "private",
            "name": str(data.get("name") or "project"),
            "description": str(data.get("description") or ""),
            "fileCount": int(data.get("fileCount") or 0),
            "sizeBytes": int(data.get("sizeBytes") or 0),
        }
    return data


def _message_dict(row: Any, *, include_private_project: bool = False) -> dict[str, Any]:
    kind = str(row["attachment_kind"] or "none")
    if include_private_project and kind == "private" and row["attachment_json"]:
        try:
            attachment = json.loads(row["attachment_json"])
        except json.JSONDecodeError:
            attachment = None
    else:
        attachment = _format_attachment_summary(kind, row["attachment_json"])
    return {
        "id": int(row["id"]),
        "senderId": int(row["sender_id"]),
        "recipientId": int(row["recipient_id"]),
        "body": str(row["body"] or ""),
        "encryptedBody": row["encrypted_body"] if "encrypted_body" in row.keys() else None,
        "pinLocked": bool(row["pin_locked"]) if "pin_locked" in row.keys() else False,
        "attachment": attachment,
        "expireAfterDays": row["expire_after_days"],
        "deleteAfterReadMinutes": row["delete_after_read_minutes"],
        "createdAt": row["created_at"],
        "readAt": row["read_at"],
        "expiresAt": row["expires_at"],
    }


def upsert_user_e2ee_key(user_id: int, public_key_jwk: str, fingerprint: str) -> dict[str, Any]:
    now_iso = utc_now()
    db = get_db()
    db.execute(
        """
        INSERT INTO user_e2ee_keys (user_id, public_key_jwk, fingerprint, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            public_key_jwk = excluded.public_key_jwk,
            fingerprint = excluded.fingerprint,
            updated_at = excluded.updated_at
        """,
        (int(user_id), public_key_jwk, fingerprint, now_iso),
    )
    db.commit()
    return {
        "userId": int(user_id),
        "publicKeyJwk": json.loads(public_key_jwk),
        "fingerprint": fingerprint,
        "updatedAt": now_iso,
    }


def get_user_e2ee_key(user_id: int) -> dict[str, Any] | None:
    row = get_db().execute(
        "SELECT user_id, public_key_jwk, fingerprint, updated_at FROM user_e2ee_keys WHERE user_id = ?",
        (int(user_id),),
    ).fetchone()
    if row is None:
        return None
    try:
        jwk = json.loads(row["public_key_jwk"])
    except json.JSONDecodeError:
        return None
    if not isinstance(jwk, dict):
        return None
    return {
        "userId": int(row["user_id"]),
        "publicKeyJwk": jwk,
        "fingerprint": str(row["fingerprint"]),
        "updatedAt": str(row["updated_at"]),
    }


def lookup_user_by_identifier(query: str) -> dict[str, Any] | None:
    cleaned = str(query or "").strip()
    if not cleaned:
        return None
    db = get_db()
    if cleaned.startswith("#") and cleaned[1:].isdigit():
        user_id = int(cleaned[1:])
        row = db.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
    elif cleaned.isdigit():
        user_id = int(cleaned)
        row = db.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
    else:
        username = cleaned[1:].strip() if cleaned.startswith("@") else cleaned
        row = db.execute(
            "SELECT id, username FROM users WHERE username = ? COLLATE NOCASE",
            (username,),
        ).fetchone()
    if row is None:
        return None
    return {"id": int(row["id"]), "username": str(row["username"])}


def purge_expired_messages() -> int:
    now = utc_now()
    db = get_db()
    cursor = db.execute(
        "DELETE FROM direct_messages WHERE expires_at IS NOT NULL AND expires_at <= ?",
        (now,),
    )
    if cursor.rowcount:
        db.commit()
    return int(cursor.rowcount or 0)


def record_and_check_message_rate_limit(user_id: int, max_per_hour: int) -> bool:
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    cutoff = (now_dt - timedelta(hours=1)).isoformat()
    db = get_db()
    db.execute("DELETE FROM message_attempts WHERE created_at < ?", (cutoff,))
    count = int(
        db.execute(
            "SELECT COUNT(*) FROM message_attempts WHERE user_id = ? AND created_at >= ?",
            (user_id, cutoff),
        ).fetchone()[0]
    )
    if count >= max_per_hour:
        db.commit()
        return False
    db.execute(
        "INSERT INTO message_attempts (user_id, created_at) VALUES (?, ?)",
        (user_id, now_dt.isoformat()),
    )
    db.commit()
    return True


def create_direct_message(
    *,
    sender_id: int,
    recipient_id: int,
    body: str,
    encrypted_body: str | None = None,
    pin_locked: bool = False,
    attachment_kind: str = "none",
    attachment_payload: dict[str, Any] | None = None,
    expire_after_days: int | None = None,
    delete_after_read_minutes: int | None = None,
) -> dict[str, Any]:
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now_dt.isoformat()
    expires_at = (
        (now_dt + timedelta(days=int(expire_after_days))).isoformat()
        if expire_after_days is not None
        else None
    )
    attachment_json = (
        json.dumps(attachment_payload, ensure_ascii=False, separators=(",", ":"))
        if attachment_payload is not None and attachment_kind != "none"
        else None
    )
    db = get_db()
    cursor = db.execute(
        """
        INSERT INTO direct_messages (
            sender_id, recipient_id, body, encrypted_body, pin_locked,
            attachment_kind, attachment_json, expire_after_days,
            delete_after_read_minutes, created_at, expires_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            sender_id,
            recipient_id,
            "" if encrypted_body else body,
            encrypted_body,
            1 if pin_locked else 0,
            attachment_kind,
            attachment_json,
            expire_after_days,
            delete_after_read_minutes,
            now_iso,
            expires_at,
        ),
    )
    db.commit()
    row = db.execute("SELECT * FROM direct_messages WHERE id = ?", (int(cursor.lastrowid),)).fetchone()
    return _message_dict(row)


def list_conversations_for_user(user_id: int) -> list[dict[str, Any]]:
    now = utc_now()
    rows = get_db().execute(
        """
        SELECT * FROM direct_messages
        WHERE (expires_at IS NULL OR expires_at > ?)
          AND (
              (sender_id = ? AND deleted_by_sender_at IS NULL)
              OR (recipient_id = ? AND deleted_by_recipient_at IS NULL)
          )
        ORDER BY created_at DESC, id DESC
        """,
        (now, user_id, user_id),
    ).fetchall()

    conversations: dict[int, dict[str, Any]] = {}
    for row in rows:
        peer_id = int(row["recipient_id"]) if int(row["sender_id"]) == int(user_id) else int(row["sender_id"])
        entry = conversations.get(peer_id)
        if entry is None:
            peer_row = get_db().execute("SELECT id, username FROM users WHERE id = ?", (peer_id,)).fetchone()
            if peer_row is None:
                continue
            entry = {
                "peer": {"id": int(peer_row["id"]), "username": str(peer_row["username"])},
                "unreadCount": 0,
                "lastMessage": _message_dict(row),
            }
            conversations[peer_id] = entry
        if int(row["recipient_id"]) == int(user_id) and row["read_at"] is None:
            entry["unreadCount"] += 1
    return list(conversations.values())


def list_conversation_messages(user_id: int, peer_id: int) -> tuple[list[dict[str, Any]], int]:
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    now_iso = now_dt.isoformat()
    db = get_db()

    unread_rows = db.execute(
        """
        SELECT id, delete_after_read_minutes, expires_at FROM direct_messages
        WHERE sender_id = ? AND recipient_id = ? AND read_at IS NULL
          AND deleted_by_recipient_at IS NULL
          AND (expires_at IS NULL OR expires_at > ?)
        """,
        (peer_id, user_id, now_iso),
    ).fetchall()

    marked_read = 0
    for urow in unread_rows:
        next_expires = urow["expires_at"]
        burn_minutes = urow["delete_after_read_minutes"]
        if burn_minutes is not None:
            burn_deadline = now_dt + timedelta(minutes=int(burn_minutes))
            existing_dt = _parse_iso_utc(next_expires)
            if existing_dt is None or burn_deadline < existing_dt:
                next_expires = burn_deadline.isoformat()
        db.execute(
            "UPDATE direct_messages SET read_at = ?, expires_at = ? WHERE id = ?",
            (now_iso, next_expires, int(urow["id"])),
        )
        marked_read += 1
    if marked_read:
        db.commit()

    rows = db.execute(
        """
        SELECT * FROM direct_messages
        WHERE (expires_at IS NULL OR expires_at > ?)
          AND (
              (sender_id = ? AND recipient_id = ? AND deleted_by_sender_at IS NULL)
              OR (sender_id = ? AND recipient_id = ? AND deleted_by_recipient_at IS NULL)
          )
        ORDER BY created_at ASC, id ASC
        """,
        (now_iso, user_id, peer_id, peer_id, user_id),
    ).fetchall()
    return [_message_dict(row) for row in rows], marked_read


def get_direct_message_attachment(user_id: int, message_id: int) -> dict[str, Any] | None:
    now_iso = utc_now()
    row = get_db().execute(
        """
        SELECT attachment_kind, attachment_json FROM direct_messages
        WHERE id = ?
          AND (expires_at IS NULL OR expires_at > ?)
          AND (
              (sender_id = ? AND deleted_by_sender_at IS NULL)
              OR (recipient_id = ? AND deleted_by_recipient_at IS NULL)
          )
        """,
        (message_id, now_iso, user_id, user_id),
    ).fetchone()
    if row is None or row["attachment_kind"] == "none" or not row["attachment_json"]:
        return None
    try:
        payload = json.loads(row["attachment_json"])
    except json.JSONDecodeError:
        return None
    return payload if isinstance(payload, dict) else None


def delete_direct_message(user_id: int, message_id: int, *, for_everyone: bool = False) -> str:
    db = get_db()
    row = db.execute("SELECT * FROM direct_messages WHERE id = ?", (message_id,)).fetchone()
    if row is None:
        return "missing"
    is_sender = int(row["sender_id"]) == int(user_id)
    is_recipient = int(row["recipient_id"]) == int(user_id)
    if not is_sender and not is_recipient:
        return "missing"
    if for_everyone:
        if not is_sender:
            return "forbidden"
        db.execute("DELETE FROM direct_messages WHERE id = ?", (message_id,))
        db.commit()
        return "everyone"
    now_iso = utc_now()
    if is_sender:
        db.execute(
            "UPDATE direct_messages SET deleted_by_sender_at = ? WHERE id = ?",
            (now_iso, message_id),
        )
    if is_recipient:
        db.execute(
            "UPDATE direct_messages SET deleted_by_recipient_at = ? WHERE id = ?",
            (now_iso, message_id),
        )
    db.execute(
        "DELETE FROM direct_messages WHERE id = ? "
        "AND deleted_by_sender_at IS NOT NULL AND deleted_by_recipient_at IS NOT NULL",
        (message_id,),
    )
    db.commit()
    return "me"
