from __future__ import annotations

import json
import re
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from models import (
    create_direct_message,
    delete_direct_message,
    get_direct_message_attachment,
    get_user_e2ee_key,
    list_conversation_messages,
    list_conversations_for_user,
    lookup_user_by_identifier,
    purge_expired_messages,
    record_and_check_message_rate_limit,
    upsert_user_e2ee_key,
    utc_now,
)
from utils import current_user_id, json_error, login_required, valid_sqlite_id

bp = Blueprint("messages", __name__)

_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
_EXAMPLE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def _parse_optional_bounded_int(
    value: Any, *, field: str, minimum: int, maximum: int
) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer between {minimum} and {maximum}.")
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"{field} must be an integer between {minimum} and {maximum}."
        ) from exc
    if parsed < minimum or parsed > maximum:
        raise ValueError(f"{field} must be between {minimum} and {maximum}.")
    return parsed


def _normalize_attachment(raw: Any) -> tuple[str, dict[str, Any] | None]:
    if raw is None:
        return "none", None
    if not isinstance(raw, dict):
        raise ValueError("Attachment must be a JSON object.")

    kind = str(raw.get("kind") or "").strip().lower()
    if kind == "public":
        slug = str(raw.get("slug") or "").strip().lower()
        if not slug or len(slug) > 64 or not _SLUG_RE.match(slug):
            raise ValueError("Invalid public project slug.")
        raw_rev = raw.get("revision")
        revision = None
        if raw_rev is not None and raw_rev != "":
            revision = _parse_optional_bounded_int(
                raw_rev, field="revision", minimum=1, maximum=(1 << 31) - 1
            )
        title = str(raw.get("title") or slug).strip()[:120]
        return "public", {
            "kind": "public",
            "slug": slug,
            "revision": revision,
            "title": title,
        }

    if kind == "example":
        example_id = str(raw.get("exampleId") or "").strip().lower()
        if not example_id or not _EXAMPLE_ID_RE.match(example_id):
            raise ValueError("Invalid built-in example ID.")
        title = str(raw.get("title") or example_id).strip()[:120]
        return "example", {
            "kind": "example",
            "exampleId": example_id,
            "title": title,
        }

    if kind == "private":
        project = raw.get("project")
        if not isinstance(project, dict):
            raise ValueError("Private project attachment must include a project object.")
        files = project.get("files")
        max_files = max(1, int(current_app.config["MESSAGE_PRIVATE_MAX_FILES"]))
        if isinstance(files, list):
            file_count = len(files)
        elif isinstance(files, dict):
            file_count = len(files)
        else:
            file_count = 0
        if file_count < 1 or file_count > max_files:
            raise ValueError(
                f"Private project attachment must contain between 1 and {max_files} files."
            )
        encoded = json.dumps(project, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        max_bytes = max(1, int(current_app.config["MESSAGE_PRIVATE_MAX_BYTES"]))
        if len(encoded) > max_bytes:
            raise ValueError("Private project attachment exceeds the maximum allowed size.")
        name = str(raw.get("name") or project.get("name") or "project").strip()[:120] or "project"
        description = str(raw.get("description") or project.get("description") or "").strip()[:500]
        return "private", {
            "kind": "private",
            "name": name,
            "description": description,
            "fileCount": file_count,
            "sizeBytes": len(encoded),
            "project": project,
        }

    raise ValueError("Unsupported attachment kind.")


@bp.put("/api/messages/keys/me")
@login_required
def publish_my_key() -> tuple[object, int]:
    user_id = current_user_id() or 0
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("A JSON object is required.", 400)
    jwk = data.get("publicKeyJwk")
    if not isinstance(jwk, dict):
        return json_error("A valid public JWK is required.", 400)
    if "d" in jwk:
        return json_error("Private keys must never be uploaded.", 400)
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        return json_error("Only ECDH P-256 public keys are supported.", 400)
    x_val = jwk.get("x")
    y_val = jwk.get("y")
    if not isinstance(x_val, str) or not isinstance(y_val, str) or not x_val or not y_val:
        return json_error("Invalid EC public key coordinates.", 400)
    clean_jwk = {"kty": "EC", "crv": "P-256", "x": x_val, "y": y_val, "ext": True}
    serialized = json.dumps(clean_jwk, sort_keys=True, separators=(",", ":"))
    if len(serialized) > 1024:
        return json_error("Public key is too large.", 400)
    fingerprint = str(data.get("fingerprint") or "").strip()[:80]
    if not fingerprint:
        return json_error("Key fingerprint is required.", 400)
    record = upsert_user_e2ee_key(user_id, serialized, fingerprint)
    return jsonify({"key": record}), 200


@bp.get("/api/messages/keys/<int:target_user_id>")
@login_required
def read_user_key(target_user_id: int) -> tuple[object, int]:
    if not valid_sqlite_id(target_user_id):
        return json_error("Key not found.", 404)
    record = get_user_e2ee_key(target_user_id)
    if record is None:
        return json_error("Key not found.", 404)
    return jsonify({"key": record}), 200


@bp.get("/api/messages/users/lookup")
@login_required
def lookup_recipient() -> tuple[object, int]:
    query = str(request.args.get("q") or "").strip()
    if not query or len(query) > 66 or _CONTROL_CHARS_RE.search(query):
        return json_error("Enter a valid user ID or unique username.", 400)
    user = lookup_user_by_identifier(query)
    if user is None:
        return json_error("User not found.", 404)
    return jsonify({"user": user}), 200


@bp.get("/api/messages/conversations")
@login_required
def list_conversations() -> tuple[object, int]:
    user_id = current_user_id() or 0
    purge_expired_messages()
    conversations = list_conversations_for_user(user_id)
    return jsonify({"conversations": conversations, "serverTime": utc_now()}), 200


@bp.get("/api/messages/conversations/<int:peer_id>")
@login_required
def read_conversation(peer_id: int) -> tuple[object, int]:
    user_id = current_user_id() or 0
    if not valid_sqlite_id(peer_id):
        return json_error("User not found.", 404)
    purge_expired_messages()
    peer = lookup_user_by_identifier(str(peer_id))
    if peer is None:
        return json_error("User not found.", 404)
    messages, marked_read = list_conversation_messages(user_id, int(peer["id"]))
    return jsonify({
        "peer": peer,
        "messages": messages,
        "markedReadCount": marked_read,
        "serverTime": utc_now(),
    }), 200


@bp.get("/api/messages/<int:message_id>/attachment")
@login_required
def read_attachment(message_id: int) -> tuple[object, int]:
    user_id = current_user_id() or 0
    if not valid_sqlite_id(message_id):
        return json_error("Message not found.", 404)
    purge_expired_messages()
    attachment = get_direct_message_attachment(user_id, message_id)
    if attachment is None:
        return json_error("Message not found.", 404)
    return jsonify({"attachment": attachment}), 200


@bp.post("/api/messages")
@login_required
def send_message() -> tuple[object, int]:
    sender_id = current_user_id() or 0
    purge_expired_messages()
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("A JSON object is required.", 400)

    recipient = None
    if data.get("recipientId") is not None and data.get("recipientId") != "":
        try:
            recipient_id = _parse_optional_bounded_int(
                data.get("recipientId"),
                field="recipientId",
                minimum=1,
                maximum=(1 << 63) - 1,
            )
        except ValueError as exc:
            return json_error(str(exc), 400)
        if recipient_id is not None:
            recipient = lookup_user_by_identifier(str(recipient_id))
    elif isinstance(data.get("recipientUsername"), str):
        recipient_name = data["recipientUsername"].strip()
        if recipient_name and not _CONTROL_CHARS_RE.search(recipient_name):
            recipient = lookup_user_by_identifier(recipient_name)
    else:
        return json_error("A recipient user ID or unique username is required.", 400)

    if recipient is None:
        return json_error("User not found.", 404)
    if int(recipient["id"]) == int(sender_id):
        return json_error("You cannot send a message to yourself.", 400)

    raw_body = data.get("body", "")
    if raw_body is None:
        raw_body = ""
    if not isinstance(raw_body, str):
        return json_error("Message body must be plain text.", 400)
    body = raw_body.replace("\r\n", "\n").replace("\r", "\n")
    max_body = max(1, int(current_app.config["MESSAGE_MAX_BODY_LENGTH"]))
    if len(body) > max_body:
        return json_error(f"Messages can contain at most {max_body} characters.", 400)
    body = body.strip()

    try:
        attachment_kind, attachment_payload = _normalize_attachment(data.get("attachment"))
        expire_after_days = _parse_optional_bounded_int(
            data.get("expireAfterDays"),
            field="expireAfterDays",
            minimum=max(1, int(current_app.config["MESSAGE_MIN_EXPIRE_DAYS"])),
            maximum=max(1, int(current_app.config["MESSAGE_MAX_EXPIRE_DAYS"])),
        )
        delete_after_read_minutes = _parse_optional_bounded_int(
            data.get("deleteAfterReadMinutes"),
            field="deleteAfterReadMinutes",
            minimum=max(1, int(current_app.config["MESSAGE_MIN_READ_DELETE_MINUTES"])),
            maximum=max(1, int(current_app.config["MESSAGE_MAX_READ_DELETE_MINUTES"])),
        )
    except ValueError as exc:
        return json_error(str(exc), 400)

    raw_encrypted = data.get("encryptedBody")
    encrypted_body = None
    if raw_encrypted is not None:
        if isinstance(raw_encrypted, dict):
            encrypted_body = json.dumps(raw_encrypted, ensure_ascii=False, separators=(",", ":"))
        elif isinstance(raw_encrypted, str) and raw_encrypted.strip():
            encrypted_body = raw_encrypted.strip()
        else:
            return json_error("Invalid encrypted message payload.", 400)
        if len(encrypted_body.encode("utf-8")) > 1536 * 1024:
            return json_error("Encrypted message exceeds size limit.", 400)
    pin_locked = bool(data.get("pinLocked"))

    if not body and not encrypted_body and attachment_kind == "none":
        return json_error("Write a message or attach a project before sending.", 400)

    max_per_hour = max(1, int(current_app.config["MESSAGE_MAX_PER_HOUR"]))
    if not record_and_check_message_rate_limit(sender_id, max_per_hour):
        return json_error("Too many messages sent recently. Please wait and try again.", 429)

    message = create_direct_message(
        sender_id=sender_id,
        recipient_id=int(recipient["id"]),
        body="" if encrypted_body else body,
        encrypted_body=encrypted_body,
        pin_locked=pin_locked,
        attachment_kind=attachment_kind,
        attachment_payload=attachment_payload,
        expire_after_days=expire_after_days,
        delete_after_read_minutes=delete_after_read_minutes,
    )
    return jsonify({"message": message, "recipient": recipient}), 201


@bp.delete("/api/messages/<int:message_id>")
@login_required
def remove_message(message_id: int) -> tuple[object, int]:
    user_id = current_user_id() or 0
    if not valid_sqlite_id(message_id):
        return json_error("Message not found.", 404)
    for_everyone = request.args.get("forEveryone", "").strip().lower() in {"1", "true", "yes"}
    outcome = delete_direct_message(user_id, message_id, for_everyone=for_everyone)
    if outcome == "missing":
        return json_error("Message not found.", 404)
    if outcome == "forbidden":
        return json_error("Only the sender can delete a message for everyone.", 403)
    return jsonify({"ok": True, "deleted": outcome}), 200
