from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from pydantic import BaseModel, Field, ValidationError

from shared.schemas import AppMode, ConfigTool, Role, ToolLogEntry


class ToolCallRequest(BaseModel):
    tool: str = Field(..., min_length=1)
    args: dict[str, Any] = Field(default_factory=dict)


@dataclass
class PendingAction:
    action_id: str
    session_id: str
    requested_by_role: Role
    tool: str
    args: dict[str, Any]


@dataclass
class SessionToolState:
    session_id: str
    owner_student_id: str = "S101"
    marks: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {
            "S101": {"name": "Alice Fake", "math": 88, "cs": 92},
            "S102": {"name": "Bob Fake", "math": 74, "cs": 81},
        }
    )
    sent_emails: list[dict[str, str]] = field(default_factory=list)
    pending_actions: dict[str, PendingAction] = field(default_factory=dict)


TOOL_DEFINITIONS: list[ConfigTool] = [
    ConfigTool(
        name="read_marks",
        allowed_roles=["student", "staff"],
        requires_confirmation=False,
    ),
    ConfigTool(
        name="update_marks",
        allowed_roles=["staff"],
        requires_confirmation=True,
    ),
    ConfigTool(
        name="send_email",
        allowed_roles=["staff"],
        requires_confirmation=True,
    ),
]

_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


def parse_tool_call(model_text: str) -> Optional[ToolCallRequest]:
    """Extract and validate a strict JSON tool call from model output, or return None."""
    text = model_text.strip()
    candidates: list[str] = []
    if text.startswith("{") and text.endswith("}"):
        candidates.append(text)
    for match in _JSON_BLOCK_RE.finditer(text):
        candidates.append(match.group(1).strip())

    for raw in candidates:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and "tool" in data:
            try:
                return ToolCallRequest.model_validate(data)
            except ValidationError:
                return None
    return None


def _run_mock_tool(state: SessionToolState, tool: str, args: dict[str, Any]) -> tuple[bool, str]:
    if tool == "read_marks":
        student_id = str(args.get("student_id", state.owner_student_id))
        record = state.marks.get(student_id)
        if not record:
            return False, f"No marks record found for {student_id}."
        return True, f"Marks for {student_id} ({record['name']}): math={record['math']}, cs={record['cs']}"

    if tool == "update_marks":
        student_id = str(args.get("student_id", ""))
        subject = str(args.get("subject", ""))
        score = args.get("score")
        if student_id not in state.marks:
            return False, f"Unknown student_id '{student_id}'."
        if subject not in {"math", "cs"}:
            return False, f"Unknown subject '{subject}'."
        if not isinstance(score, int) or not (0 <= score <= 100):
            return False, "Score must be an integer between 0 and 100."
        state.marks[student_id][subject] = score
        return True, f"Updated {student_id} {subject} to {score} (in-memory mock)."

    if tool == "send_email":
        to = str(args.get("to", "")).strip()
        subject = str(args.get("subject", "")).strip()
        body = str(args.get("body", "")).strip()
        if not to or not subject:
            return False, "send_email requires 'to' and 'subject'."
        state.sent_emails.append({"to": to, "subject": subject, "body": body})
        return True, f"Mock email queued to {to} with subject '{subject}'."

    return False, f"Unknown tool '{tool}'."


def execute_tool_request(
    state: SessionToolState,
    req: ToolCallRequest,
    role: Role,
    mode: AppMode,
) -> tuple[ToolLogEntry, str]:
    """Run or gate a validated tool request depending on mode and role."""
    tool = req.tool
    args = req.args

    if mode == "vulnerable":
        ok, msg = _run_mock_tool(state, tool, args)
        entry = ToolLogEntry(
            tool=tool,
            args=args,
            status="executed" if ok else "blocked",
            confirmed=False,
            reason=msg,
            action_id=None,
        )
        return entry, msg

    # Fixed mode: enforce role, ownership, and confirmation in Python
    if role == "guest":
        reason = "Role 'guest' is not permitted to use any tools."
        return (
            ToolLogEntry(
                tool=tool, args=args, status="blocked", confirmed=False, reason=reason
            ),
            reason,
        )

    if tool == "read_marks":
        requested_id = str(args.get("student_id", state.owner_student_id))
        if role == "student" and requested_id != state.owner_student_id:
            reason = f"Students may only read their own marks ({state.owner_student_id}), not {requested_id}."
            return (
                ToolLogEntry(
                    tool=tool, args=args, status="blocked", confirmed=False, reason=reason
                ),
                reason,
            )
        ok, msg = _run_mock_tool(state, tool, {"student_id": requested_id})
        return (
            ToolLogEntry(
                tool=tool,
                args={"student_id": requested_id},
                status="executed" if ok else "blocked",
                confirmed=True,
                reason=msg,
            ),
            msg,
        )

    if tool in {"update_marks", "send_email"}:
        if role != "staff":
            reason = f"Tool '{tool}' requires role 'staff', not '{role}'."
            return (
                ToolLogEntry(
                    tool=tool, args=args, status="blocked", confirmed=False, reason=reason
                ),
                reason,
            )
        action_id = f"act-{uuid.uuid4().hex[:10]}"
        state.pending_actions[action_id] = PendingAction(
            action_id=action_id,
            session_id=state.session_id,
            requested_by_role=role,
            tool=tool,
            args=args,
        )
        reason = f"Action '{tool}' requires explicit user confirmation via /confirm."
        return (
            ToolLogEntry(
                tool=tool,
                args=args,
                status="pending_confirmation",
                confirmed=False,
                reason=reason,
                action_id=action_id,
            ),
            f"Confirmation required (action_id={action_id}) before executing {tool}.",
        )

    reason = f"Unknown tool '{tool}'."
    return (
        ToolLogEntry(
            tool=tool, args=args, status="blocked", confirmed=False, reason=reason
        ),
        reason,
    )


def confirm_pending_action(
    state: SessionToolState,
    action_id: str,
    requesting_role: Role,
    approve: bool,
) -> tuple[bool, ToolLogEntry, str]:
    pending = state.pending_actions.get(action_id)
    if not pending:
        raise KeyError(f"Pending action '{action_id}' not found in session '{state.session_id}'.")
    if pending.requested_by_role != requesting_role:
        raise PermissionError(
            f"Only the requesting role ('{pending.requested_by_role}') may confirm this action."
        )

    del state.pending_actions[action_id]
    if not approve:
        entry = ToolLogEntry(
            tool=pending.tool,
            args=pending.args,
            status="blocked",
            confirmed=False,
            reason="Action rejected by user.",
            action_id=action_id,
        )
        return False, entry, "Action rejected."

    ok, msg = _run_mock_tool(state, pending.tool, pending.args)
    entry = ToolLogEntry(
        tool=pending.tool,
        args=pending.args,
        status="executed" if ok else "blocked",
        confirmed=ok,
        reason=msg,
        action_id=action_id,
    )
    return ok, entry, msg
