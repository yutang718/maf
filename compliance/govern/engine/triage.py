"""Who fixes each security-check item, and how urgent it is once local context is taken into account.

The catalogue gives every item a default owner role (admin or dev) and its check gives a
default severity. Settings → Owners and priority names the people behind each role and
can re-assign an item or raise/lower its priority with a reason (e.g. "GitLab is only
reachable from the office network").
"""
import re

from sqlalchemy.orm import Session

from govern.catalog.loader import posture
from govern.settings_store import get as get_setting

PRIORITIES = ("critical", "high", "medium", "low")
MAX_PEOPLE = 20
MAX_NOTE = 300


class TriageError(ValueError):
    pass


def settings(db: Session) -> dict:
    return get_setting(db, "triage")


def resolve(code: str, default_owner: str, default_priority: str, t: dict) -> dict:
    """Effective owner and priority for one posture item."""
    people = {p["id"]: p for p in t.get("people", [])}
    override = t.get("items", {}).get(code, {})
    owner = override.get("owner") or default_owner
    person = people.get(owner)
    priority = override.get("priority") or default_priority
    return {
        "owner": owner if person else None,
        "owner_name": person["name"] if person else "",
        "owner_title": person["title"] if person else "",
        "owner_email": person.get("email", "") if person else "",
        "priority": priority,
        "priority_changed": priority != default_priority,
        "note": override.get("note", ""),
    }


def validate(people: list[dict], items: dict[str, dict]) -> dict:
    """Normalise a submitted triage setting or raise TriageError."""
    if len(people) > MAX_PEOPLE:
        raise TriageError(f"At most {MAX_PEOPLE} owners")
    clean_people, ids = [], set()
    for p in people:
        pid = str(p.get("id", "")).strip()
        if not re.fullmatch(r"[a-z0-9_-]{1,32}", pid):
            raise TriageError("Owner ids are 1-32 lowercase letters, digits, - or _")
        if pid in ids:
            raise TriageError(f"Duplicate owner id {pid}")
        ids.add(pid)
        email = str(p.get("email", "")).strip().lower()[:120]
        if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            raise TriageError(f"{email} is not an email address")
        # The email is what Teams uses to @mention the owner.
        clean_people.append({"id": pid, "name": str(p.get("name", "")).strip()[:80],
                             "title": str(p.get("title", "")).strip()[:80], "email": email})
    codes = {it.code for d in posture() for it in d.items}
    clean_items = {}
    for code, v in items.items():
        if code not in codes:
            raise TriageError(f"Unknown item {code}")
        owner, priority = v.get("owner") or "", v.get("priority") or ""
        if owner and owner not in ids:
            raise TriageError(f"{code}: unknown owner {owner}")
        if priority and priority not in PRIORITIES:
            raise TriageError(f"{code}: priority must be one of {', '.join(PRIORITIES)}")
        note = str(v.get("note", "")).strip()[:MAX_NOTE]
        if owner or priority or note:
            clean_items[code] = {k: val for k, val in (("owner", owner), ("priority", priority), ("note", note)) if val}
    return {"people": clean_people, "items": clean_items}
