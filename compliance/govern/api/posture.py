"""Security posture (findings-centric view) and the notification / SLA settings."""
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from sqlalchemy.orm import Session

from govern.catalog.loader import posture as posture_catalog
from govern.checks.base import load_all as load_checks
from govern.db import get_db
from govern.engine.metrics import check_findings, posture_summary, sla_metrics
from govern.engine.triage import TriageError, settings as triage_settings, validate as validate_triage
from govern.models import User
from govern.rules.base import load_all as load_rules
from govern.catalog.loader import REPORTS
from govern.notify import NotifyError, SECRET_KEY, report_options, send_report, validate_webhook, webhooks_set
from govern.security.auth import audit, require_role
from govern.settings_store import get as get_setting, put as put_setting, put_secret

router = APIRouter()


@router.get("/posture")
def posture(days: int = 7, _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)) -> dict:
    return posture_summary(db, days=max(1, min(days, 90)))


@router.get("/posture/checks/{check_id}/findings")
def findings(check_id: str, resolved: bool = False, overdue: bool = False, offset: int = 0, limit: int = 200,
             _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)) -> dict:
    if check_id not in load_checks():
        raise HTTPException(404, "No such check")
    return check_findings(db, check_id, include_resolved=resolved, overdue_only=overdue,
                          offset=max(offset, 0), limit=max(1, min(limit, 1000)))


@router.get("/posture/sla")
def sla(days: int = 90, _: User = Depends(require_role("viewer")), db: Session = Depends(get_db)) -> dict:
    return sla_metrics(db, days=max(7, min(days, 365)))


# ─── settings ─────────────────────────────────────────────────────────────────

class NotifyBody(BaseModel):
    enabled: bool | None = None
    weekday: int | None = None
    hour: int | None = None
    timezone: str | None = None
    base_url: str | None = None
    realtime_critical: bool | None = None
    reports: dict[str, dict] | None = None  # report -> {enabled, lang}
    teams_webhook: str | None = None  # empty or omitted keeps the stored one
    webhooks: dict[str, str] | None = None  # report -> its own webhook; empty keeps the stored one


def _notify_out(db: Session) -> dict:
    settings = get_setting(db, "report")
    hooks = webhooks_set(db)
    return {**settings, "reports": {r: report_options(settings, r) for r in REPORTS},
            "webhook_set": hooks["default"], "webhooks_set": {r: hooks[r] for r in REPORTS},
            "state": get_setting(db, "report_state")}


@router.get("/settings/notify")
def get_notify(_: User = Depends(require_role("admin")), db: Session = Depends(get_db)) -> dict:
    return _notify_out(db)


@router.put("/settings/notify")
def put_notify(body: NotifyBody, request: Request, user: User = Depends(require_role("admin")),
               db: Session = Depends(get_db)) -> dict:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
    changes = body.model_dump(exclude_none=True, exclude={"teams_webhook", "webhooks"})
    if "reports" in changes:
        if set(changes["reports"]) - set(REPORTS):
            raise HTTPException(422, f"reports are {', '.join(REPORTS)}")
        current = get_setting(db, "report")
        changes["reports"] = {r: {**report_options(current, r),
                                  **{k: v for k, v in changes["reports"].get(r, {}).items() if k in ("enabled", "lang")}}
                              for r in REPORTS}
        if any(o["lang"] not in ("zh", "en") or not isinstance(o["enabled"], bool) for o in changes["reports"].values()):
            raise HTTPException(422, "Each report needs enabled true/false and lang zh or en")
    if "weekday" in changes and not 1 <= changes["weekday"] <= 7:
        raise HTTPException(422, "weekday is 1 (Monday) to 7 (Sunday)")
    if "hour" in changes and not 0 <= changes["hour"] <= 23:
        raise HTTPException(422, "hour is 0 to 23")
    if "timezone" in changes:
        try:
            ZoneInfo(changes["timezone"])
        except (ZoneInfoNotFoundError, ValueError):
            raise HTTPException(422, "Unknown time zone")
    if changes.get("base_url") and not changes["base_url"].startswith(("http://", "https://")):
        raise HTTPException(422, "base_url must start with http:// or https://")
    new_hooks = {"teams_webhook": body.teams_webhook or ""}
    for r, url in (body.webhooks or {}).items():
        if r not in REPORTS:
            raise HTTPException(422, f"Unknown report {r}")
        new_hooks[f"teams_webhook_{r}"] = url
    new_hooks = {k: v for k, v in new_hooks.items() if v}
    for url in new_hooks.values():
        try:
            validate_webhook(url)
        except ValueError as e:
            raise HTTPException(422, str(e))
    if new_hooks:
        put_secret(db, SECRET_KEY, new_hooks)
    put_setting(db, "report", changes)
    audit(db, request, user, "settings.notify", "settings", "notify", fields=sorted(changes),
          webhooks_changed=sorted(new_hooks))
    db.commit()
    return _notify_out(db)


@router.post("/settings/notify/test")
async def test_notify(request: Request, report: str = "gitlab", user: User = Depends(require_role("admin")),
                      db: Session = Depends(get_db)) -> dict:
    if report not in REPORTS:
        raise HTTPException(404, "No such report")
    try:
        await run_in_threadpool(send_report, db, report)
        ok, message = True, "Sent"
    except ValueError as e:
        raise HTTPException(409, str(e))
    except NotifyError as e:
        ok, message = False, str(e)
    audit(db, request, user, "settings.notify_test", "settings", "notify", report=report, ok=ok)
    db.commit()
    return {"ok": ok, "message": message}


class SlaBody(BaseModel):
    exploited: int
    critical: int
    high: int
    medium: int
    low: int


@router.get("/settings/sla")
def get_sla(_: User = Depends(require_role("viewer")), db: Session = Depends(get_db)) -> dict:
    return get_setting(db, "sla")


@router.put("/settings/sla")
def put_sla(body: SlaBody, request: Request, user: User = Depends(require_role("admin")),
            db: Session = Depends(get_db)) -> dict:
    values = body.model_dump()
    if any(not 1 <= v <= 365 for v in values.values()):
        raise HTTPException(422, "Each SLA is 1 to 365 days")
    put_setting(db, "sla", values)
    audit(db, request, user, "settings.sla", "settings", "sla", **values)
    db.commit()
    return get_setting(db, "sla")


class TriageBody(BaseModel):
    people: list[dict]
    items: dict[str, dict]


def _triage_out(db: Session) -> dict:
    checks, rules = load_checks(), load_rules()
    # Alert rules have no fixed severity: each alert carries its own.
    catalog = [{"code": it.code, "domain": d.name, "title": (checks[it.check] if it.check else rules[it.rule]).title,
                "severity": checks[it.check].severity if it.check else None, "owner": it.owner}
               for d in posture_catalog() for it in d.items]
    return {**triage_settings(db), "catalog": catalog}


@router.get("/settings/triage")
def get_triage(_: User = Depends(require_role("viewer")), db: Session = Depends(get_db)) -> dict:
    return _triage_out(db)


@router.put("/settings/triage")
def put_triage(body: TriageBody, request: Request, user: User = Depends(require_role("admin")),
               db: Session = Depends(get_db)) -> dict:
    try:
        value = validate_triage(body.people, body.items)
    except TriageError as e:
        raise HTTPException(422, str(e))
    put_setting(db, "triage", value)
    audit(db, request, user, "settings.triage", "settings", "triage",
          people=[p["id"] for p in value["people"]], overrides=sorted(value["items"]))
    db.commit()
    return _triage_out(db)
