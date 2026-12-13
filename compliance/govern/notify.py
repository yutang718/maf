"""Teams: the weekly security-check reports and, optionally, each new critical alert as it's raised.

There is one weekly card per report (GitLab, Microsoft 365, Purview), each in its own
language and optionally to its own channel. Posts an Adaptive Card to a Teams Workflows
webhook ("Post to a channel when a webhook request is received"). Office 365 connector
webhooks are retired.
"""
import json
import re
from collections import Counter
from datetime import datetime, time, timedelta
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from govern.catalog.loader import REPORTS, posture
from govern.engine.metrics import posture_summary, sla_metrics
from govern.engine.triage import resolve as resolve_triage, settings as triage_settings
from govern.log import get_logger
from govern.models import Alert, Connector, Finding
from govern.settings_store import get as get_setting, get_secret, put as put_setting
from govern.timeutil import iso, utcnow

logger = get_logger(__name__)
SECRET_KEY = "notify"
PRIORITY_ORDER = {p: i for i, p in enumerate(("critical", "high", "medium", "low"))}
# Teams rejects cards over ~28 KB.
MAX_CARD_BYTES = 24_000

TEXT = {
    "zh": {
        "title.gitlab": "GitLab 安全检查周报", "title.m365": "Microsoft 365 安全检查周报",
        "title.purview": "Purview 数据保护周报",
        "priority": {"critical": "严重", "high": "高", "medium": "中", "low": "低"},
        "failing": "未通过检查项", "by_priority": "按优先级", "open_findings": "未关闭问题", "past_sla": "已超时",
        "new": "本周新增", "fixed": "本周修复",
        "group": "{n} 项待处理", "group_overdue": "，超时 {n}", "no_name": "（未填写姓名）", "unassigned": "未指定责任人",
        "open": "未关闭 {n}", "overdue": "超时 {n}", "failed": "未通过", "mix": "（{mix}）",
        "changed": "已从{a}调为{b}", "colon": "：",
        "open_btn": "打开安全检查",
        "sla": "漏洞修复时限", "sla_row": "{d} 天 · 未修复 {o} · 超时 {x}", "sla_done": " · 达标率 {p}% · MTTR {m} 天",
        "sla_label": {"exploited": "已被利用/KEV", "critical": "严重", "high": "高危", "medium": "中危", "low": "低危"},
        "owners": "责任人一览", "show": "显示明细", "shown": "仅列出前 {n} 项，共 {total} 项。",
        "grouped": "按分组统计：", "groups_more": " 等另 {n} 组", "part": "（第 {n}/{total} 部分）",
        "all_clear": "✅ 本周所有检查项均已通过。",
        "alert": "🔴 {sev}风险告警", "account": "账号", "source": "数据源", "when": "时间", "owner": "责任人",
        "triage": "处理告警",
    },
    "en": {
        "title.gitlab": "GitLab weekly security check", "title.m365": "Microsoft 365 weekly security check",
        "title.purview": "Purview weekly data protection check",
        "priority": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"},
        "failing": "Failing checks", "by_priority": "By priority", "open_findings": "Open findings",
        "past_sla": "Past SLA", "new": "New this week", "fixed": "Fixed this week",
        "group": "{n} to fix", "group_overdue": ", {n} past SLA", "no_name": "(name not set)",
        "unassigned": "Unassigned",
        "open": "{n} open", "overdue": "{n} past SLA", "failed": "Failing", "mix": " ({mix})",
        "changed": "Changed from {a} to {b}", "colon": ": ",
        "open_btn": "Open security checks",
        "sla": "Vulnerability remediation SLA", "sla_row": "{d} days · {o} open · {x} past SLA",
        "sla_done": " · {p}% within SLA · MTTR {m} days",
        "sla_label": {"exploited": "Exploited/KEV", "critical": "Critical", "high": "High", "medium": "Medium",
                      "low": "Low"},
        "owners": "Owners", "show": "Show details", "shown": "Showing the first {n} of {total}.",
        "grouped": "By group: ", "groups_more": " and {n} more groups", "part": " (part {n} of {total})",
        "all_clear": "✅ Every check passed this week.",
        "alert": "🔴 {sev} alert", "account": "Account", "source": "Source", "when": "When", "owner": "Owner",
        "triage": "Triage",
    },
}


class NotifyError(RuntimeError):
    pass


def webhook(db: Session, report: str | None = None) -> str:
    """The report's own webhook if it has one, else the default."""
    secrets = get_secret(db, SECRET_KEY)
    return (secrets.get(f"teams_webhook_{report}") if report else "") or secrets.get("teams_webhook", "")


def webhooks_set(db: Session) -> dict[str, bool]:
    secrets = get_secret(db, SECRET_KEY)
    return {"default": bool(secrets.get("teams_webhook")),
            **{r: bool(secrets.get(f"teams_webhook_{r}")) for r in REPORTS}}


def report_options(settings: dict, report: str) -> dict:
    return {"enabled": True, "lang": "zh", **(settings.get("reports") or {}).get(report, {})}


def validate_webhook(url: str) -> None:
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("The Teams webhook must be an https:// URL")


def post(url: str, card: dict, transport: httpx.BaseTransport | None = None) -> None:
    payload = {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}
    with httpx.Client(timeout=20, transport=transport) as client:
        resp = client.post(url, json=payload)
    if resp.status_code >= 300:
        raise NotifyError(f"Teams webhook answered HTTP {resp.status_code}: {resp.text[:200]}")


def _text(text: str, **kw) -> dict:
    return {"type": "TextBlock", "text": text, "wrap": True, **kw}


def _facts(pairs: list[tuple[str, str]]) -> dict:
    return {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in pairs]}


def _mention(name: str, email: str, entities: list[dict]) -> str:
    """Text that @mentions a person in Teams (by email), or just the name without one."""
    if not (name and email):
        return name
    entities.append({"type": "mention", "text": f"<at>{name}</at>", "mentioned": {"id": email, "name": name}})
    return f"<at>{name}</at>"


def _card(body: list[dict], base_url: str, title: str, path: str, entities: list[dict] | None = None) -> dict:
    card = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "version": "1.4", "msteams": {"width": "Full", **({"entities": entities} if entities else {})},
            "body": body}
    if base_url:
        card["actions"] = [{"type": "Action.OpenUrl", "title": title, "url": base_url.rstrip("/") + path}]
    return card


# ─── weekly report ────────────────────────────────────────────────────────────
#
# A report is several messages: a summary, then one card per owner (split further if
# it would pass the size limit). Each item is a one-line header; its full detail opens
# with "Show details" (Action.ToggleVisibility) so the card stays easy to scan.

DETAIL_ROWS = 30  # rows listed per item before falling back to "and N more" plus a grouped count
MAX_COLUMNS = 4
# Column order for an item's detail rows: what it is, then a qualifier, why, when, and finally email.
COLUMN_ORDER = ("username", "upn", "project", "repo", "group", "where", "owner", "device", "principal", "installed",
                "name", "key", "role", "title", "policy", "forked_from", "source",
                "reason", "gaps", "identity", "credential", "risk", "health", "visibility", "exposure", "scope",
                "supported", "members", "maintainers", "owners", "alerts_30d",
                "last_activity", "last_active", "last_used_at", "lastSignIn", "lastSeen", "last_seen",
                "last_activity_at", "expires_at", "created_at", "created", "email")
SKIP_FIELDS = {"url", "is_admin", "external", "severity"}
PRIORITY_COLOR = {"critical": "Attention", "high": "Warning", "medium": "Accent", "low": "Default"}
FIELD_LABEL = {
    "zh": {"username": "账号", "upn": "账号", "project": "项目", "repo": "项目", "group": "群组", "where": "位置",
           "owner": "项目", "device": "设备", "principal": "账号", "installed": "当前版本", "name": "名称",
           "key": "变量", "role": "角色", "title": "标题", "policy": "策略", "forked_from": "来源", "source": "来源",
           "reason": "原因", "gaps": "缺失项", "identity": "身份状态", "credential": "凭据", "risk": "风险",
           "health": "状态", "visibility": "可见性", "exposure": "暴露度", "scope": "范围", "supported": "受支持版本",
           "members": "成员", "maintainers": "Maintainer", "owners": "Owner", "alerts_30d": "30天告警",
           "last_activity": "最后活动", "last_active": "最后活动", "last_used_at": "最后使用", "lastSignIn": "最后登录",
           "lastSeen": "最后上报", "last_seen": "最后上报", "last_activity_at": "最后活动", "expires_at": "到期",
           "created_at": "创建", "created": "创建", "email": "邮箱", "group_by": "分组"},
    "en": {"username": "Account", "upn": "Account", "project": "Project", "repo": "Project", "group": "Group",
           "where": "Where", "owner": "Project", "device": "Device", "principal": "Account",
           "installed": "Installed", "name": "Name", "key": "Variable", "role": "Role", "title": "Title", "policy": "Policy",
           "forked_from": "Forked from", "source": "Source", "reason": "Reason", "gaps": "Missing",
           "identity": "Identity", "credential": "Credential", "risk": "Risk", "health": "Health",
           "visibility": "Visibility", "exposure": "Exposure", "scope": "Scope", "supported": "Supported",
           "members": "Members", "maintainers": "Maintainers", "owners": "Owners", "alerts_30d": "Alerts (30 d)",
           "last_activity": "Last active", "last_active": "Last active", "last_used_at": "Last used",
           "lastSignIn": "Last sign-in", "lastSeen": "Last seen", "last_seen": "Last seen",
           "last_activity_at": "Last active", "expires_at": "Expires", "created_at": "Created", "created": "Created",
           "email": "Email"},
}


# Status codes and reason phrases that checks put in finding data, in readable words.
VALUE_TEXT = {
    "zh": {"active": "正常", "disabled": "Entra 已禁用", "missing": "无 Entra 账号", "non_corporate": "非公司身份",
           "service": "服务账号", "Entra account disabled": "Entra 已禁用",
           "no Entra account (deleted?)": "无 Entra 账号（可能已删除）",
           "no_review_required": "无需评审", "too_few_approvals": "审批人数不足", "force_push_allowed": "允许强制推送",
           "deletion_allowed": "允许删除分支", "no_approval": "无需审批", "not masked": "未遮蔽",
           "not protected": "未受保护", "admin scope": "管理员权限", "no expiry": "永不过期",
           "broad scope": "权限宽泛", "expired credential still present": "过期凭据仍存在",
           "public": "公开", "internal": "内部", "private": "私有", "project": "项目", "group": "群组",
           "instance": "实例", "ssh_key": "SSH 密钥", "token": "令牌", "True": "是", "False": "否",
           "Inactive": "未上报", "ImpairedCommunication": "通信受损", "NoSensorData": "无传感器数据",
           "High": "高", "Medium": "中", "Low": "低", "None": "无"},
    "en": {"missing": "no Entra account", "disabled": "Entra disabled", "non_corporate": "non-corporate",
           "ssh_key": "SSH key", "True": "yes", "False": "no"},
}


STATUS_FIELDS = {"reason", "gaps", "identity", "credential", "risk", "health", "visibility", "exposure", "scope"}


def _fmt(v, lang: str = "en", status: bool = False) -> str:
    """One cell. Only status columns are translated; names and paths are shown as they are."""
    if isinstance(v, (list, tuple)):
        return ", ".join(_fmt(x, lang, status) for x in v) or "—"
    if v is None or v == "":
        return "—"
    text = str(v)
    if len(text) >= 19 and text[4] == "-" and text[10] == "T":  # ISO timestamp: the date is enough here
        return text[:10]
    if not status:
        return text if len(text) <= 70 else text[:69] + "…"
    words = VALUE_TEXT[lang]
    parts = [p.strip() for p in re.split(r"[;,] ", text)]
    if text in words or any(p in words or re.fullmatch(r"\d+-day lifetime", p) or "_" in p for p in parts):
        def one(p: str) -> str:
            m = re.fullmatch(r"(\d+)-day lifetime", p)
            if m:
                return f"有效期 {m.group(1)} 天" if lang == "zh" else p
            return words.get(p) or (p.replace("_", " ") if re.fullmatch(r"[a-z_]+", p) else p)
        text = words.get(text) or ("、" if lang == "zh" else ", ").join(one(p) for p in parts)
    return text if len(text) <= 70 else text[:69] + "…"


def _rows_for(db: Session, item: dict, enabled: list[int]) -> list[dict]:
    """Every open finding (or alert) of an item as a flat dict, worst first."""
    if item["type"] == "rule":
        alerts = db.scalars(select(Alert).where(Alert.rule_id == item["id"], Alert.connector_id.in_(enabled),
                                                Alert.status.in_(("open", "acknowledged")))
                            .order_by(Alert.occurred_at.desc()))
        return [{"username": a.actor, "title": a.title, "created": a.occurred_at.isoformat()} for a in alerts]
    found = list(db.scalars(select(Finding).where(Finding.check_id == item["id"], Finding.connector_id.in_(enabled),
                                                  Finding.resolved_at.is_(None))))
    found.sort(key=lambda f: (PRIORITY_ORDER.get(f.severity, 9), f.first_seen))
    return [_split_dlp({k: v for k, v in (f.data or {}).items() if not k.startswith("_")} or {"name": f.label})
            for f in found]


def _split_dlp(row: dict) -> dict:
    """'DLP policy (P) matched for email with subject (S)' -> policy P, title 'email with subject (S)'."""
    for field in ("title", "name"):
        m = re.match(r"DLP policy \((.+?)\) matched for (.+)", str(row.get(field) or ""))
        if m:
            return {**row, field: m.group(2), "policy": m.group(1)}
    return row


def _columns(rows: list[dict]) -> list[str]:
    present = {k for r in rows for k, v in r.items() if v not in (None, "", [], {}) and k not in SKIP_FIELDS}
    ordered = [k for k in COLUMN_ORDER if k in present] + sorted(present - set(COLUMN_ORDER))
    cols: list[str] = []
    for k in ordered:
        # Drop a column that only repeats an earlier one (username "bob", name "bob").
        if all(str(r.get(k, "")).lower() in {str(r.get(c, "")).lower() for c in cols} for r in rows):
            continue
        cols.append(k)
        if len(cols) == MAX_COLUMNS:
            break
    return cols


def _group_key(row: dict, cols: list[str]) -> str | None:
    """A coarser bucket for long lists: the role, DLP policy, namespace or mail domain."""
    for field in ("role", "policy"):
        if row.get(field):
            return str(row[field])
    first = str(row.get(cols[0], "")) if cols else ""
    if "/" in first:
        return first.split("/")[0]
    if "#EXT#" in first:  # guest UPN: alice_contoso.com#EXT#@tenant
        return first.split("#EXT#")[0].rsplit("_", 1)[-1]
    if "@" in first:
        return first.rsplit("@", 1)[-1]
    return None


def _detail(rows: list[dict], total: int, limit: int, lang: str) -> list[dict]:
    T = TEXT[lang]
    if not rows:
        return []
    cols = _columns(rows[:limit])
    labels = FIELD_LABEL[lang]
    blocks = [_text(" · ".join(labels.get(c, c) for c in cols), isSubtle=True, size="Small", weight="Bolder")]
    lines = []
    for r in rows[:limit]:
        cells: list[str] = []
        for c in cols:
            cell = _fmt(r.get(c), lang, c in STATUS_FIELDS)
            # A name that only repeats the account adds nothing.
            cells.append("—" if cells and cell != "—" and cell.lower() == cells[0].lower() else cell)
        lines.append("- **" + cells[0] + "**" + "".join(f" · {c}" for c in cells[1:]))
    blocks.append(_text("\r".join(lines), size="Small", spacing="None"))
    if total > limit:
        blocks.append(_text(T["shown"].format(n=limit, total=total), isSubtle=True, size="Small"))
        groups = Counter(k for k in (_group_key(r, cols) for r in rows) if k)
        if len(groups) > 1:
            top = " · ".join(f"{k} {n}" for k, n in groups.most_common(12))
            rest = len(groups) - 12
            blocks.append(_text(T["grouped"] + top + (T["groups_more"].format(n=rest) if rest > 0 else ""),
                                size="Small", spacing="Small"))
    return blocks


def _item_container(db: Session, i: dict, enabled: list[int], lang: str, limit: int) -> dict:
    T = TEXT[lang]
    pr = T["priority"]
    counts = T["open"].format(n=i["open"]) if i["open"] else T["failed"]
    if i["overdue"]:
        counts += " · " + T["overdue"].format(n=i["overdue"])
    header = {"type": "ColumnSet", "spacing": "Medium", "columns": [
        {"type": "Column", "width": "auto", "items": [
            _text(pr[i["priority"]], weight="Bolder", color=PRIORITY_COLOR[i["priority"]])]},
        {"type": "Column", "width": "stretch", "items": [_text(f"**{i['code']}** {i['title'][lang]}")]},
        {"type": "Column", "width": "auto", "items": [
            _text(counts, horizontalAlignment="Right", color="Attention" if i["overdue"] else "Default")]},
    ]}
    items = [header]
    summary = (i.get("summary") or {}).get(lang)
    if summary:
        items.append(_text(summary, isSubtle=True, size="Small", spacing="None"))
    if i["priority_changed"] or i["note"]:
        change = T["changed"].format(a=pr[i["severity"]], b=pr[i["priority"]]) if i["priority_changed"] else ""
        items.append(_text("⚙ " + T["colon"].join(x for x in (change, i["note"]) if x), isSubtle=True,
                           size="Small", spacing="None"))
    detail = _detail(_rows_for(db, i, enabled), i["open"], limit, lang) if i["open"] and limit else []
    if detail:
        target = f"detail-{i['code']}"
        items.append({"type": "ActionSet", "spacing": "Small", "actions": [
            {"type": "Action.ToggleVisibility", "title": T["show"], "targetElements": [target]}]})
        items.append({"type": "Container", "id": target, "isVisible": False, "style": "emphasis",
                      "items": detail})
    return {"type": "Container", "separator": True, "items": items}


def _size(card: dict) -> int:
    return len(json.dumps(card, ensure_ascii=False).encode())


def has_source(db: Session, report: str) -> bool:
    """Whether any enabled connector feeds this report (no point sending an empty card)."""
    sources = {d.source for d in posture() if d.report == report}
    return db.scalar(select(Connector.id).where(Connector.enabled.is_(True), Connector.kind.in_(sources))
                     .limit(1)) is not None


def weekly_cards(db: Session, report: str, lang: str = "zh", base_url: str = "") -> list[dict]:
    """The messages that make up one weekly report: a summary, then each owner's items."""
    T = TEXT[lang]
    s = posture_summary(db, days=7)
    domains = [d for d in s["domains"] if d["report"] == report]
    items = [i for d in domains for i in d["items"]]
    enabled = [c.id for c in db.scalars(select(Connector).where(Connector.enabled.is_(True)))]
    people = triage_settings(db).get("people", [])
    failing = [i for i in items if i["status"] == "fail"]
    failing.sort(key=lambda i: (PRIORITY_ORDER[i["priority"]], -i["overdue"], -i["open"], i["code"]))
    owners = [p for p in people if any(i["owner"] == p["id"] for i in failing)]
    if any(i["owner"] is None for i in failing):
        owners.append({"id": None, "name": T["unassigned"], "title": "", "email": ""})
    period = f"{(utcnow() - timedelta(days=7)).date()} – {utcnow().date()}"

    # Summary
    by_priority = Counter(i["priority"] for i in failing)
    kpis = [(T["failing"], len(failing), "Attention" if failing else "Default"),
            (T["open_findings"], sum(i["open"] for i in items), "Default"),
            (T["past_sla"], sum(i["overdue"] for i in items), "Attention"),
            (T["new"], sum(i["new"] for i in items), "Warning"),
            (T["fixed"], sum(i["resolved"] for i in items), "Good")]
    body: list[dict] = [
        _text(T[f"title.{report}"], size="Large", weight="Bolder"),
        _text(period, isSubtle=True, spacing="None"),
        {"type": "ColumnSet", "spacing": "Medium", "columns": [
            {"type": "Column", "width": "stretch", "items": [
                _text(str(n), size="ExtraLarge", weight="Bolder", color=color if n else "Default"),
                _text(label, isSubtle=True, size="Small", spacing="None")]} for label, n, color in kpis]},
        _text(T["by_priority"] + T["colon"] + (" · ".join(f"{T['priority'][p]} {by_priority[p]}"
                                                          for p in PRIORITY_ORDER if by_priority[p]) or "—"),
              spacing="Medium"),
    ]
    if owners:
        body.append(_text(T["owners"], weight="Bolder", spacing="Medium", separator=True))
        rows = []
        for p in owners:
            mine = [i for i in failing if i["owner"] == p["id"]]
            mix = " · ".join(f"{T['priority'][k]} {n}" for k in PRIORITY_ORDER
                             if (n := sum(1 for i in mine if i["priority"] == k)))
            overdue = sum(i["overdue"] for i in mine)
            rows.append((" · ".join(x for x in (p["name"] or T["no_name"], p["title"]) if x),
                         T["group"].format(n=len(mine)) + T["mix"].format(mix=mix)
                         + (T["group_overdue"].format(n=overdue) if overdue else "")))
        body.append(_facts(rows))
    if any(d["id"] == "vuln" for d in domains):
        vm = sla_metrics(db)["by_severity"]
        sla_rows = [(T["sla_label"][k], T["sla_row"].format(d=v["sla_days"], o=v["open"], x=v["open_overdue"])
                     + (T["sla_done"].format(p=v["within_sla_pct"], m=v["mttr_days"]) if v["resolved"] else ""))
                    for k, v in vm.items() if v["open"] or v["resolved"]]
        if sla_rows:
            body.append(_text(T["sla"], weight="Bolder", spacing="Medium", separator=True))
            body.append(_facts(sla_rows))
    if not failing:
        body.append(_text(T["all_clear"], color="Good", spacing="Medium"))
    cards = [_card(body, base_url, T["open_btn"], "/governance")]

    # One or more cards per owner
    for p in owners:
        mine = [i for i in failing if i["owner"] == p["id"]]
        overdue = sum(i["overdue"] for i in mine)
        pages: list[list[dict]] = [[]]
        for i in mine:
            for limit in (DETAIL_ROWS, 15, 8, 0):  # an item too big for a card on its own lists fewer rows
                block = _item_container(db, i, enabled, lang, limit)
                if _size({"body": [block]}) <= MAX_CARD_BYTES - 3000:
                    break
            if pages[-1] and _size({"body": pages[-1] + [block]}) > MAX_CARD_BYTES - 3000:
                pages.append([])
            pages[-1].append(block)
        for n, page in enumerate(pages, 1):
            entities: list[dict] = []
            who = " · ".join(x for x in (_mention(p["name"], p.get("email", ""), entities) or T["no_name"],
                                         p["title"]) if x)
            heading = f"👤 {who} — " + T["group"].format(n=len(mine)) + \
                (T["group_overdue"].format(n=overdue) if overdue else "")
            if len(pages) > 1:
                heading += T["part"].format(n=n, total=len(pages))
            cards.append(_card([_text(T[f"title.{report}"], isSubtle=True, size="Small"),
                                _text(heading, weight="Bolder", size="Medium", spacing="None"), *page],
                               base_url, T["open_btn"], "/governance", entities))
    return cards


# ─── schedule ─────────────────────────────────────────────────────────────────

def last_slot(report: dict, now: datetime) -> datetime:
    """The most recent scheduled send time at or before now."""
    tz = ZoneInfo(report.get("timezone") or "UTC")
    local = now.astimezone(tz)
    days_back = (local.isoweekday() - int(report.get("weekday", 1))) % 7
    slot = datetime.combine(local.date() - timedelta(days=days_back), time(int(report.get("hour", 9))), tzinfo=tz)
    if slot > local:
        slot -= timedelta(days=7)
    return slot.astimezone(ZoneInfo("UTC"))


def send_report(db: Session, report: str, transport=None) -> None:
    """Post one report now; raises NotifyError (or ValueError without a webhook)."""
    settings = get_setting(db, "report")
    url = webhook(db, report)
    if not url:
        raise ValueError("Save a Teams webhook first")
    for card in weekly_cards(db, report, report_options(settings, report)["lang"], settings.get("base_url", "")):
        post(url, card, transport)


def send_weekly_if_due(db: Session, now: datetime | None = None, transport=None) -> bool:
    """Send each enabled report that hasn't gone out since the last scheduled slot. True if any was sent."""
    settings = get_setting(db, "report")
    if not settings.get("enabled"):
        return False
    now = now or utcnow()
    slot = iso(last_slot(settings, now))
    state = get_setting(db, "report_state")
    per_report = dict(state.get("reports") or {})
    sent_any = False
    for report in REPORTS:
        if not report_options(settings, report)["enabled"] or not webhook(db, report) or not has_source(db, report):
            continue
        sent = (per_report.get(report) or {}).get("last_sent_at")
        if sent and sent >= slot:
            continue
        try:
            send_report(db, report, transport)
            per_report[report] = {"last_sent_at": iso(now), "last_error": ""}
            sent_any = True
        except Exception as e:
            logger.warning(f"weekly {report} report failed: {e}")
            per_report[report] = {**(per_report.get(report) or {}), "last_error": f"{iso(now)}: {e}"[:500]}
    put_setting(db, "report_state", {"reports": per_report,
                                     **({"last_sent_at": iso(now), "last_error": ""} if sent_any else {})})
    db.commit()
    return sent_any


# ─── realtime critical alerts ─────────────────────────────────────────────────

def alert_card(a: Alert, conn: Connector | None, base_url: str = "", owner: dict | None = None,
               lang: str = "zh") -> dict:
    T = TEXT[lang]
    title = (a.detail or {}).get("title_zh", a.title) if lang == "zh" else a.title
    body = [_text(T["alert"].format(sev=T["priority"].get(a.severity, a.severity)), weight="Bolder",
                  color="Attention"),
            _text(title, size="Medium", weight="Bolder")]
    if title != a.title:
        body.append(_text(a.title, isSubtle=True, spacing="None"))
    owner = owner or {}
    entities: list[dict] = []
    who = " · ".join(x for x in (_mention(owner.get("owner_name", ""), owner.get("owner_email", ""), entities),
                                 owner.get("owner_title", "")) if x)
    body.append(_facts([(T["account"], a.actor or "—"), (T["source"], conn.name if conn else "—"),
                        (T["when"], a.occurred_at.strftime("%Y-%m-%d %H:%M UTC"))]))
    # Mentions don't render inside a FactSet, so the owner gets a line of their own.
    body.append(_text(f"{T['owner']}: {who or '—'}", spacing="Small"))
    card = _card(body, base_url, T["triage"], f"/governance/alerts?id={a.id}", entities)
    del card["msteams"]["width"]
    return card


def _rule_routes(db: Session) -> dict[str, tuple[str, dict]]:
    """alert rule id -> (report, owner of its posture item as resolved by triage)"""
    t = triage_settings(db)
    out = {}
    for d in posture():
        for it in d.items:
            if it.rule:
                out[it.rule] = (d.report, resolve_triage(it.code, it.owner, "high", t))
    return out


def push_new_critical(db: Session, alert_ids: list[int], transport=None) -> int:
    if not alert_ids:
        return 0
    settings = get_setting(db, "report")
    if not settings.get("realtime_critical"):
        return 0
    routes = _rule_routes(db)
    sent = 0
    for a in db.scalars(select(Alert).where(Alert.id.in_(alert_ids), Alert.severity == "critical")):
        conn = db.get(Connector, a.connector_id)
        # Rules outside the catalogue go with their source's report, if it has one.
        report, owner = routes.get(a.rule_id, (conn.kind if conn and conn.kind in REPORTS else None, {}))
        url = webhook(db, report)
        if not url:
            continue
        lang = report_options(settings, report)["lang"] if report else "zh"
        try:
            post(url, alert_card(a, conn, settings.get("base_url", ""), owner, lang), transport)
            sent += 1
        except Exception as e:  # a notification failure must never break collection
            logger.warning(f"posting alert {a.id} to Teams failed: {e}")
    return sent
