"""Risky-operation and bulk-download rules over GitHub and GitLab audit events."""
from datetime import timedelta

from govern.rules.base import AlertDraft, day_bounds, rule

# ─── GitHub: exact audit-log action names ─────────────────────────────────────

GITHUB_ACTIONS: dict[str, tuple[str, str, str]] = {
    # action: (severity, English title, Chinese title)
    "repo.destroy": ("high", "Repository deleted", "仓库被删除"),
    "repo.transfer_outgoing": ("high", "Repository transferred out of the organisation", "仓库被转出组织"),
    "repo.transfer": ("high", "Repository transferred", "仓库被转移"),
    "protected_branch.destroy": ("high", "Branch protection removed", "分支保护被移除"),
    "repository_ruleset.destroy": ("high", "Repository ruleset deleted", "仓库规则集被删除"),
    "protected_branch.policy_override": ("medium", "Admin pushed past branch protection", "管理员绕过分支保护推送"),
    "secret_scanning_push_protection.bypass": ("high", "Secret pushed past push protection", "密钥绕过推送保护被提交"),
    "org.disable_two_factor_requirement": ("critical", "Organisation 2FA requirement turned off", "组织 2FA 强制要求被关闭"),
    "org.disable_saml": ("critical", "SAML single sign-on turned off", "SAML 单点登录被关闭"),
    "secret_scanning.disable": ("high", "Secret scanning turned off", "密钥扫描被关闭"),
    "secret_scanning_push_protection.disable": ("high", "Push protection turned off", "推送保护被关闭"),
    "repository_secret_scanning.disable": ("high", "Secret scanning turned off for a repository", "仓库密钥扫描被关闭"),
    "repository_secret_scanning_push_protection.disable": ("high", "Push protection turned off for a repository",
                                                           "仓库推送保护被关闭"),
    "dependabot_alerts.disable": ("medium", "Dependabot alerts turned off", "Dependabot 告警被关闭"),
    "integration_installation.create": ("low", "GitHub App installed", "安装了 GitHub App"),
    "org.oauth_app_access_approved": ("low", "OAuth app granted organisation access", "OAuth 应用获得组织访问权限"),
    "hook.create": ("low", "Webhook created", "创建了 Webhook"),
    "personal_access_token.access_granted": ("low", "Fine-grained token granted organisation access",
                                             "细粒度令牌获得组织访问权限"),
}
GITHUB_DOWNLOAD_ACTIONS = ("git.clone", "git.fetch", "repo.download_zip")
ADMIN_WORDS = {"admin", "owner"}


@rule("github.risky_operation", "github",
      title={"en": "Risky GitHub operation", "zh": "GitHub 风险操作"},
      description={"en": "Deleting or transferring repositories, removing branch protection, bypassing push protection, "
                         "turning off 2FA/SSO or security features, and installing integrations.",
                   "zh": "删除或转移仓库、移除分支保护、绕过推送保护、关闭 2FA/SSO 或安全功能、安装集成等操作。"})
def github_risky(ctx, events):
    for e in events:
        if e.action in GITHUB_ACTIONS:
            sev, en, zh = GITHUB_ACTIONS[e.action]
        elif e.action in ("repo.access", "repo.create") and e.data.get("visibility") == "public":
            sev, en, zh = "critical", "Repository made public", "仓库被设为公开"
        elif e.action in ("org.add_member", "org.update_member", "repo.add_member", "repo.update_member") and (
                {str(e.data.get(k, "")).lower() for k in ("permission", "role")} & ADMIN_WORDS):
            sev, en, zh = "medium", "Admin access granted", "授予了管理员权限"
        else:
            continue
        yield AlertDraft("github.risky_operation", sev, f"{en}: {e.target or e.action}",
                         f"{zh}：{e.target or e.action}", e.occurred_at, f"github.risky:{e.connector_id}:{e.external_id}",
                         e.actor, {"action": e.action, "target": e.target, **e.data})


# ─── GitLab: event names vary by version, so match on what the details say ───

GITLAB_PATTERNS: list[tuple[tuple[str, ...], str, str, str]] = [
    (("project_destroyed", "project_deleted", "project removed", "delete project"), "high",
     "Project deleted", "项目被删除"),
    (("protected_branch_removed", "protected_branch_deleted", "unprotected branch"), "high",
     "Branch protection removed", "分支保护被移除"),
    (("project_transferred", "transferred project", "group_transferred"), "high",
     "Project or group transferred", "项目或群组被转移"),
    (("personal_access_token_created", "group_access_token_created", "project_access_token_created"), "low",
     "Access token created", "创建了访问令牌"),
]
# Actions on gitlab.git events, produced from ingested GitLab logs (govern/ingest/gitlab_logs.py).
GITLAB_GIT_DOWNLOADS = ("git.pull", "archive.download", "export.download")
ROLE_SEVERITY = {"owner": ("high", "Owner"), "maintainer": ("medium", "Maintainer")}


def gitlab_classify(e) -> tuple[str, str, str] | None:
    text = f"{e.action} {e.data.get('custom_message') or ''}".lower()
    change = str(e.data.get("change") or "").lower()
    to = str(e.data.get("to") or "").lower()
    if "visibility" in change and to in ("public", "internal"):
        zh = "公开" if to == "public" else "内部"
        return "critical" if to == "public" else "high", f"Visibility changed to {to}", f"可见性被改为{zh}"
    if "two_factor" in change and to in ("false", "0", "disabled"):
        return "critical", "Group 2FA requirement turned off", "群组 2FA 强制要求被关闭"
    if ("admin" in change or "admin" in text) and to in ("true", "1", "admin"):
        return "critical", "Instance administrator granted", "授予了实例管理员权限"
    granted = str(e.data.get("as") or "").lower() if e.data.get("add") == "user_access" else (
        to if "access" in change else "")
    for role, (sev, label) in ROLE_SEVERITY.items():
        if role in granted:
            return sev, f"{label} access granted", f"授予了 {label} 权限"
    for needles, sev, en, zh in GITLAB_PATTERNS:
        if any(n in text for n in needles):
            return sev, en, zh
    return None


MEMBERSHIP_SEVERITY = {"admin": "critical", "Owner": "high", "Maintainer": "medium"}


def _membership_alert(e) -> AlertDraft:
    d = e.data
    role = d["role"]
    if d["scope"] == "admin":
        en, zh = f"Instance administrator granted: {d['username']}", f"授予了实例管理员权限：{d['username']}"
    else:
        en = f"{role} access granted to {d['username']} on {d['where']} (was {d['previous']})"
        zh = f"{d['username']} 在 {d['where']} 获得 {role} 权限（原为 {d['previous']}）"
    return AlertDraft("gitlab.risky_operation", MEMBERSHIP_SEVERITY.get(role, "medium"), en, zh, e.occurred_at,
                      f"gitlab.grant:{e.connector_id}:{e.external_id}", d["username"], dict(d))


@rule("gitlab.risky_operation", "gitlab",
      title={"en": "Risky GitLab operation", "zh": "GitLab 风险操作"},
      description={"en": "Admin, Owner or Maintainer granted; visibility made public/internal; projects deleted or "
                         "transferred; branch protection removed; 2FA requirement turned off. Premium reads audit "
                         "events; on CE, grants are found by comparing memberships between collections.",
                   "zh": "授予管理员、Owner 或 Maintainer；可见性改为公开/内部；项目被删除或转移；分支保护被移除；"
                         "关闭 2FA 要求。Premium 读取审计事件；CE 版通过比对相邻两次采集的成员关系发现授权变化。"})
def gitlab_risky(ctx, events):
    for e in events:
        if e.kind == "gitlab.membership":
            yield _membership_alert(e)
            continue
        if e.kind != "gitlab.audit":
            continue
        hit = gitlab_classify(e)
        if hit is None:
            continue
        sev, en, zh = hit
        yield AlertDraft("gitlab.risky_operation", sev, f"{en}: {e.target or e.action}", f"{zh}：{e.target or e.action}",
                         e.occurred_at, f"gitlab.risky:{e.connector_id}:{e.external_id}", e.actor,
                         {"action": e.action, "target": e.target, **e.data})


# ─── Bulk download, for both ───────────────────────────────────────────────────

BULK_DEFAULTS = {"distinct_repos": 20, "min_events": 200, "baseline_factor": 5.0, "actor_allowlist": []}
# CI jobs fetch with this pseudo-user; their volume says nothing about a person.
GITLAB_BULK_DEFAULTS = {**BULK_DEFAULTS, "actor_allowlist": ["gitlab-ci-token"]}


def _bulk(ctx, events, kind: str, rule_id: str, is_download, actions: tuple[str, ...] | None = None):
    p = ctx.params
    allow = {a.lower() for a in p.get("actor_allowlist", [])}
    touched: dict[tuple[str, object], None] = {}
    for e in events:
        if e.actor and e.actor.lower() not in allow and is_download(e):
            touched[(e.actor, day_bounds(e.occurred_at)[0])] = None
    for actor, day in touched:
        start, end = day_bounds(day)
        # Look at the whole day from the database, not only this run's slice of it.
        day_events = [e for e in ctx.events(kind=kind, actor=actor, start=start, end=end, actions=actions)
                      if is_download(e)]
        repos = {e.target for e in day_events if e.target}
        if actions is not None:
            baseline = ctx.baseline_daily(kind=kind, actor=actor, before=start, actions=actions)
        else:
            baseline = sum(1 for e in ctx.events(kind=kind, actor=actor, start=start - timedelta(days=30), end=start)
                           if is_download(e)) / 30
        threshold = max(p["min_events"], p["baseline_factor"] * baseline)
        reasons = []
        if len(repos) >= p["distinct_repos"]:
            reasons.append("distinct_repos")
        if len(day_events) >= threshold:
            reasons.append("volume")
        if not reasons:
            continue
        severity = "critical" if len(reasons) == 2 else "high"
        yield AlertDraft(
            rule_id, severity, f"Bulk download by {actor}: {len(day_events)} operations across {len(repos)} repositories",
            f"{actor} 批量下载：{len(repos)} 个仓库共 {len(day_events)} 次操作",
            max(e.occurred_at for e in day_events), f"{rule_id}:{ctx.connector.id}:{actor}:{start.date()}", actor,
            {"day": str(start.date()), "operations": len(day_events), "repositories": len(repos),
             "sample_repositories": sorted(repos)[:50], "baseline_per_day": round(baseline, 1),
             "threshold": round(threshold, 1), "reasons": reasons})


@rule("github.bulk_download", "github", defaults=BULK_DEFAULTS,
      title={"en": "Bulk repository download", "zh": "大量下载代码仓库"},
      description={"en": "One account cloning, fetching or downloading archives of many repositories in a day, or far "
                         "more than its own 30-day norm. Needs GitHub Enterprise Cloud git events.",
                   "zh": "同一账号一天内克隆、拉取或下载大量仓库，或远超其近 30 天的日常水平。需要 GitHub Enterprise Cloud 的 git 事件。"})
def github_bulk(ctx, events):
    yield from _bulk(ctx, events, "github.audit", "github.bulk_download",
                     lambda e: e.action in GITHUB_DOWNLOAD_ACTIONS, GITHUB_DOWNLOAD_ACTIONS)


@rule("gitlab.bulk_download", "gitlab", defaults=GITLAB_BULK_DEFAULTS,
      title={"en": "Bulk repository download", "zh": "大量下载代码仓库"},
      description={"en": "One account cloning, pulling or downloading archives of many projects in a day, or far more "
                         "than its own 30-day norm. Reads the GitLab logs you ship to the ingestion endpoint.",
                   "zh": "同一账号一天内克隆、拉取或下载大量项目归档，或远超其近 30 天的日常水平。数据来自推送到接入端点的 GitLab 日志。"})
def gitlab_bulk(ctx, events):
    git = [e for e in events if e.kind == "gitlab.git"]
    yield from _bulk(ctx, git, "gitlab.git", "gitlab.bulk_download",
                     lambda e: e.action in GITLAB_GIT_DOWNLOADS, GITLAB_GIT_DOWNLOADS)


@rule("gitlab.project_export", "gitlab",
      title={"en": "Project export downloaded", "zh": "下载了项目导出文件"},
      description={"en": "A full project export (repository, issues, merge requests, wiki) was downloaded. One alert "
                         "per person per project per day.",
                   "zh": "下载了完整的项目导出文件（仓库、议题、合并请求、Wiki）。每人每项目每天合并为一条告警。"})
def gitlab_export(ctx, events):
    for e in events:
        if e.kind == "gitlab.git" and e.action == "export.download":
            day = day_bounds(e.occurred_at)[0].date()
            yield AlertDraft("gitlab.project_export", "high", f"Project export downloaded: {e.target}",
                             f"下载了项目导出文件：{e.target}", e.occurred_at,
                             f"gitlab.export:{e.connector_id}:{e.actor}:{e.target}:{day}", e.actor,
                             {"project": e.target, **e.data})

