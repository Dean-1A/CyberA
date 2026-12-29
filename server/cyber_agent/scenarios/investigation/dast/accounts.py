"""Project-scoped contact accounts; secrets never enter prompts or tool receipts."""

import hashlib
import json
import os
import tempfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from pydantic import Field, SecretStr, field_validator
from sqlalchemy import delete, insert, select, update

from cyber_agent.core.errors import StateConflict
from cyber_agent.persistence import tables as t
from cyber_agent.persistence.database import utc_now
from cyber_agent.persistence.scope import namespace
from cyber_agent.scenarios.investigation.models import StrictModel
from cyber_agent.scenarios.investigation.origin import normalize_origin

MARKER = "project-account-v1"
DEFAULT_MARKER = "account-default-v1"


class Contacts(StrictModel):
    phone: str | None = Field(default=None, max_length=40, repr=False)
    email: str | None = Field(default=None, max_length=254, repr=False)

    @field_validator("phone", "email")
    @classmethod
    def contact(cls, value, info):
        if value is None:
            return value
        value = value.strip()
        if value and (any(c.isspace() or ord(c) < 32 for c in value)
                      or (info.field_name == "email" and "@" not in value)
                      or (info.field_name == "phone" and not value.lstrip("+").isdigit())):
            raise ValueError("联系方式格式无效")
        return value


class AccountSettings(Contacts):
    password: SecretStr | None = Field(default=None, repr=False)
    password_site: str | None = Field(default=None, max_length=2048)
    automatic_login: bool = Field(default=True, strict=True)
    allowed_sites: list[str] = Field(default_factory=list, max_length=32)

    @field_validator("allowed_sites")
    @classmethod
    def sites(cls, value):
        return sorted({normalize_origin(site) for site in value})

    @field_validator("password_site")
    @classmethod
    def password_origin(cls, value):
        return normalize_origin(value) if value else None


def cipher():
    path = Path(os.getenv("CYBER_AGENT_ACCOUNT_KEY_FILE", "/data/project-account.key"))
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temp = Path(stream.name)
            stream.write(Fernet.generate_key())
            stream.flush()
            os.fsync(stream.fileno())
        try:
            try:
                os.link(temp, path)
            except FileExistsError:
                pass
        finally:
            temp.unlink(missing_ok=True)
    return Fernet(path.read_bytes())


def scope(project_id, account):
    return f"project:{project_id}:{account}"


def default_scope(conn, account):
    # The scope column holds 64 characters and a namespace alone may be that long.
    digest = hashlib.sha256(namespace(conn).encode()).hexdigest()[:32]
    return f"default:{digest}:{account}"


def load(conn, project_id, account):
    return _load(conn, scope(project_id, account), MARKER)


def _load(conn, key, marker):
    row = conn.execute(select(t.login_profiles).where(
        t.login_profiles.c.scope == key,
        t.login_profiles.c.company == marker,
    )).mappings().first()
    if not row:
        return {}
    try:
        return json.loads(cipher().decrypt(row["secret"].encode()))
    except (InvalidToken, ValueError, OSError):
        raise StateConflict("账号配置暂不可解密，请检查账号密钥") from None


def masked(value):
    phone, email = value.get("phone", ""), value.get("email", "")
    return {
        "configured": bool(value),
        "phone_masked": phone[:3] + "****" + phone[-2:] if phone else "",
        "email_masked": email[:1] + "***@" + email.split("@")[-1] if email else "",
    }


def public(value):
    return {
        **masked(value),
        "automatic_login": value.get("automatic_login", False),
        "fields": [name for name in ("phone", "email") if value.get(name)] + (["password"] if value.get("passwords") or value.get("provided_passwords") else []),
        "password_sites": sorted(set(value.get("passwords", {})) | set(value.get("provided_passwords", {}))),
        "allowed_sites": value.get("allowed_sites", []),
    }


def store(conn, project_id, account, value):
    _store(conn, scope(project_id, account), MARKER, value["allowed_sites"][0], value)


def _store(conn, key, marker, login_url, value):
    payload = {"company": marker, "login_url": login_url,
               "secret": cipher().encrypt(json.dumps(value).encode()).decode(), "updated_at": utc_now()}
    existing = conn.scalar(select(t.login_profiles.c.company).where(t.login_profiles.c.scope == key))
    if existing is not None and existing != marker:
        raise StateConflict("账号作用域已被其它配置使用")
    if existing is not None:
        conn.execute(update(t.login_profiles).where(t.login_profiles.c.scope == key).values(**payload))
    else:
        conn.execute(insert(t.login_profiles).values(scope=key, created_at=utc_now(), **payload))


def configure(conn, project_id, account, body, entry_site):
    value = load(conn, project_id, account)
    for name in ("phone", "email"):
        contact = getattr(body, name)
        if contact is not None:
            if value.get(name) != contact:
                if value.get("passwords") or value.get("provided_passwords") or value.get("registrations"):
                    value.setdefault("history", []).append({key: value.get(key) for key in ("phone", "email", "passwords", "provided_passwords", "registrations")})
                value.pop("provided_passwords", None)
                value.pop("passwords", None)
                value.pop("registrations", None)
            value[name] = contact
    if body.automatic_login and not (value.get("phone") or value.get("email")):
        raise StateConflict("自动登录需要手机号或邮箱")
    value.pop("allow_registration", None)  # Sign-up is an operator takeover, never an Agent fill.
    value.update(automatic_login=body.automatic_login,
                 allowed_sites=body.allowed_sites or [normalize_origin(entry_site)])
    if body.password is not None:
        password = body.password.get_secret_value()
        if not 1 <= len(password) <= 512:
            raise StateConflict("密码长度应为 1–512 字符；留空请勿提交此字段")
        site = normalize_origin(body.password_site or entry_site)
        if site not in value["allowed_sites"]:
            raise StateConflict("密码适用站点必须在允许登录站点中")
        value.setdefault("provided_passwords", {})[site] = password
    store(conn, project_id, account, value)
    return public(value)


def load_default(conn, account):
    """Contacts every new project starts account A or B with."""
    return _load(conn, default_scope(conn, account), DEFAULT_MARKER)


def configure_default(conn, account, body):
    value = load_default(conn, account)
    for name in ("phone", "email"):
        contact = getattr(body, name)
        if contact is not None:
            value[name] = contact
    if not (value.get("phone") or value.get("email")):
        raise StateConflict("默认联系方式需要手机号或邮箱")
    _store(conn, default_scope(conn, account), DEFAULT_MARKER, "", value)
    return masked(value)


def seed(conn, project_id, account, entry_url):
    """Start a new project's account from the workbench default contacts."""
    default = load_default(conn, account)
    contacts = {name: default[name] for name in ("phone", "email") if default.get(name)}
    if not contacts:
        return  # Nothing to fill in.
    store(conn, project_id, account, {
        **contacts, "automatic_login": True, "allowed_sites": [normalize_origin(entry_url)]})


def remove_default(conn, account):
    conn.execute(delete(t.login_profiles).where(
        t.login_profiles.c.scope == default_scope(conn, account),
        t.login_profiles.c.company == DEFAULT_MARKER))


def remove(conn, project_id, account):
    conn.execute(delete(t.login_profiles).where(t.login_profiles.c.scope == scope(project_id, account),
                                               t.login_profiles.c.company == MARKER))


def resolve_value(conn, project_id, account, site, field):
    """Login fill only: sign-up happens in an operator takeover."""
    value = load(conn, project_id, account)
    site = normalize_origin(site)
    if not value.get("automatic_login") or site not in value.get("allowed_sites", []):
        raise StateConflict("此站点未获账号自动填写授权，请在项目账号配置中添加登录站点")
    if field == "password":
        # Includes passwords generated by registrations before sign-up moved to takeover.
        result = value.get("provided_passwords", {}).get(site) or value.get("passwords", {}).get(site)
        if not result:
            raise StateConflict("该站点尚未保存登录密码")
    else:
        result = value.get(field)
        if not result:
            raise StateConflict("该联系方式尚未配置")
    return {"value": result, "site": site, "field": field}


def password_records(value, include_history=False):
    """Operator-only plaintext projection; never used by Agent metadata routes."""
    result = []
    versions = [(value, False)]
    if include_history:
        versions += [(item, True) for item in value.get("history", [])]
    for version, historical in versions:
        for key, source in [("provided_passwords", "provided"), ("passwords", "generated")]:
            for site, password in (version.get(key) or {}).items():
                result.append({"site": site, "source": source, "historical": historical,
                               "phone": version.get("phone") or "", "email": version.get("email") or "", "password": password})
    return result
