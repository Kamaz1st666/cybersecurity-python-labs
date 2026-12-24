import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PBKDF2_ITERATIONS = 600_000
SESSION_TIMEOUT_SEC = 900


class User:
    def __init__(self, username, email, password, role="user"):
        self.username = username
        self.email = email
        self.role = role
        self.active = True
        self.set_password(password)

    @property
    def email(self):
        return self._email

    @email.setter
    def email(self, value):
        pattern = r"[A-Za-z][A-Za-z0-9_]{2,63}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"

        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError("Некоректна електронна адреса")

        self._email = value

    def set_password(self, password: str):
        if not isinstance(password, str) or not password:
            raise ValueError("Пароль не може бути порожнім")

        self.__password_salt = os.urandom(16)
        self.__password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )

    def check_password(self, password: str) -> bool:
        if not isinstance(password, str) or not password:
            return False

        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )

        return hmac.compare_digest(self.__password_hash, password_hash)

    def deactivate(self):
        self.active = False

    def __str__(self):
        return (
            f"Користувач: {self.username}, "
            f"Email: {self.email}, "
            f"Роль: {self.role}, "
            f"Активний: {self.active}"
        )


class Admin(User):
    def __init__(self, username, email, password, permissions=None):
        super().__init__(username, email, password, role="admin")
        self.permissions = set(permissions or [])

    def grant_permission(self, permission: str):
        self.permissions.add(permission)

    def revoke_permission(self, permission: str):
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self):
        permissions = ", ".join(sorted(self.permissions))
        return f"{super().__str__()}, Права: {permissions}"


class Session:
    def __init__(self, ip: str):
        self.ip = ip
        self.login_time = datetime.now(UTC)
        self.last_activity = self.login_time

    def touch(self):
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        if timeout_sec <= 0:
            raise ValueError("Таймаут має бути більшим за нуль")

        elapsed = datetime.now(UTC) - self.last_activity

        return elapsed < timedelta(seconds=timeout_sec)


@dataclass
class AuditRecord:
    timestamp: datetime
    username: str
    action: str


class AuditLog:
    def __init__(self):
        self.records = []

    def add_log(self, username, action):
        record = AuditRecord(
            timestamp=datetime.now(UTC),
            username=username,
            action=action,
        )
        self.records.append(record)

    def show_all(self):
        for record in self.records:
            timestamp = record.timestamp.strftime("%Y-%m-%d %H:%M:%S")

            print(f"[{timestamp} UTC] {record.username}: {record.action}")


class UserAccount:
    def __init__(self, user, audit_log=None):
        self.user = user
        self.session = None
        self.audit_log = audit_log if audit_log is not None else AuditLog()

    def login(self, username, password, ip):
        if (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        ):
            self.session = Session(ip)
            self.session.touch()
            self.audit_log.add_log(username, "login_success")
            return True

        self.audit_log.add_log(username, "login_failure")
        return False

    def is_authenticated(self) -> bool:
        if self.session is None or not self.user.active:
            return False

        if not self.session.is_active(SESSION_TIMEOUT_SEC):
            self.session = None
            return False

        return True

    def logout(self):
        self.session = None
        self.audit_log.add_log(self.user.username, "logout")

    def __getitem__(self, key):
        if key not in ("user", "session", "audit_log"):
            raise KeyError(key)

        return getattr(self, key)

    def __setitem__(self, key, value):
        allowed_types = {
            "user": User,
            "session": (Session, type(None)),
            "audit_log": AuditLog,
        }

        if key not in allowed_types:
            raise KeyError(key)

        if not isinstance(value, allowed_types[key]):
            raise TypeError("Некоректний тип значення")

        if key == "user":
            self.session = None

        setattr(self, key, value)
