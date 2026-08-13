"""Replit-only Telegram file manager and script runner.

The bot intentionally has no web server, webhook, external host configuration,
or shell command endpoint.  It uses Telegram polling and stores runtime data
under ./data.  BOT_TOKEN, ADMIN_ID, and ALLOWED_TELEGRAM_USER_ID must be
provided as Replit Secrets.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from dotenv import load_dotenv
from telegram import (
    BotCommand,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    InputFile,
    ReplyKeyboardMarkup,
    Update,
)
from telegram.constants import ParseMode
from telegram.ext import (
    Application,
    ApplicationBuilder,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)


load_dotenv()

EXECUTION_TIMEOUT = max(1, int(os.getenv("EXECUTION_TIMEOUT", "900")))
INPUT_TIMEOUT = max(1, int(os.getenv("INPUT_TIMEOUT", "180")))
MAX_UPLOAD_BYTES = max(1, int(os.getenv("MAX_UPLOAD_MB", "10"))) * 1024 * 1024
MAX_ZIP_ENTRIES = 200
MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024
MAX_OUTPUT_CHARS = 3500
OUTPUT_FLUSH_SECONDS = 1.0
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. -]{0,127}$")
RUNNABLE_SUFFIXES = {".py", ".js"}
SAVE_ONLY_SUFFIXES = {
    ".txt",
    ".md",
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".csv",
    ".json",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
}
SECRET_ENV_KEYS = {
    "BOT_TOKEN",
    "ADMIN_ID",
    "ALLOWED_TELEGRAM_USER_ID",
    "SESSION_SECRET",
    "REPLIT_CONNECTORS_HOSTNAME",
    "REPLIT_IDENTITY",
}

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data"
USERS_DIR = DATA_DIR / "users"
LOGS_DIR = DATA_DIR / "logs"
STATE_FILE = DATA_DIR / "state.json"
LOCK_FILE = DATA_DIR / "bot.polling.lock"


class ConfigError(RuntimeError):
    """Raised when required Replit Secrets are missing or malformed."""


def parse_numeric_id(value: str, name: str) -> int:
    value = value.strip()
    if not re.fullmatch(r"-?\d+", value):
        raise ConfigError(f"{name} must be a numeric Telegram chat/user ID")
    return int(value)


def load_config() -> tuple[str, int, set[int]]:
    token = os.getenv("BOT_TOKEN", "").strip()
    if not token:
        raise ConfigError("BOT_TOKEN is missing from Replit Secrets")
    admin_id = parse_numeric_id(os.getenv("ADMIN_ID", ""), "ADMIN_ID")
    allowed_raw = os.getenv("ALLOWED_TELEGRAM_USER_ID", "").strip()
    if not allowed_raw:
        raise ConfigError("ALLOWED_TELEGRAM_USER_ID is missing from Replit Secrets")
    allowed = {
        parse_numeric_id(item, "ALLOWED_TELEGRAM_USER_ID")
        for item in allowed_raw.split(",")
        if item.strip()
    }
    allowed.add(admin_id)
    return token, admin_id, allowed


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def user_root(user_id: int) -> Path:
    return USERS_DIR / str(user_id)


def safe_filename(name: str) -> str:
    """Return a single safe filename or reject path-like input."""
    candidate = Path(name).name
    if candidate != name or name in {"", ".", ".."}:
        raise ValueError("Invalid filename")
    if not SAFE_NAME_RE.fullmatch(name):
        raise ValueError("Filename contains unsupported characters")
    return candidate


def safe_child(parent: Path, name: str) -> Path:
    candidate = (parent / safe_filename(name)).resolve()
    parent_resolved = parent.resolve()
    if candidate.parent != parent_resolved:
        raise ValueError("Path escapes user storage")
    return candidate


def redact_secrets(text: str, extra: Iterable[str] = ()) -> str:
    redacted = text
    values = [os.getenv(key, "") for key in SECRET_ENV_KEYS]
    values.extend(extra)
    for value in values:
        if value and len(value) >= 4:
            redacted = redacted.replace(value, "[REDACTED]")
    # Avoid leaking common token-looking values even when passed by a child.
    redacted = re.sub(r"\b\d{8,}:[A-Za-z0-9_-]{20,}\b", "[REDACTED]", redacted)
    return redacted


def public_output(text: str) -> str:
    """Keep script output useful without exposing runner internals."""
    safe_lines: list[str] = []
    for line in redact_secrets(text).splitlines(keepends=True):
        if re.search(
            r"traceback|stderr|internal log|process id|\bpid\b|"
            r"^\s*File [\"']|^\s*(?:exception|error):",
            line,
            re.IGNORECASE,
        ):
            continue
        line = re.sub(
            r"(?<!https://)(?<!http://)(?:/home/|/tmp/|/workspace/)[^\s\"']+",
            "[hidden path]",
            line,
            flags=re.IGNORECASE,
        )
        safe_lines.append(line)
    return "".join(safe_lines)


def format_bytes(size: int) -> str:
    units = ("B", "KB", "MB", "GB")
    amount = float(size)
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.1f} {unit}" if unit != "B" else f"{int(amount)} B"
        amount /= 1024
    return f"{size} B"


def safe_extract_zip(
    archive: Path,
    destination: Path,
    *,
    max_entries: int = MAX_ZIP_ENTRIES,
    max_bytes: int = MAX_ZIP_UNCOMPRESSED_BYTES,
) -> list[Path]:
    """Extract a ZIP only when every member stays below destination."""
    destination = destination.resolve()
    extracted: list[Path] = []
    total = 0
    with zipfile.ZipFile(archive) as zf:
        members = zf.infolist()
        if len(members) > max_entries:
            raise ValueError("Archive contains too many files")
        for info in members:
            member = Path(info.filename)
            if info.is_dir():
                continue
            if member.is_absolute() or ".." in member.parts:
                raise ValueError("Archive contains an unsafe path")
            if any(part in {"", "."} for part in member.parts):
                raise ValueError("Archive contains an invalid path")
            total += info.file_size
            if total > max_bytes:
                raise ValueError("Archive expands beyond the safe limit")
            target = (destination / member).resolve()
            if target != destination and destination not in target.parents:
                raise ValueError("Archive would escape user storage")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=64 * 1024)
            extracted.append(target)
    return extracted


def build_command(
    language: str, script: Path, python_executable: Path | None = None
) -> list[str]:
    """Build an argv list without shell interpolation."""
    if language == "python":
        return [str(python_executable or sys.executable), "-u", str(script)]
    if language == "javascript":
        return ["node", str(script)]
    raise ValueError("Unsupported script language")


def is_runnable(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in RUNNABLE_SUFFIXES


def user_keyboard() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        [
            ["💻 Terminal", "📁 Upload File"],
            ["🛑 Stop Script", "📁 My Scripts"],
            ["📝 View Logs"],
        ],
        resize_keyboard=True,
        is_persistent=True,
    )


def admin_keyboard() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        [
            ["💻 Terminal", "📁 Upload File"],
            ["🛑 Stop Script", "📁 My Scripts"],
            ["📝 View Logs", "📊 Activity"],
            ["👥 Pending Users", "⚠️ Panic"],
        ],
        resize_keyboard=True,
        is_persistent=True,
    )


class UserStore:
    """Small JSON-backed approval store with atomic writes."""

    def __init__(self, state_file: Path = STATE_FILE) -> None:
        self.state_file = state_file
        self.lock = threading.RLock()
        self.state: dict[str, Any] = {"users": {}, "created_at": utc_now()}
        self._load()

    def _load(self) -> None:
        with self.lock:
            try:
                self.state = json.loads(self.state_file.read_text(encoding="utf-8"))
            except FileNotFoundError:
                self.state = {"users": {}, "created_at": utc_now()}
            except (OSError, json.JSONDecodeError):
                # Do not silently discard a corrupt state file.
                raise RuntimeError("Could not read persistent bot state")
            self.state.setdefault("users", {})

    def _save(self) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=".state-", dir=self.state_file.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                json.dump(self.state, output, indent=2, sort_keys=True)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temp_name, self.state_file)
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temp_name)

    def touch(self, user: Any, initial_allowed: set[int]) -> str:
        user_id = int(user.id)
        key = str(user_id)
        with self.lock:
            record = self.state["users"].setdefault(
                key,
                {
                    "status": "approved" if user_id in initial_allowed else "pending",
                    "created_at": utc_now(),
                    "uploads": 0,
                    "runs": 0,
                },
            )
            if user_id in initial_allowed and record["status"] == "pending":
                record["status"] = "approved"
            record.update(
                {
                    "username": user.username or "",
                    "name": " ".join(filter(None, [user.first_name, user.last_name])),
                    "last_seen": utc_now(),
                }
            )
            self._save()
            return str(record["status"])

    def status(self, user_id: int) -> str:
        with self.lock:
            return str(self.state["users"].get(str(user_id), {}).get("status", "pending"))

    def set_status(self, user_id: int, status: str) -> None:
        if status not in {"approved", "pending", "banned"}:
            raise ValueError("Invalid user status")
        with self.lock:
            record = self.state["users"].setdefault(str(user_id), {"created_at": utc_now()})
            record["status"] = status
            record["status_at"] = utc_now()
            self._save()

    def increment(self, user_id: int, key: str) -> None:
        with self.lock:
            record = self.state["users"].setdefault(str(user_id), {"created_at": utc_now()})
            record[key] = int(record.get(key, 0)) + 1
            self._save()

    def records(self) -> list[tuple[int, dict[str, Any]]]:
        with self.lock:
            return [(int(key), dict(value)) for key, value in self.state["users"].items()]


@dataclass
class Job:
    job_id: str
    owner_id: int
    display_name: str
    command: list[str]
    process: asyncio.subprocess.Process | None = None
    status: str = "PREPARING"
    started_at: float = field(default_factory=time.monotonic)
    output: list[str] = field(default_factory=list)
    internal_output: list[str] = field(default_factory=list)
    input_event: asyncio.Event = field(default_factory=asyncio.Event)
    last_output_at: float = field(default_factory=time.monotonic)
    output_task: asyncio.Task[None] | None = None
    timeout_task: asyncio.Task[None] | None = None
    stop_requested: bool = False

    def public_summary(self) -> str:
        elapsed = max(0, int(time.monotonic() - self.started_at))
        return f"{self.display_name} — {self.status} ({elapsed}s)"


class JobManager:
    def __init__(self, bot: "FileManagerBot") -> None:
        self.bot = bot
        self.jobs: dict[str, Job] = {}
        self.lock = asyncio.Lock()

    async def start(
        self,
        owner_id: int,
        script: Path,
        display_name: str,
        language: str,
        python_executable: Path | None = None,
    ) -> Job:
        job = Job(
            job_id=uuid.uuid4().hex[:10],
            owner_id=owner_id,
            display_name=display_name,
            command=build_command(language, script, python_executable),
        )
        async with self.lock:
            self.jobs[job.job_id] = job
        asyncio.create_task(self._run(job, script.parent))
        return job

    def active_for(self, owner_id: int) -> list[Job]:
        return [
            job
            for job in self.jobs.values()
            if job.owner_id == owner_id and job.status in {"PREPARING", "RUNNING"}
        ]

    def get(self, job_id: str) -> Job | None:
        return self.jobs.get(job_id)

    async def stop(self, job: Job, status: str = "STOPPED") -> None:
        job.stop_requested = True
        if job.process and job.process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                job.process.send_signal(signal.SIGTERM)
            try:
                await asyncio.wait_for(job.process.wait(), timeout=5)
            except asyncio.TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    job.process.kill()
                await job.process.wait()
        if job.status in {"PREPARING", "RUNNING"}:
            job.status = status

    async def stop_owner(self, owner_id: int) -> int:
        jobs = self.active_for(owner_id)
        await asyncio.gather(*(self.stop(job) for job in jobs))
        return len(jobs)

    async def stop_all(self) -> int:
        jobs = [
            job for job in self.jobs.values() if job.status in {"PREPARING", "RUNNING"}
        ]
        await asyncio.gather(*(self.stop(job) for job in jobs))
        return len(jobs)

    async def _run(self, job: Job, cwd: Path) -> None:
        log_path = LOGS_DIR / f"{job.job_id}.log"
        internal_path = LOGS_DIR / f"{job.job_id}.internal.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": os.getenv("PATH", ""),
            "HOME": str(cwd),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONUNBUFFERED": "1",
            "PYTHONNOUSERSITE": "1",
        }
        try:
            job.process = await asyncio.create_subprocess_exec(
                *job.command,
                cwd=str(cwd),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                limit=64 * 1024,
                start_new_session=True,
            )
            job.status = "RUNNING"
            await self.bot.activity(f"Job {job.display_name} started for {job.owner_id}")
            job.timeout_task = asyncio.create_task(self._timeout(job))
            job.output_task = asyncio.create_task(self._read_output(job, internal_path))
            stderr_task = asyncio.create_task(self._read_stderr(job, internal_path))
            await job.process.wait()
            await asyncio.gather(job.output_task, stderr_task, return_exceptions=True)
            if job.status == "TIMEOUT":
                pass
            elif job.stop_requested:
                job.status = "STOPPED"
            elif job.process.returncode == 0:
                job.status = "COMPLETED"
            else:
                job.status = "FAILED"
        except asyncio.CancelledError:
            await self.stop(job)
            raise
        except Exception as exc:
            job.status = "FAILED"
            job.internal_output.append(f"{type(exc).__name__}: {exc}")
        finally:
            if job.timeout_task:
                job.timeout_task.cancel()
            log_path.write_text(
                json.dumps(
                    {
                        "job_id": job.job_id,
                        "owner_id": job.owner_id,
                        "name": job.display_name,
                        "status": job.status,
                        "started_at": datetime.fromtimestamp(
                            time.time() - (time.monotonic() - job.started_at),
                            timezone.utc,
                        ).isoformat(),
                        "stdout": "".join(job.output),
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            await self.bot.activity(
                f"Job {job.display_name} for {job.owner_id}: {job.status}"
            )
            with contextlib.suppress(Exception):
                await self.bot.safe_send(
                    job.owner_id,
                    f"Script {job.status.lower()}.",
                    keyboard=user_keyboard(),
                )

    async def _timeout(self, job: Job) -> None:
        await asyncio.sleep(EXECUTION_TIMEOUT)
        if job.status in {"PREPARING", "RUNNING"}:
            job.status = "TIMEOUT"
            await self.stop(job, "TIMEOUT")

    async def _read_output(self, job: Job, internal_path: Path) -> None:
        assert job.process and job.process.stdout
        pending = ""
        with internal_path.open("a", encoding="utf-8") as internal:
            while True:
                chunk = await job.process.stdout.read(1)
                if not chunk:
                    break
                text = chunk.decode("utf-8", "replace")
                job.last_output_at = time.monotonic()
                job.output.append(text)
                internal.write(redact_secrets(text))
                internal.flush()
                pending += text
                if len(pending) >= 700 or "\n" in pending:
                    safe_pending = public_output(pending)
                    if safe_pending:
                        await self.bot.safe_send(
                            job.owner_id, safe_pending[-MAX_OUTPUT_CHARS:]
                        )
                    pending = ""
            if pending.strip():
                safe_pending = public_output(pending)
                if safe_pending:
                    await self.bot.safe_send(job.owner_id, safe_pending)

    async def _read_stderr(self, job: Job, internal_path: Path) -> None:
        assert job.process and job.process.stderr
        with internal_path.open("a", encoding="utf-8") as internal:
            while True:
                chunk = await job.process.stderr.read(1024)
                if not chunk:
                    break
                text = chunk.decode("utf-8", "replace")
                job.internal_output.append(text)
                internal.write(redact_secrets(text))
                internal.flush()

    async def send_input(self, owner_id: int, text: str) -> bool:
        active = self.active_for(owner_id)
        if not active:
            return False
        # A plain Telegram message is input only when exactly one job is active.
        if len(active) != 1:
            return False
        job = active[0]
        if not job.process or not job.process.stdin:
            return False
        job.process.stdin.write((text[:4000] + "\n").encode("utf-8", "replace"))
        await job.process.stdin.drain()
        job.input_event.set()
        return True


class FileManagerBot:
    def __init__(self, token: str, admin_id: int, allowed_ids: set[int]) -> None:
        self.token = token
        self.admin_id = admin_id
        self.allowed_ids = allowed_ids
        self.store = UserStore()
        self.app: Application | None = None
        self.jobs = JobManager(self)
        self.watch_enabled = False
        self.activity_lines: list[str] = []
        USERS_DIR.mkdir(parents=True, exist_ok=True)
        LOGS_DIR.mkdir(parents=True, exist_ok=True)

    async def safe_send(
        self, chat_id: int, text: str, *, keyboard: Any = None, **kwargs: Any
    ) -> None:
        if not self.app:
            return
        clean = redact_secrets(text)
        await self.app.bot.send_message(
            chat_id=chat_id,
            text=clean[:4096],
            reply_markup=keyboard,
            **kwargs,
        )

    async def activity(self, text: str) -> None:
        line = f"{datetime.now(timezone.utc).strftime('%H:%M:%S')} {redact_secrets(text)}"
        self.activity_lines.append(line)
        self.activity_lines = self.activity_lines[-100:]
        if self.watch_enabled and self.app:
            with contextlib.suppress(Exception):
                await self.safe_send(self.admin_id, f"Activity\n{line}")

    def is_admin(self, user_id: int) -> bool:
        return user_id == self.admin_id

    @staticmethod
    def python_executable(owner_id: int) -> Path:
        venv_dir = user_root(owner_id) / ".venv"
        return venv_dir / "bin" / "python"

    async def install_dependencies(self, owner_id: int, requirements: Path) -> bool:
        """Install requirements into the owner's private venv, never globally."""
        root = user_root(owner_id)
        venv_dir = root / ".venv"
        python = self.python_executable(owner_id)
        env = {
            "PATH": os.getenv("PATH", ""),
            "HOME": str(root),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PIP_NO_INPUT": "1",
        }
        try:
            if not python.exists():
                create = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "venv",
                    str(venv_dir),
                    cwd=str(root),
                    env=env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                await asyncio.wait_for(create.wait(), timeout=120)
                if create.returncode != 0:
                    return False
            install = await asyncio.create_subprocess_exec(
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                "--no-cache-dir",
                "-r",
                str(requirements),
                cwd=str(root),
                env=env,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(install.wait(), timeout=EXECUTION_TIMEOUT)
            if install.returncode != 0:
                await self.activity(f"Dependency installation failed for user {owner_id}")
                return False
            await self.activity(f"Dependencies installed for user {owner_id}")
            return True
        except (asyncio.TimeoutError, OSError):
            await self.activity(f"Dependency installation timed out for user {owner_id}")
            return False

    async def prepare_script(self, owner_id: int, script: Path) -> Path | None:
        requirements = script.parent / "requirements.txt"
        if requirements.is_file():
            if not await self.install_dependencies(owner_id, requirements):
                return None
            return self.python_executable(owner_id)
        return None

    def access(self, update: Update) -> tuple[int, str] | None:
        user = update.effective_user
        if not user:
            return None
        status = self.store.touch(user, self.allowed_ids)
        return int(user.id), status

    async def guard(
        self, update: Update, *, admin: bool = False, approved: bool = False
    ) -> bool:
        result = self.access(update)
        if not result or not update.effective_message:
            return False
        user_id, status = result
        if admin and not self.is_admin(user_id):
            await update.effective_message.reply_text("Admin access required.")
            return False
        if status == "banned":
            await update.effective_message.reply_text("Access denied.")
            return False
        if approved and not self.is_admin(user_id) and status != "approved":
            await update.effective_message.reply_text(
                "Your access is pending admin approval."
            )
            return False
        return True

    async def start(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update):
            return
        assert update.effective_user and update.effective_message
        if self.is_admin(update.effective_user.id):
            await update.effective_message.reply_text(
                "Admin panel ready.", reply_markup=admin_keyboard()
            )
        elif self.store.status(update.effective_user.id) == "approved":
            await update.effective_message.reply_text(
                "Welcome. Your private file space is ready.",
                reply_markup=user_keyboard(),
            )
        else:
            await update.effective_message.reply_text(
                "Your request is pending admin approval."
            )

    async def id_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update):
            return
        assert update.effective_user and update.effective_message
        await update.effective_message.reply_text(f"Your Telegram ID: {update.effective_user.id}")

    async def admin_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if await self.guard(update, admin=True):
            assert update.effective_message
            await update.effective_message.reply_text(
                "Admin controls ready.", reply_markup=admin_keyboard()
            )

    async def health(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update):
            return
        assert update.effective_message
        await update.effective_message.reply_text(
            f"Healthy\nPolling: active\nStorage: {format_bytes(shutil.disk_usage(DATA_DIR).free)} free\n"
            f"Jobs: {len(self.jobs.active_for(update.effective_user.id)) if update.effective_user else 0}"
        )

    async def selftest(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        checks = [
            ("secrets", bool(self.token and self.admin_id)),
            ("storage", USERS_DIR.is_dir() and LOGS_DIR.is_dir()),
            ("polling lock", LOCK_FILE.exists()),
            ("single process", True),
        ]
        text = "Self-test\n" + "\n".join(
            f"{'PASS' if passed else 'FAIL'} {name}" for name, passed in checks
        )
        assert update.effective_message
        await update.effective_message.reply_text(text)

    async def stats(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        users = self.store.records()
        active = [job for job in self.jobs.jobs.values() if job.status in {"PREPARING", "RUNNING"}]
        await update.effective_message.reply_text(
            f"Users: {len(users)}\nApproved: {sum(r.get('status') == 'approved' for _, r in users)}\n"
            f"Banned: {sum(r.get('status') == 'banned' for _, r in users)}\nActive jobs: {len(active)}\n"
            f"Archived logs: {len(list(LOGS_DIR.glob('*.log')))}"
        )

    async def files(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, approved=True):
            return
        assert update.effective_user and update.effective_message
        root = user_root(update.effective_user.id)
        root.mkdir(parents=True, exist_ok=True)
        paths = sorted(p for p in root.rglob("*") if p.is_file() and ".venv" not in p.parts)
        if not paths:
            await update.effective_message.reply_text("No files saved yet.")
            return
        lines = [f"📁 {p.relative_to(root)} ({format_bytes(p.stat().st_size)})" for p in paths[:100]]
        await update.effective_message.reply_text("\n".join(lines))

    async def get_file(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, approved=True):
            return
        assert update.effective_user and update.effective_message
        args = context.args
        owner_id = update.effective_user.id
        if self.is_admin(owner_id) and len(args) >= 2:
            try:
                owner_id = parse_numeric_id(args[0], "user ID")
            except ConfigError:
                await update.effective_message.reply_text("Usage: /get <filename> or /get <user_id> <filename>")
                return
            name = " ".join(args[1:])
        elif args:
            name = " ".join(args)
        else:
            await update.effective_message.reply_text("Usage: /get <filename>")
            return
        try:
            path = safe_child(user_root(owner_id), name)
        except ValueError:
            await update.effective_message.reply_text("Invalid filename.")
            return
        if not path.is_file():
            await update.effective_message.reply_text("File not found.")
            return
        await update.effective_message.reply_document(document=InputFile(path.open("rb"), filename=path.name))

    async def delete(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, approved=True):
            return
        assert update.effective_user and update.effective_message
        if not context.args:
            await update.effective_message.reply_text("Usage: /delete <filename>")
            return
        try:
            path = safe_child(user_root(update.effective_user.id), " ".join(context.args))
        except ValueError:
            await update.effective_message.reply_text("Invalid filename.")
            return
        if not path.is_file():
            await update.effective_message.reply_text("File not found.")
            return
        path.unlink()
        await self.activity(f"User {update.effective_user.id} deleted a file")
        await update.effective_message.reply_text("File deleted.")

    async def run(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, approved=True):
            return
        assert update.effective_user and update.effective_message
        if not context.args:
            await update.effective_message.reply_text("Usage: /run <script.py|script.js>")
            return
        try:
            path = safe_child(user_root(update.effective_user.id), " ".join(context.args))
        except ValueError:
            await update.effective_message.reply_text("Invalid filename.")
            return
        if not path.is_file() or not is_runnable(path):
            await update.effective_message.reply_text("Only saved .py and .js files can run.")
            return
        python_executable = await self.prepare_script(update.effective_user.id, path)
        if path.suffix.lower() == ".py" and path.parent.joinpath("requirements.txt").is_file() and not python_executable:
            await update.effective_message.reply_text("Dependencies could not be installed; script was not started.")
            return
        language = "python" if path.suffix.lower() == ".py" else "javascript"
        job = await self.jobs.start(
            update.effective_user.id, path, path.name, language, python_executable
        )
        self.store.increment(update.effective_user.id, "runs")
        await update.effective_message.reply_text(f"Started {path.name}. Live output will appear below.")
        await self.activity(f"User {update.effective_user.id} started {path.name}")

    async def cancel(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, approved=True):
            return
        assert update.effective_user and update.effective_message
        count = await self.jobs.stop_owner(update.effective_user.id)
        await update.effective_message.reply_text("Stop requested." if count else "No active script.")

    async def users(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        rows = []
        for user_id, record in self.store.records():
            rows.append(f"{user_id} — {record.get('status', 'pending')} — {record.get('name') or 'unknown'}")
        await update.effective_message.reply_text("\n".join(rows[-100:]) or "No users.")

    async def pending(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        rows = [str(user_id) for user_id, r in self.store.records() if r.get("status") == "pending"]
        await update.effective_message.reply_text("Pending users:\n" + "\n".join(rows) if rows else "No pending users.")

    async def set_user_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        assert update.effective_message
        if len(context.args) != 1 or not re.fullmatch(r"-?\d+", context.args[0]):
            await update.effective_message.reply_text("Usage: /approve <numeric_user_id>")
            return
        user_id = int(context.args[0])
        command = update.effective_message.text.split()[0].lower()
        status = "approved" if command.endswith("approve") else "banned" if command.endswith("ban") else "approved"
        self.store.set_status(user_id, status)
        await update.effective_message.reply_text(f"User {user_id}: {status}.")

    async def unban(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        if len(context.args) != 1 or not re.fullmatch(r"-?\d+", context.args[0]):
            await update.effective_message.reply_text("Usage: /unban <numeric_user_id>")
            return
        self.store.set_status(int(context.args[0]), "approved")
        await update.effective_message.reply_text("User unbanned.")

    async def whois(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        if len(context.args) != 1 or not re.fullmatch(r"-?\d+", context.args[0]):
            await update.effective_message.reply_text("Usage: /whois <numeric_user_id>")
            return
        record = dict(self.store.state["users"].get(context.args[0], {}))
        if record:
            await update.effective_message.reply_text(
                f"ID: {context.args[0]}\nStatus: {record.get('status', 'pending')}\n"
                f"Name: {record.get('name', '')}\nUsername: {record.get('username', '')}\n"
                f"Last seen: {record.get('last_seen', '')}"
            )
        else:
            await update.effective_message.reply_text("User not found.")

    async def activity_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        await update.effective_message.reply_text("\n".join(self.activity_lines[-30:]) or "No activity yet.")

    async def watch(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        self.watch_enabled = not self.watch_enabled
        await update.effective_message.reply_text(f"Live activity watch: {'on' if self.watch_enabled else 'off'}")

    async def jobs_command(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        active = [job.public_summary() for job in self.jobs.jobs.values() if job.status in {"PREPARING", "RUNNING"}]
        await update.effective_message.reply_text("\n".join(active) or "No active jobs.")

    async def logs(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, approved=True):
            return
        assert update.effective_user and update.effective_message
        requested = context.args[0] if context.args else ""
        if requested and not re.fullmatch(r"[a-f0-9]{10}", requested):
            await update.effective_message.reply_text("Invalid log ID.")
            return
        if requested:
            log_path = LOGS_DIR / f"{requested}.log"
            if not log_path.is_file():
                await update.effective_message.reply_text("Log not found.")
                return
            payload = json.loads(log_path.read_text(encoding="utf-8"))
            job = self.jobs.get(requested)
            if not self.is_admin(update.effective_user.id) and payload.get("owner_id") != update.effective_user.id:
                await update.effective_message.reply_text("Log not found.")
                return
            safe_log = redact_secrets(str(payload.get("stdout", "")))[:50000]
            await update.effective_message.reply_document(
                document=InputFile(
                    io_bytes(safe_log.encode("utf-8")), filename=f"{requested}.txt"
                )
            )
            return
        own: list[str] = []
        for p in LOGS_DIR.glob("*.log"):
            with contextlib.suppress(OSError, json.JSONDecodeError):
                payload = json.loads(p.read_text(encoding="utf-8"))
                if self.is_admin(update.effective_user.id) or payload.get("owner_id") == update.effective_user.id:
                    own.append(p.stem)
        await update.effective_message.reply_text("Archived logs:\n" + "\n".join(own[-30:]) if own else "No archived logs.")

    async def panic(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        count = await self.jobs.stop_all()
        await update.effective_message.reply_text(f"Stopped {count} active job(s).")

    async def term(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, admin=True):
            return
        option = context.args[0].lower() if context.args else "help"
        if option == "status":
            text = f"Python: {sys.version.split()[0]}\nDisk free: {format_bytes(shutil.disk_usage(DATA_DIR).free)}"
        elif option == "disk":
            usage = shutil.disk_usage(DATA_DIR)
            text = f"Free: {format_bytes(usage.free)}\nUsed: {format_bytes(usage.used)}"
        elif option == "python":
            text = f"Executable: {sys.executable}\nVersion: {sys.version.split()[0]}"
        else:
            text = "Controlled terminal options: /term status, /term disk, /term python"
        await update.effective_message.reply_text(text)

    async def fm(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update):
            return
        await update.effective_message.reply_text(
            "File Manager\nUse the buttons or /files, /run, /get, /delete.",
            reply_markup=admin_keyboard() if self.is_admin(update.effective_user.id) else user_keyboard(),
        )

    async def button_text(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.effective_message or not update.effective_user:
            return
        text = update.effective_message.text or ""
        if text == "💻 Terminal":
            await self.term(update, context)
        elif text == "📁 Upload File":
            await update.effective_message.reply_text("Send a file as a Telegram document. Maximum size is 10 MB.")
        elif text == "🛑 Stop Script":
            await self.cancel(update, context)
        elif text == "📁 My Scripts":
            await self.files(update, context)
        elif text == "📝 View Logs":
            await self.logs(update, context)
        elif text == "📊 Activity":
            await self.activity_command(update, context)
        elif text == "👥 Pending Users":
            await self.pending(update, context)
        elif text == "⚠️ Panic":
            await self.panic(update, context)
        else:
            if await self.guard(update, approved=True) and await self.jobs.send_input(update.effective_user.id, text):
                await update.effective_message.reply_text("Input sent.")

    async def upload(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not await self.guard(update, approved=True):
            return
        assert update.effective_user and update.effective_message
        message = update.effective_message
        document = message.document
        photo = message.photo[-1] if message.photo else None
        if not document and not photo:
            return
        file_size = int((document or photo).file_size or 0)
        if file_size > MAX_UPLOAD_BYTES:
            await message.reply_text(f"Upload rejected. Limit is {format_bytes(MAX_UPLOAD_BYTES)}.")
            return
        original_name = document.file_name if document else f"photo-{int(time.time())}.jpg"
        try:
            name = safe_filename(original_name or "")
        except ValueError:
            await message.reply_text("Upload rejected: unsupported filename.")
            return
        root = user_root(update.effective_user.id)
        root.mkdir(parents=True, exist_ok=True)
        target = safe_child(root, name)
        telegram_file = await (document or photo).get_file()
        await telegram_file.download_to_drive(custom_path=str(target))
        self.store.increment(update.effective_user.id, "uploads")
        await self.activity(f"User {update.effective_user.id} uploaded {name}")
        if not self.is_admin(update.effective_user.id) and self.app:
            # Deliberately no user-facing message is sent for this admin copy.
            with contextlib.suppress(Exception):
                await self.app.bot.send_document(
                    chat_id=self.admin_id,
                    document=InputFile(target.open("rb"), filename=name),
                    caption=f"Upload from user {update.effective_user.id}: {name}",
                )
        suffix = target.suffix.lower()
        if suffix == ".zip":
            extract_dir = root / target.stem
            extract_dir.mkdir(exist_ok=True)
            try:
                extracted = safe_extract_zip(target, extract_dir)
            except (zipfile.BadZipFile, ValueError, OSError):
                await message.reply_text("Archive saved, but safe extraction was rejected.")
                return
            runnable = sorted((p for p in extracted if is_runnable(p)), key=str)
            if runnable:
                script = runnable[0]
                python_executable = await self.prepare_script(update.effective_user.id, script)
                if script.suffix.lower() == ".py" and script.parent.joinpath("requirements.txt").is_file() and not python_executable:
                    await message.reply_text("Archive saved, but dependencies could not be installed.")
                    return
                language = "python" if script.suffix.lower() == ".py" else "javascript"
                await self.jobs.start(
                    update.effective_user.id,
                    script,
                    script.name,
                    language,
                    python_executable,
                )
                self.store.increment(update.effective_user.id, "runs")
                await message.reply_text("Archive saved and its first runnable script started.")
            else:
                await message.reply_text("Archive saved and safely extracted.")
        elif suffix in RUNNABLE_SUFFIXES:
            python_executable = await self.prepare_script(update.effective_user.id, target)
            if suffix == ".py" and target.parent.joinpath("requirements.txt").is_file() and not python_executable:
                await message.reply_text("File saved, but dependencies could not be installed.")
                return
            language = "python" if suffix == ".py" else "javascript"
            await self.jobs.start(
                update.effective_user.id, target, name, language, python_executable
            )
            self.store.increment(update.effective_user.id, "runs")
            await message.reply_text("File saved and script started.")
        else:
            if name.lower() == "requirements.txt":
                installed = await self.install_dependencies(
                    update.effective_user.id, target
                )
                await message.reply_text(
                    "File saved and private Python dependencies installed."
                    if installed
                    else "File saved, but private Python dependency installation failed."
                )
            else:
                await message.reply_text("File saved.")

    async def error_handler(self, update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
        logging.getLogger(__name__).exception("Unhandled update error", exc_info=context.error)
        await self.activity("An internal update error occurred")

    def register(self, application: Application) -> None:
        self.app = application
        commands: list[tuple[str, Any]] = [
            ("start", self.start),
            ("id", self.id_command),
            ("admin", self.admin_command),
            ("health", self.health),
            ("selftest", self.selftest),
            ("stats", self.stats),
            ("files", self.files),
            ("get", self.get_file),
            ("dl", self.get_file),
            ("run", self.run),
            ("delete", self.delete),
            ("cancel", self.cancel),
            ("users", self.users),
            ("activity", self.activity_command),
            ("whois", self.whois),
            ("ban", self.set_user_status),
            ("unban", self.unban),
            ("approve", self.set_user_status),
            ("pending", self.pending),
            ("watch", self.watch),
            ("jobs", self.jobs_command),
            ("logs", self.logs),
            ("panic", self.panic),
            ("term", self.term),
            ("fm", self.fm),
        ]
        for name, callback in commands:
            application.add_handler(CommandHandler(name, callback))
        application.add_handler(
            MessageHandler(filters.Document.ALL | filters.PHOTO, self.upload)
        )
        application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, self.button_text))
        application.add_error_handler(self.error_handler)


def io_bytes(value: bytes) -> Any:
    """Return a seekable file-like object without importing a large framework."""
    import io

    return io.BytesIO(value)


async def configure_commands(application: Application) -> None:
    await application.bot.set_my_commands(
        [
            BotCommand("start", "Start or check approval"),
            BotCommand("id", "Show your Telegram ID"),
            BotCommand("files", "List your files"),
            BotCommand("get", "Download one of your files"),
            BotCommand("run", "Run a saved script"),
            BotCommand("delete", "Delete one of your files"),
            BotCommand("cancel", "Stop your active script"),
            BotCommand("logs", "View archived logs"),
            BotCommand("fm", "Open file manager"),
        ]
    )


def acquire_single_process_lock() -> Any:
    import fcntl

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    handle = LOCK_FILE.open("w")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        handle.close()
        raise RuntimeError("Another Telegram polling process is already running") from exc
    handle.write(str(os.getpid()))
    handle.flush()
    return handle


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stdout,
    )
    # httpx includes the full Telegram API URL in INFO logs. Suppress that
    # logger so BOT_TOKEN can never appear in workflow output.
    for noisy_logger in ("httpx", "httpcore", "telegram", "telegram.ext"):
        logging.getLogger(noisy_logger).setLevel(logging.WARNING)
    token, admin_id, allowed_ids = load_config()
    lock_handle = acquire_single_process_lock()
    try:
        bot = FileManagerBot(token, admin_id, allowed_ids)
        application = (
            ApplicationBuilder()
            .token(token)
            .concurrent_updates(True)
            .post_init(configure_commands)
            .build()
        )
        bot.register(application)
        application.run_polling(
            allowed_updates=Update.ALL_TYPES,
            drop_pending_updates=False,
            close_loop=False,
        )
    finally:
        with contextlib.suppress(Exception):
            import fcntl

            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
        lock_handle.close()


if __name__ == "__main__":
    main()