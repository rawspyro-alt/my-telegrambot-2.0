from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

import bot


def test_safe_filename_rejects_traversal() -> None:
    assert bot.safe_filename("hello.py") == "hello.py"
    for name in ("../secret.py", "/tmp/x.py", "a/b.py", "", "..", "."):
        with pytest.raises(ValueError):
            bot.safe_filename(name)


def test_redact_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BOT_TOKEN", "123456:super-secret-token")
    assert "super-secret-token" not in bot.redact_secrets("token=123456:super-secret-token")
    assert "[REDACTED]" in bot.redact_secrets("token=123456:super-secret-token")


def test_public_output_hides_runner_internals() -> None:
    output = (
        "hello\n"
        "Traceback (most recent call last):\n"
        '  File "/home/runner/workspace/data/users/1/a.py", line 1\n'
        "PID: 1234\n"
        "done\n"
    )
    assert bot.public_output(output) == "hello\ndone\n"


def test_safe_zip_extracts_and_rejects_zip_slip(tmp_path: Path) -> None:
    safe_zip = tmp_path / "safe.zip"
    with zipfile.ZipFile(safe_zip, "w") as archive:
        archive.writestr("nested/main.py", "print('ok')")
    destination = tmp_path / "out"
    result = bot.safe_extract_zip(safe_zip, destination)
    assert result == [destination / "nested" / "main.py"]
    assert result[0].read_text() == "print('ok')"

    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as archive:
        archive.writestr("../escape.py", "bad")
    with pytest.raises(ValueError):
        bot.safe_extract_zip(bad_zip, tmp_path / "bad-out")


def test_safe_zip_limits_entries(tmp_path: Path) -> None:
    archive_path = tmp_path / "many.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        for index in range(3):
            archive.writestr(f"{index}.txt", "x")
    with pytest.raises(ValueError):
        bot.safe_extract_zip(archive_path, tmp_path / "out", max_entries=2)


def test_build_command_never_uses_shell() -> None:
    assert bot.build_command("python", Path("/tmp/a.py"))[1] == "-u"
    assert bot.build_command("javascript", Path("/tmp/a.js")) == ["node", "/tmp/a.js"]
    with pytest.raises(ValueError):
        bot.build_command("shell", Path("/tmp/a"))


def test_build_command_can_use_private_python(tmp_path: Path) -> None:
    private_python = tmp_path / ".venv" / "bin" / "python"
    assert bot.build_command("python", Path("main.py"), private_python) == [
        str(private_python),
        "-u",
        "main.py",
    ]


def test_user_store_persists_status(tmp_path: Path) -> None:
    store = bot.UserStore(tmp_path / "state.json")

    class User:
        id = 42
        username = "person"
        first_name = "Test"
        last_name = "User"

    assert store.touch(User(), {42}) == "approved"
    store.set_status(42, "banned")
    reloaded = bot.UserStore(tmp_path / "state.json")
    assert reloaded.status(42) == "banned"
    state = json.loads((tmp_path / "state.json").read_text())
    assert state["users"]["42"]["username"] == "person"