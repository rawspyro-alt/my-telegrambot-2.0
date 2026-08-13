# Telegram File Manager + Script Runner

A Replit-hosted Telegram bot for approved users to upload private files and run trusted Python or JavaScript scripts with controlled job management.

## Run & Operate

- `python3 bot.py` — run the Telegram polling bot
- `python3 -m pytest -q` — run the Python tests
- `python3 -m py_compile bot.py` — syntax check
- Replit Secrets required: `BOT_TOKEN`, `ADMIN_ID`, `ALLOWED_TELEGRAM_USER_ID`
- Optional environment settings: `EXECUTION_TIMEOUT`, `INPUT_TIMEOUT`, `MAX_UPLOAD_MB`

## Stack

- Python 3.11, `python-telegram-bot`, `python-dotenv`, and pytest
- Telegram long polling through the Replit-managed `Telegram Bot` workflow
- JSON approval state plus per-user filesystem storage under `data/`
- Async subprocess execution with concurrent jobs and streamed stdout

## Where things live

- `bot.py` — bot handlers, access control, storage, archive safety, job runner, and startup lock
- `test_bot.py` — security and lifecycle helper tests
- `requirements.txt` — Python dependencies
- `.env.example` — secret names and optional settings; values belong in Replit Secrets
- `data/users/<telegram-user-id>/` — private user files and optional private Python virtual environment
- `data/logs/` — archived safe stdout logs and internal runner logs

## Architecture decisions

- Telegram polling is protected by a filesystem lock so only one bot polling process runs.
- User-facing output is sanitized; stderr and runner internals remain in internal logs.
- Python dependencies install into each user's private virtual environment rather than the project interpreter.
- Uploaded ZIP files are checked for traversal and expansion limits before extraction.
- The controlled terminal exposes fixed diagnostics only; it never evaluates arbitrary shell input.

## Product

Users can request approval, manage their own files, download and delete files, run `.py`/`.js` scripts, provide `input()` responses through Telegram, view safe live stdout, stop jobs, and review archived logs. Admins can approve/ban users, inspect activity, receive silent copies of non-admin uploads, manage jobs, and use the controlled terminal.

## User preferences

- Keep all Telegram credentials and IDs in Replit Secrets only.
- Replit hosting and normal Replit sleep are expected; no keep-alive behavior is used.
- Keep a single Telegram polling process.

## Gotchas

- Do not put secret values in `.env.example`, source files, logs, or chat.
- Run the bot through the `Telegram Bot` workflow so it starts on Replit wake/restart.
- Script execution is intended for trusted user uploads; the runner avoids shell interpolation and does not expose bot secrets to child processes.

## Pointers

- See the `pnpm-workspace` skill for workspace structure, TypeScript setup, and package details
