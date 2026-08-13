---
name: Python package setup
description: Replit-specific Python runtime and dependency installation behavior.
---

Use the managed Python tooling before installing project dependencies. The base Python image may be immutable or may not include pip; activating a managed Python tools module makes the project's Python package installer available.

**Why:** Direct installation into the immutable base interpreter can fail with an externally-managed-environment error, even when Python itself is present.

**How to apply:** Check available Python modules, activate a Python tools module when pip is unavailable, then install from the project's requirements file through the managed package flow.