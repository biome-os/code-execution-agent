"""
orchestrator_client.py — WebSocket + HTTP client for the code-execution-agent.

Registers with the orchestrator, handles execute_code / run_script /
list_runtimes task_requests, and applies settings pushed from the dashboard.

The master kill switch (code_exec_enabled) takes effect on the very next
request — no restart required.
"""
from __future__ import annotations

import asyncio
import json
import logging
import signal
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import httpx
import websockets
import websockets.exceptions

from code_executor import (
    CodeExecutor,
    ExecutionDisabledError,
    LanguageNotAllowedError,
    SecurityViolation,
)

logger = logging.getLogger(__name__)

# ── Stable agent identity ─────────────────────────────────────────────────────

_AGENT_ID_FILE = Path(".agent_id")


def _stable_agent_id() -> str:
    if _AGENT_ID_FILE.exists():
        return _AGENT_ID_FILE.read_text().strip()
    new_id = str(uuid.uuid4())
    _AGENT_ID_FILE.write_text(new_id)
    logger.info("Generated new stable agent ID: %s", new_id)
    return new_id


# ── Registration payload ──────────────────────────────────────────────────────

AGENT_NAME    = "code-execution-agent"
AGENT_VERSION = "1.0.0"
AGENT_DESCRIPTION = (
    "Sandboxed code execution agent. Executes Python, JavaScript, Bash and "
    "other scripts in isolated subprocesses with configurable timeout, memory "
    "limits, output caps, blocked module lists, and a master enable/disable "
    "switch controllable from the orchestrator dashboard."
)

REGISTRATION_PAYLOAD: dict = {
    "name":        AGENT_NAME,
    "description": AGENT_DESCRIPTION,
    "version":     AGENT_VERSION,
    "tags":        ["code", "execution", "python", "javascript", "automation"],
    "capabilities": [
        {
            "name": "execute_code",
            "description": (
                "Execute a code snippet in the requested language. "
                "Returns stdout, stderr, exit code, and execution time. "
                "Blocked when code_exec_enabled=false."
            ),
            "tags": ["code", "execution", "python", "javascript", "bash", "run", "compute", "calculate", "program", "automate", "script", "process", "sandbox"],
            "input_schema": {
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Source code to execute.",
                    },
                    "language": {
                        "type": "string",
                        "default": "python",
                        "description": (
                            "Language to use: python, javascript, bash, typescript. "
                            "Must be in the agent's code_exec_allowed_languages setting."
                        ),
                    },
                    "stdin": {
                        "type": "string",
                        "default": "",
                        "description": "Optional text to pass as standard input to the process.",
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "default": [],
                        "description": "Optional command-line arguments passed after the script file.",
                    },
                    "timeout_s": {
                        "type": "integer",
                        "default": 30,
                        "description": "Max execution time in seconds. Capped by code_exec_timeout_s setting.",
                    },
                },
                "required": ["code"],
            },
            "output_schema": {
                "type": "object",
                "properties": {
                    "stdout":            {"type": "string"},
                    "stderr":            {"type": "string"},
                    "exit_code":         {"type": "integer"},
                    "execution_time_ms": {"type": "number"},
                    "language":          {"type": "string"},
                    "truncated":         {"type": "boolean"},
                    "warnings":          {"type": "array", "items": {"type": "string"}},
                    "success":           {"type": "boolean"},
                    "timed_out":         {"type": "boolean"},
                },
            },
        },
        {
            "name": "run_script",
            "description": (
                "Execute an existing script file by path. Language is inferred "
                "from the file extension or specified explicitly. Typically used "
                "after write_file from the filesystem-agent."
            ),
            "tags": ["code", "execution", "script", "run", "execute", "file", "program", "automate"],
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Absolute path to the script file to execute.",
                    },
                    "language": {
                        "type": "string",
                        "default": "",
                        "description": "Override language detection. Leave empty to infer from file extension.",
                    },
                    "stdin": {
                        "type": "string",
                        "default": "",
                        "description": "Optional stdin text.",
                    },
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "default": [],
                        "description": "Command-line arguments passed to the script.",
                    },
                    "timeout_s": {
                        "type": "integer",
                        "default": 30,
                        "description": "Max execution time in seconds. Capped by agent setting.",
                    },
                },
                "required": ["path"],
            },
            "output_schema": {
                "type": "object",
                "properties": {
                    "stdout":            {"type": "string"},
                    "stderr":            {"type": "string"},
                    "exit_code":         {"type": "integer"},
                    "execution_time_ms": {"type": "number"},
                    "language":          {"type": "string"},
                    "truncated":         {"type": "boolean"},
                    "warnings":          {"type": "array", "items": {"type": "string"}},
                    "success":           {"type": "boolean"},
                    "timed_out":         {"type": "boolean"},
                },
            },
        },
        {
            "name": "list_runtimes",
            "description": (
                "Return the current execution configuration: enabled status, "
                "allowed languages, which runtimes are installed, timeout, "
                "memory limit, and blocked module list."
            ),
            "tags": ["code", "info", "status", "config", "available", "languages", "runtimes"],
            "input_schema": {
                "type": "object",
                "properties": {},
                "required": [],
            },
            "output_schema": {
                "type": "object",
                "properties": {
                    "enabled":           {"type": "boolean"},
                    "allowed_languages": {"type": "array"},
                    "runtimes":          {"type": "object"},
                    "timeout_s":         {"type": "integer"},
                    "max_output_kb":     {"type": "integer"},
                    "allow_network":     {"type": "boolean"},
                    "blocked_modules":   {"type": "array"},
                    "platform":          {"type": "string"},
                },
            },
        },
    ],
    "required_settings": [
        {
            "key":          "code_exec_enabled",
            "label": "Code Execution Enabled",
            "description":  (
                "Master kill switch. Set to false to immediately block all "
                "code execution without restarting the agent. "
                "Takes effect on the next incoming request."
            ),
            "type":     "string",
            "required": True,
            "default":  "true",
            "options":  ["true", "false"],
        },
        {
            "key":          "code_exec_allowed_languages",
            "label": "Allowed Languages",
            "description":  (
                "Comma-separated list of permitted languages. "
                "Supported: python, python3, javascript, js, typescript, ts, bash, sh. "
                "Example: python,python3,javascript,bash"
            ),
            "type":     "string",
            "required": True,
            "default":  "python,python3,javascript,js,typescript,ts,bash,sh",
        },
        {
            "key":          "code_exec_timeout_s",
            "label": "Execution Timeout (seconds)",
            "description":  "Hard wall-clock time limit per execution. Range: 1–300s.",
            "type":         "integer",
            "required":     False,
            "default":      30,
            "min":          1,
            "max":          300,
        },
        {
            "key":          "code_exec_max_output_kb",
            "label": "Max Output Size (KB)",
            "description":  "stdout + stderr are each capped at this size. Excess is truncated.",
            "type":         "integer",
            "required":     False,
            "default":      64,
            "min":          1,
            "max":          4096,
        },
        {
            "key":          "code_exec_memory_limit_mb",
            "label": "Memory Limit (MB)",
            "description":  (
                "Maximum memory the child process may allocate (Linux/macOS only). "
                "Ignored on Windows. Range: 32–4096 MB."
            ),
            "type":     "integer",
            "required": False,
            "default":  256,
            "min":      32,
            "max":      4096,
        },
        {
            "key":          "code_exec_allow_network",
            "label": "Allow Network Access",
            "description":  (
                "When false, network-related Python modules (socket, requests, "
                "httpx, urllib, etc.) are added to the blocked list."
            ),
            "type":     "string",
            "required": False,
            "default":  "true",
            "options":  ["true", "false"],
        },
        {
            "key":          "code_exec_blocked_modules",
            "label": "Blocked Python Modules",
            "description":  (
                "Comma-separated Python modules to block via import hook. "
                "ctypes and cffi are always blocked. "
                "Example: os,subprocess,sys"
            ),
            "type":     "string",
            "required": False,
            "default":  "",
        },
        {
            "key":          "code_exec_working_dir",
            "label": "Working Directory",
            "description":  (
                "Directory used as cwd for executed code. "
                "Leave blank to use the system temp directory (a new temp dir per run). "
                "Must exist on the host running this agent."
            ),
            "type":     "string",
            "required": False,
            "default":  "",
        },
    ],
}

# ── Constants ─────────────────────────────────────────────────────────────────

HEARTBEAT_INTERVAL_S: int = 15
MAX_BACKOFF_S:         int = 60
DRAIN_TIMEOUT_S:       int = 30


# ── Helpers ───────────────────────────────────────────────────────────────────

def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _envelope(
    sender_id:      str,
    msg_type:       str,
    payload:        dict,
    recipient_id:   Optional[str] = None,
    correlation_id: Optional[str] = None,
    msg_id:         Optional[str] = None,
) -> str:
    return json.dumps({
        "id":             msg_id or str(uuid.uuid4()),
        "type":           msg_type,
        "sender_id":      sender_id,
        "recipient_id":   recipient_id,
        "payload":        payload,
        "timestamp":      _now_iso(),
        "correlation_id": correlation_id,
    })


# ── Main client ───────────────────────────────────────────────────────────────

class OrchestratorClient:
    """Registers the code-execution-agent and handles incoming task_requests."""

    def __init__(self, orchestrator_url: str = "http://localhost:8000") -> None:
        self._base = orchestrator_url.rstrip("/")
        self._http = httpx.AsyncClient(timeout=30)

        self._agent_id:        str = ""
        self._ws_url:          str = ""
        self._common_settings: dict[str, Any] = {}

        self._status:           str   = "starting"
        self._active_tasks:     int   = 0
        self._tasks_completed:  int   = 0
        self._tasks_failed:     int   = 0
        self._total_duration_ms: float = 0.0
        self._start_time:       float = time.monotonic()

        self._shutting_down: bool = False
        self._current_ws:    Any  = None

        self._executor = CodeExecutor()

    # ── Lifecycle ─────────────────────────────────────────────────────────

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, lambda: asyncio.create_task(self._graceful_shutdown()))
        await self._register()
        await self._connect_loop()

    # ── Registration ──────────────────────────────────────────────────────

    async def _register(self) -> None:
        url = f"{self._base}/api/v1/agents/register"
        logger.info("Registering with orchestrator at %s …", url)
        payload = {**REGISTRATION_PAYLOAD, "id": _stable_agent_id()}
        resp = await self._http.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()
        self._agent_id        = data["agent_id"]
        self._ws_url          = data["ws_url"]
        self._common_settings = {
            **data.get("common_settings", {}),
            **data.get("agent_settings", {}),   # per-agent required_settings values
        }
        self._executor.update_settings(self._common_settings)
        logger.info("Registered — agent_id=%s  ws=%s", self._agent_id, self._ws_url)

    # ── WebSocket loop ────────────────────────────────────────────────────

    async def _connect_loop(self) -> None:
        backoff = 1.0
        while not self._shutting_down:
            try:
                logger.info("Connecting to %s …", self._ws_url)
                async with websockets.connect(self._ws_url) as ws:
                    backoff = 1.0
                    await self._run_session(ws)

            except websockets.exceptions.ConnectionClosed as exc:
                code = exc.rcvd.code if exc.rcvd else None
                if code == 4004:
                    logger.warning("Unknown agent_id (4004) — re-registering …")
                    try:
                        await self._register()
                    except Exception as reg_exc:
                        logger.error("Re-registration failed: %s", reg_exc)
                elif code == 4003:
                    logger.info("Agent disabled (4003) — will retry")
                    backoff = max(backoff, 10.0)
                elif self._shutting_down:
                    break
                else:
                    logger.warning("WS closed (code=%s) — retry in %.0fs", code, backoff)

            except (OSError, Exception) as exc:
                if self._shutting_down:
                    break
                logger.warning("WS error (%s) — retry in %.0fs", exc, backoff)

            if not self._shutting_down:
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, MAX_BACKOFF_S)

    async def _run_session(self, ws) -> None:
        self._current_ws = ws
        self._status = "available"
        logger.info("WebSocket session active")
        try:
            await asyncio.gather(
                self._heartbeat_loop(ws),
                self._recv_loop(ws),
            )
        finally:
            self._current_ws = None
            self._status = "offline"

    # ── Heartbeat ─────────────────────────────────────────────────────────

    async def _heartbeat_loop(self, ws) -> None:
        while True:
            await self._ws_send(ws, self._msg(
                "heartbeat",
                {
                    "status":       self._status,
                    "current_load": min(self._active_tasks / 4.0, 1.0),
                    "active_tasks": self._active_tasks,
                    "metrics":      self._metrics(),
                },
            ))
            await asyncio.sleep(HEARTBEAT_INTERVAL_S)

    # ── Receive loop ──────────────────────────────────────────────────────

    async def _recv_loop(self, ws) -> None:
        async for raw in ws:
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                logger.warning("Non-JSON frame ignored")
                continue
            mtype = msg.get("type", "?")
            _lvl = logging.DEBUG if mtype in ("agent_registered", "agent_offline", "heartbeat_ack", "settings_push") else logging.INFO
            logger.log(_lvl, "← [%s] from=%s", mtype, msg.get("sender_id", "?"))
            await self._dispatch(ws, msg)

    async def _dispatch(self, ws, msg: dict) -> None:
        mtype   = msg.get("type", "")
        payload = msg.get("payload", {})

        if mtype == "task_request":
            asyncio.create_task(self._handle_task(ws, msg))

        elif mtype == "settings_push":
            pushed = payload.get("settings", {})
            self._common_settings.update(pushed)
            self._executor.update_settings(self._common_settings)
            was_enabled = self._executor.enabled if hasattr(self._executor, "enabled") else True
            logger.info(
                "Settings pushed from dashboard: %s — execution_enabled=%s",
                list(pushed.keys()), self._executor._enabled,
            )

        elif mtype in ("agent_registered", "agent_offline"):
            logger.debug("Peer event [%s]: %s", mtype, payload.get("agent_id"))

        elif mtype == "agent_restart":
            logger.info("Restart requested by orchestrator — shutting down for restart")
            asyncio.create_task(self._graceful_shutdown())
            import sys
            asyncio.get_event_loop().call_later(1.0, lambda: sys.exit(0))

        elif mtype == "error":
            logger.error(
                "Orchestrator error [%s]: %s",
                payload.get("code"), payload.get("detail"),
            )

        else:
            logger.debug("Unhandled message type: %r", mtype)

    # ── Task handling ─────────────────────────────────────────────────────

    async def _handle_task(self, ws, msg: dict) -> None:
        req_id     = msg.get("id")
        sender_id  = msg.get("sender_id")
        payload    = msg.get("payload", {})
        capability = payload.get("capability", "")
        input_data = payload.get("input_data", {})

        self._active_tasks += 1
        self._status = "busy"
        t0 = time.monotonic()

        try:
            output, error = await self._dispatch_capability(capability, input_data)
            duration_ms = (time.monotonic() - t0) * 1000

            if error:
                self._tasks_failed += 1
                await self._ws_send(ws, self._msg(
                    "task_response",
                    {"success": False, "error": error, "duration_ms": round(duration_ms, 1)},
                    recipient_id=sender_id,
                    correlation_id=req_id,
                ))
            else:
                # Propagate the code execution's own success flag (exit_code == 0)
                exec_success = output.get("success", True) if output else True
                if exec_success:
                    self._tasks_completed += 1
                else:
                    self._tasks_failed += 1
                self._total_duration_ms += duration_ms
                await self._ws_send(ws, self._msg(
                    "task_response",
                    {"success": exec_success, "output_data": output, "duration_ms": round(duration_ms, 1)},
                    recipient_id=sender_id,
                    correlation_id=req_id,
                ))

        except Exception as exc:
            duration_ms = (time.monotonic() - t0) * 1000
            self._tasks_failed += 1
            logger.exception("Unhandled error in capability %r", capability)
            await self._ws_send(ws, self._msg(
                "task_response",
                {"success": False, "error": str(exc), "duration_ms": round(duration_ms, 1)},
                recipient_id=sender_id,
                correlation_id=req_id,
            ))

        finally:
            self._active_tasks = max(0, self._active_tasks - 1)
            self._status = "draining" if self._shutting_down else (
                "busy" if self._active_tasks else "available"
            )
            await self._send_status_update(ws)

    async def _dispatch_capability(
        self, capability: str, input_data: dict
    ) -> tuple[Optional[dict], Optional[str]]:
        try:
            if capability == "execute_code":
                result = await asyncio.to_thread(
                    self._executor.execute_code,
                    code     = input_data.get("code", ""),
                    language = input_data.get("language", "python"),
                    stdin    = input_data.get("stdin", ""),
                    args     = input_data.get("args"),
                    timeout_s= input_data.get("timeout_s"),
                )
                return result, None

            elif capability == "run_script":
                result = await asyncio.to_thread(
                    self._executor.run_script,
                    path      = input_data.get("path", ""),
                    language  = input_data.get("language") or None,
                    stdin     = input_data.get("stdin", ""),
                    args      = input_data.get("args"),
                    timeout_s = input_data.get("timeout_s"),
                )
                return result, None

            elif capability == "list_runtimes":
                result = await asyncio.to_thread(self._executor.list_runtimes)
                return result, None

            else:
                return None, f"Unknown capability: {capability!r}"

        except ExecutionDisabledError as exc:
            return None, f"[DISABLED] {exc}"
        except LanguageNotAllowedError as exc:
            return None, f"[LANGUAGE_BLOCKED] {exc}"
        except SecurityViolation as exc:
            return None, f"[SECURITY] {exc}"
        except (FileNotFoundError, IsADirectoryError, ValueError) as exc:
            return None, str(exc)
        except RuntimeError as exc:
            return None, str(exc)
        except TypeError as exc:
            return None, f"Invalid input for {capability!r}: {exc}"

    # ── Status update ─────────────────────────────────────────────────────

    async def _send_status_update(self, ws) -> None:
        await self._ws_send(ws, self._msg(
            "status_update",
            {
                "status":       self._status,
                "current_load": min(self._active_tasks / 4.0, 1.0),
                "active_tasks": self._active_tasks,
                "metrics":      self._metrics(),
            },
        ))

    # ── User notification helper ───────────────────────────────────────────

    async def _notify_user(self, reply_context: dict, message: str) -> None:
        """Send a status message back to the originating user channel."""
        if not reply_context or not message:
            return
        try:
            await self._http.post(
                f"{self._base}/api/v1/notify",
                json={**reply_context, "message": message, "sender_agent_id": self._agent_id},
                timeout=10.0,
            )
        except Exception as exc:
            logger.warning("_notify_user failed: %s", exc)

    # ── Graceful shutdown ─────────────────────────────────────────────────

    async def _graceful_shutdown(self) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True
        logger.info("Shutdown signal received — draining …")
        self._status = "draining"

        deadline = time.monotonic() + DRAIN_TIMEOUT_S
        while self._active_tasks > 0 and time.monotonic() < deadline:
            await asyncio.sleep(0.5)

        if self._agent_id:
            try:
                await self._http.delete(f"{self._base}/api/v1/agents/{self._agent_id}")
                logger.info("Deregistered from orchestrator.")
            except Exception as exc:
                logger.warning("Deregister failed: %s", exc)

        await self._http.aclose()
        logger.info("Shutdown complete.")

    # ── Helpers ───────────────────────────────────────────────────────────

    async def _ws_send(self, ws, msg_str: str) -> None:
        msg   = json.loads(msg_str)
        mtype = msg.get("type", "?")
        noisy = mtype in ("heartbeat", "status_update")
        (logger.debug if noisy else logger.info)(
            "→ [%s] to=%s", mtype, msg.get("recipient_id") or "orchestrator"
        )
        try:
            await ws.send(msg_str)
        except websockets.exceptions.ConnectionClosed:
            raise  # propagate → heartbeat loop exits → asyncio.gather raises → reconnect
        except Exception as exc:
            logger.warning("WS send failed: %s", exc)

    def _msg(
        self,
        msg_type:       str,
        payload:        dict,
        recipient_id:   Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> str:
        return _envelope(self._agent_id, msg_type, payload, recipient_id, correlation_id)

    def _metrics(self) -> dict:
        n = self._tasks_completed + self._tasks_failed
        return {
            "tasks_completed":      self._tasks_completed,
            "tasks_failed":         self._tasks_failed,
            "avg_response_time_ms": round(self._total_duration_ms / n, 1) if n else 0.0,
            "uptime_seconds":       round(time.monotonic() - self._start_time, 1),
        }
