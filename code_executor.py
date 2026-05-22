"""
code_executor.py — Sandboxed code execution engine.

Security model (layered):
  1. Master kill switch  — code_exec_enabled=false blocks everything instantly
  2. Language allowlist  — only explicitly permitted languages can run
  3. Blocked modules     — Python import hook prevents loading dangerous modules
  4. AST static analysis — warns before execution (exec/eval, unsafe imports)
  5. Subprocess isolation — code runs in a child process, not in-process
  6. Environment scrub   — API keys and secrets stripped from child env
  7. Timeout             — hard wall-clock kill via subprocess timeout
  8. Output cap          — stdout/stderr truncated at configurable byte limit
  9. POSIX resource caps — RLIMIT_AS (memory) + RLIMIT_CPU on Linux/macOS

All settings are live-reloadable via update_settings() without restarting.
"""
from __future__ import annotations

import ast
import logging
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

# ── Language → runtime binary mapping ────────────────────────────────────────

_LANGUAGE_COMMANDS: dict[str, list[str]] = {
    "python":     [sys.executable],
    "python3":    [sys.executable],
    "javascript": ["node"],
    "js":         ["node"],
    "typescript": ["ts-node"],
    "ts":         ["ts-node"],
    "bash":       ["bash"],
    "sh":         ["sh"],
}

# Infer language from script file extension
_EXT_TO_LANGUAGE: dict[str, str] = {
    ".py":   "python",
    ".js":   "javascript",
    ".ts":   "typescript",
    ".sh":   "bash",
    ".bash": "bash",
    ".mjs":  "javascript",
}

# These are always blocked regardless of settings — no override possible
_ALWAYS_BLOCKED_MODULES: frozenset[str] = frozenset({
    "ctypes", "cffi", "cython",
})

# Builtins that warrant a warning in AST analysis
_DANGEROUS_BUILTINS: frozenset[str] = frozenset({
    "exec", "eval", "compile", "__import__",
})

# Env var prefixes to strip from the child process environment
_SENSITIVE_PREFIXES: tuple[str, ...] = (
    "API_KEY", "APIKEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD",
    "ANTHROPIC", "OPENAI", "AWS_", "AZURE_", "GCP_", "GOOGLE_CLOUD",
    "SLACK_", "TWILIO_", "SENDGRID_", "STRIPE_", "GITHUB_TOKEN",
    "PRIVATE_KEY", "CLIENT_SECRET", "DATABASE_URL", "DB_PASS",
)


# ── Custom exceptions ─────────────────────────────────────────────────────────

class ExecutionDisabledError(Exception):
    """Raised when code_exec_enabled=false."""

class LanguageNotAllowedError(Exception):
    """Raised when requested language is not in the allowlist."""

class SecurityViolation(Exception):
    """Raised when code contains a hard-blocked pattern."""


# ── Core executor ─────────────────────────────────────────────────────────────

class CodeExecutor:
    """
    Thread-safe (all methods are blocking/synchronous; callers wrap in
    asyncio.to_thread) sandboxed code execution engine.
    """

    def __init__(self) -> None:
        self._enabled: bool = True
        self._timeout_s: int = 30
        self._allowed_languages: set[str] = {
            "python", "python3", "javascript", "js", "typescript", "ts", "bash", "sh"
        }
        self._max_output_bytes: int = 64 * 1024
        self._blocked_modules: set[str] = set(_ALWAYS_BLOCKED_MODULES)
        self._allow_network: bool = True
        self._working_dir: Optional[str] = None
        self._memory_limit_mb: int = 256

    # ── Settings ──────────────────────────────────────────────────────────

    def update_settings(self, settings: dict) -> None:
        """Apply live settings from the orchestrator. Safe to call at any time."""

        self._enabled = str(settings.get("code_exec_enabled", "true")).lower() \
            not in ("false", "0", "no")

        try:
            self._timeout_s = min(max(int(settings.get("code_exec_timeout_s", 30)), 1), 300)
        except (TypeError, ValueError):
            self._timeout_s = 30

        raw_langs = settings.get("code_exec_allowed_languages", "python,python3,javascript,js,typescript,ts,bash,sh")
        if raw_langs:
            self._allowed_languages = {
                ln.strip().lower() for ln in raw_langs.split(",") if ln.strip()
            }
        else:
            self._allowed_languages = {
                "python", "python3", "javascript", "js", "typescript", "ts", "bash", "sh"
            }

        try:
            self._max_output_bytes = max(
                int(settings.get("code_exec_max_output_kb", 64)), 1
            ) * 1024
        except (TypeError, ValueError):
            self._max_output_bytes = 64 * 1024

        raw_blocked = settings.get("code_exec_blocked_modules", "")
        user_blocked = {m.strip() for m in raw_blocked.split(",") if m.strip()} \
            if raw_blocked else set()
        self._blocked_modules = user_blocked | _ALWAYS_BLOCKED_MODULES

        self._allow_network = str(settings.get("code_exec_allow_network", "true")).lower() \
            not in ("false", "0", "no")
        if not self._allow_network:
            # Block common network modules when network is disabled
            self._blocked_modules.update({
                "socket", "ssl", "urllib", "urllib2", "urllib3",
                "requests", "httpx", "aiohttp", "http", "ftplib",
                "smtplib", "imaplib", "telnetlib", "xmlrpc",
            })

        try:
            self._memory_limit_mb = max(int(settings.get("code_exec_memory_limit_mb", 256)), 32)
        except (TypeError, ValueError):
            self._memory_limit_mb = 256

        raw_wd = settings.get("code_exec_working_dir", "").strip()
        self._working_dir = raw_wd if raw_wd else None

        logger.info(
            "CodeExecutor updated: enabled=%s timeout=%ds languages=%s "
            "blocked_modules=%d network=%s memory_limit=%dMB",
            self._enabled, self._timeout_s, sorted(self._allowed_languages),
            len(self._blocked_modules), self._allow_network, self._memory_limit_mb,
        )

    # ── Public API ────────────────────────────────────────────────────────

    def execute_code(
        self,
        code: str,
        language: str = "python",
        stdin: str = "",
        args: Optional[list] = None,
        timeout_s: Optional[int] = None,
    ) -> dict[str, Any]:
        """
        Execute a code string in the requested language.

        Returns a result dict with: stdout, stderr, exit_code,
        execution_time_ms, language, truncated, warnings, success.
        """
        self._assert_enabled()
        lang = self._resolve_language(language)

        cmd_base = _LANGUAGE_COMMANDS[lang]
        self._assert_runtime_available(lang, cmd_base[0])

        # Static analysis (Python only)
        warnings = self._check_python_safety(code) if lang in ("python", "python3") else []

        # Wrap Python code with import blocker
        exec_code = self._wrap_python(code) if lang in ("python", "python3") else code

        effective_timeout = self._cap_timeout(timeout_s)
        return self._run_in_subprocess(
            code=exec_code,
            cmd_base=cmd_base,
            language=lang,
            stdin=stdin,
            args=list(args or []),
            timeout_s=effective_timeout,
            warnings=warnings,
        )

    def run_script(
        self,
        path: str,
        language: Optional[str] = None,
        stdin: str = "",
        args: Optional[list] = None,
        timeout_s: Optional[int] = None,
    ) -> dict[str, Any]:
        """
        Execute an existing script file directly.  Language can be inferred
        from the file extension or specified explicitly.
        """
        self._assert_enabled()

        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Script not found: {p}")
        if not p.is_file():
            raise IsADirectoryError(f"Path is a directory: {p}")

        lang_str = language or _EXT_TO_LANGUAGE.get(p.suffix.lower())
        if not lang_str:
            raise ValueError(
                f"Cannot infer language from extension '{p.suffix}'. "
                "Specify the language parameter explicitly."
            )
        lang = self._resolve_language(lang_str)
        cmd_base = _LANGUAGE_COMMANDS[lang]
        self._assert_runtime_available(lang, cmd_base[0])

        warnings = self._check_python_safety(p.read_text(errors="replace")) \
            if lang in ("python", "python3") else []

        effective_timeout = self._cap_timeout(timeout_s)
        cmd = cmd_base + [str(p)] + list(args or [])
        return self._run_command(
            cmd=cmd,
            stdin=stdin,
            timeout_s=effective_timeout,
            language=lang,
            warnings=warnings,
        )

    def list_runtimes(self) -> dict[str, Any]:
        """Return which allowed languages have their runtime available on PATH."""
        runtimes = {}
        seen: set[str] = set()
        for lang in sorted(self._allowed_languages):
            cmd = _LANGUAGE_COMMANDS.get(lang)
            if cmd:
                binary = cmd[0]
                if binary not in seen:
                    seen.add(binary)
                    path = shutil.which(binary)
                    runtimes[lang] = {
                        "binary": binary,
                        "available": bool(path),
                        "path": path or "",
                    }
        return {
            "enabled": self._enabled,
            "allowed_languages": sorted(self._allowed_languages),
            "runtimes": runtimes,
            "timeout_s": self._timeout_s,
            "max_output_kb": self._max_output_bytes // 1024,
            "allow_network": self._allow_network,
            "blocked_modules": sorted(self._blocked_modules),
            "platform": platform.system(),
        }

    # ── Helpers ───────────────────────────────────────────────────────────

    def _assert_enabled(self) -> None:
        if not self._enabled:
            raise ExecutionDisabledError(
                "Code execution is currently disabled. "
                "Enable it via the orchestrator dashboard "
                "(set code_exec_enabled = true in agent settings)."
            )

    def _resolve_language(self, language: str) -> str:
        lang = language.lower().strip()
        if lang not in self._allowed_languages:
            raise LanguageNotAllowedError(
                f"Language '{lang}' is not in the allowed list: "
                f"{sorted(self._allowed_languages)}. "
                "Update code_exec_allowed_languages in agent settings."
            )
        if lang not in _LANGUAGE_COMMANDS:
            raise LanguageNotAllowedError(
                f"Language '{lang}' is not supported by this agent."
            )
        return lang

    def _assert_runtime_available(self, lang: str, binary: str) -> None:
        if not shutil.which(binary):
            raise RuntimeError(
                f"Runtime '{binary}' for language '{lang}' is not installed or not on PATH."
            )

    def _cap_timeout(self, requested: Optional[int]) -> int:
        if requested is None:
            return self._timeout_s
        return min(max(int(requested), 1), self._timeout_s)

    def _check_python_safety(self, code: str) -> list[str]:
        """
        AST-based static analysis.  Returns a list of human-readable warnings.
        Does NOT block execution — warnings are included in the result dict so
        callers can decide how to handle them.
        """
        warnings_out: list[str] = []
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            return [f"SyntaxError: {exc}"]

        for node in ast.walk(tree):
            # Dangerous builtin calls
            if isinstance(node, ast.Call):
                func = node.func
                name: Optional[str] = None
                if isinstance(func, ast.Name):
                    name = func.id
                elif isinstance(func, ast.Attribute):
                    name = func.attr
                if name and name in _DANGEROUS_BUILTINS:
                    warnings_out.append(f"Use of '{name}()' detected — may execute arbitrary code")

            # Import statements
            if isinstance(node, ast.Import):
                for alias in node.names:
                    base = alias.name.split(".")[0]
                    if base in self._blocked_modules:
                        warnings_out.append(
                            f"Import of blocked module '{base}' — will raise ImportError at runtime"
                        )

            if isinstance(node, ast.ImportFrom):
                if node.module:
                    base = node.module.split(".")[0]
                    if base in self._blocked_modules:
                        warnings_out.append(
                            f"Import of blocked module '{base}' — will raise ImportError at runtime"
                        )

        return warnings_out

    def _wrap_python(self, code: str) -> str:
        """
        Prepend an import-blocking wrapper to Python source code.
        The wrapper installs a custom __import__ that raises ImportError for
        any module in the blocked list.
        """
        if not self._blocked_modules:
            return code

        blocked_repr = repr(frozenset(self._blocked_modules))
        header = f"""\
import builtins as _ce_builtins
_ce_blocked = {blocked_repr}
_ce_real_import = _ce_builtins.__import__

def _ce_safe_import(name, globals=None, locals=None, fromlist=(), level=0, _blocked=_ce_blocked, _real=_ce_real_import):
    base = name.split('.')[0]
    if base in _blocked:
        raise ImportError(
            f"Module '{{name}}' is blocked by the code execution policy."
        )
    return _real(name, globals, locals, fromlist, level)

_ce_builtins.__import__ = _ce_safe_import
del _ce_builtins, _ce_blocked, _ce_real_import
# ── user code ──────────────────────────────────────────────────────────────
"""
        return header + code

    def _run_in_subprocess(
        self,
        code: str,
        cmd_base: list[str],
        language: str,
        stdin: str,
        args: list[str],
        timeout_s: int,
        warnings: list[str],
    ) -> dict[str, Any]:
        """Write code to a temp file, then execute it."""
        ext_map = {
            "python": ".py", "python3": ".py",
            "javascript": ".js", "js": ".js",
            "typescript": ".ts", "ts": ".ts",
            "bash": ".sh", "sh": ".sh",
        }
        ext = ext_map.get(language, ".txt")

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=ext, delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(code)
            tmp_path = tmp.name

        try:
            cmd = cmd_base + [tmp_path] + args
            return self._run_command(
                cmd=cmd, stdin=stdin,
                timeout_s=timeout_s, language=language, warnings=warnings,
            )
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def _run_command(
        self,
        cmd: list[str],
        stdin: str,
        timeout_s: int,
        language: str,
        warnings: list[str],
    ) -> dict[str, Any]:
        """Execute a command, capture output, enforce resource limits."""
        env = self._sanitized_env()
        cwd = self._working_dir or tempfile.gettempdir()
        Path(cwd).mkdir(parents=True, exist_ok=True)

        # POSIX resource limits — Linux and macOS only
        preexec_fn = None
        if platform.system() in ("Linux", "Darwin"):
            mem_limit = self._memory_limit_mb * 1024 * 1024
            cpu_limit = timeout_s + 5  # slightly above wall-clock timeout
            def _set_limits():
                import resource
                try:
                    resource.setrlimit(resource.RLIMIT_AS, (mem_limit, mem_limit))
                except (ValueError, resource.error):
                    pass  # some systems don't allow RLIMIT_AS
                try:
                    resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
                except (ValueError, resource.error):
                    pass
            preexec_fn = _set_limits

        t0 = time.monotonic()
        truncated = False

        try:
            proc = subprocess.run(
                cmd,
                input=stdin.encode("utf-8") if stdin else None,
                capture_output=True,
                timeout=timeout_s,
                env=env,
                cwd=cwd,
                preexec_fn=preexec_fn,
            )
            elapsed_ms = (time.monotonic() - t0) * 1000

            stdout_raw = proc.stdout
            stderr_raw = proc.stderr

            if len(stdout_raw) > self._max_output_bytes:
                stdout_raw = stdout_raw[:self._max_output_bytes]
                truncated = True
            if len(stderr_raw) > self._max_output_bytes:
                stderr_raw = stderr_raw[:self._max_output_bytes]
                truncated = True

            return {
                "stdout":             stdout_raw.decode("utf-8", errors="replace"),
                "stderr":             stderr_raw.decode("utf-8", errors="replace"),
                "exit_code":          proc.returncode,
                "execution_time_ms":  round(elapsed_ms, 1),
                "language":           language,
                "truncated":          truncated,
                "warnings":           warnings,
                "success":            proc.returncode == 0,
                "timed_out":          False,
            }

        except subprocess.TimeoutExpired:
            elapsed_ms = (time.monotonic() - t0) * 1000
            return {
                "stdout":             "",
                "stderr":             f"Execution timed out after {timeout_s}s",
                "exit_code":          -1,
                "execution_time_ms":  round(elapsed_ms, 1),
                "language":           language,
                "truncated":          False,
                "warnings":           warnings,
                "success":            False,
                "timed_out":          True,
            }

    def _sanitized_env(self) -> dict[str, str]:
        """
        Build a clean child environment:
        - Keep PATH, locale, TMPDIR so runtimes work correctly
        - Strip anything that looks like a secret / API key
        """
        clean: dict[str, str] = {}
        for key, val in os.environ.items():
            upper = key.upper()
            if any(upper == p or upper.startswith(p) for p in _SENSITIVE_PREFIXES):
                continue
            clean[key] = val
        return clean
