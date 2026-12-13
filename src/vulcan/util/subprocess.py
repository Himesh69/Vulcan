"""
VULCAN Subprocess Utilities

Safe subprocess execution with timeouts, streaming, and error handling.
"""

from __future__ import annotations

import asyncio
import os
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path

from vulcan.util.logging import get_logger

logger = get_logger(__name__)


@dataclass
class SubprocessResult:
    """Result of a subprocess execution."""
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    cmd: list[str] = None

    def __post_init__(self):
        if self.cmd is None:
            self.cmd = []


class SubprocessError(Exception):
    """Raised when subprocess fails unexpectedly."""
    def __init__(self, message: str, result: SubprocessResult):
        super().__init__(message)
        self.result = result


async def run_command(
    cmd: list[str],
    cwd: Path | None = None,
    timeout: int = 300,
    env: dict[str, str] | None = None,
    capture_output: bool = True,
    stream_output: bool = False,
    check: bool = False,
) -> SubprocessResult:
    """
    Run a command asynchronously with timeout and streaming.

    Args:
        cmd: Command and arguments as list
        cwd: Working directory
        timeout: Timeout in seconds
        env: Environment variables (merged with current env)
        capture_output: Capture stdout/stderr
        stream_output: Stream output to logger in real-time
        check: Raise exception on non-zero exit

    Returns:
        SubprocessResult with output and return code
    """
    # Prepare environment
    full_env = {**dict(os.environ), **(env or {})}

    logger.debug("Running command", cmd=" ".join(shlex.quote(c) for c in cmd), cwd=str(cwd) if cwd else None)

    try:
        process = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=cwd,
            env=full_env,
            stdout=asyncio.subprocess.PIPE if capture_output else None,
            stderr=asyncio.subprocess.PIPE if capture_output else None,
        )

        stdout_chunks = []
        stderr_chunks = []

        if stream_output and capture_output:
            # Stream output in real-time
            async def read_stream(stream, chunks, prefix):
                while True:
                    line = await stream.readline()
                    if not line:
                        break
                    decoded = line.decode(errors="replace").rstrip()
                    chunks.append(decoded)
                    logger.debug(f"{prefix}: {decoded}")

            await asyncio.gather(
                read_stream(process.stdout, stdout_chunks, "stdout"),
                read_stream(process.stderr, stderr_chunks, "stderr"),
            )

            stdout = "\n".join(stdout_chunks)
            stderr = "\n".join(stderr_chunks)

            # Wait for process to complete
            try:
                returncode = await asyncio.wait_for(process.wait(), timeout=timeout)
            except TimeoutError:
                process.kill()
                await process.wait()
                return SubprocessResult(
                    returncode=-1,
                    stdout=stdout,
                    stderr=stderr + f"\n[ERROR] Command timed out after {timeout}s",
                    timed_out=True,
                    cmd=cmd,
                )
        else:
            # Use communicate for simpler handling
            try:
                stdout_bytes, stderr_bytes = await asyncio.wait_for(
                    process.communicate(),
                    timeout=timeout,
                )
                stdout = stdout_bytes.decode(errors="replace") if stdout_bytes else ""
                stderr = stderr_bytes.decode(errors="replace") if stderr_bytes else ""
                returncode = process.returncode
            except TimeoutError:
                process.kill()
                await process.wait()
                return SubprocessResult(
                    returncode=-1,
                    stdout="",
                    stderr=f"Command timed out after {timeout}s",
                    timed_out=True,
                    cmd=cmd,
                )

        result = SubprocessResult(
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
            cmd=cmd,
        )

        if check and returncode != 0:
            raise SubprocessError(f"Command failed with exit code {returncode}: {' '.join(cmd)}", result)

        logger.debug("Command completed", returncode=returncode, cmd=" ".join(cmd[:3]))
        return result

    except FileNotFoundError:
        logger.error("Command not found", cmd=cmd[0])
        return SubprocessResult(
            returncode=-1,
            stdout="",
            stderr=f"Command not found: {cmd[0]}",
            cmd=cmd,
        )
    except Exception as e:
        logger.error("Command execution failed", cmd=" ".join(cmd), error=str(e))
        return SubprocessResult(
            returncode=-1,
            stdout="",
            stderr=str(e),
            cmd=cmd,
        )


def run_command_sync(
    cmd: list[str],
    cwd: Path | None = None,
    timeout: int = 300,
    env: dict[str, str] | None = None,
    capture_output: bool = True,
    check: bool = False,
) -> SubprocessResult:
    """
    Synchronous version of run_command.

    Use when async is not available or for simple cases.
    """
    full_env = {**dict(os.environ), **(env or {})}

    logger.debug("Running command (sync)", cmd=" ".join(shlex.quote(c) for c in cmd))

    try:
        result = subprocess.run(
            cmd,
            cwd=cwd,
            env=full_env,
            capture_output=capture_output,
            text=True,
            timeout=timeout,
            check=check,
        )

        return SubprocessResult(
            returncode=result.returncode,
            stdout=result.stdout or "",
            stderr=result.stderr or "",
            cmd=cmd,
        )

    except subprocess.TimeoutExpired as e:
        logger.error("Command timed out (sync)", cmd=" ".join(cmd), timeout=timeout)
        stdout_str = e.stdout.decode(errors="replace") if e.stdout else ""
        stderr_str = e.stderr.decode(errors="replace") if e.stderr else ""
        return SubprocessResult(
            returncode=-1,
            stdout=stdout_str,
            stderr=stderr_str + f"\n[ERROR] Timed out after {timeout}s",
            timed_out=True,
            cmd=cmd,
        )
    except subprocess.CalledProcessError as e:
        if check:
            raise SubprocessError(f"Command failed: {e}", SubprocessResult(
                returncode=e.returncode,
                stdout=e.stdout or "",
                stderr=e.stderr or "",
                cmd=cmd,
            ))
        return SubprocessResult(
            returncode=e.returncode,
            stdout=e.stdout or "",
            stderr=e.stderr or "",
            cmd=cmd,
        )
    except FileNotFoundError:
        logger.error("Command not found (sync)", cmd=cmd[0])
        return SubprocessResult(
            returncode=-1,
            stdout="",
            stderr=f"Command not found: {cmd[0]}",
            cmd=cmd,
        )
    except Exception as e:
        logger.error("Command execution failed (sync)", cmd=" ".join(cmd), error=str(e))
        return SubprocessResult(
            returncode=-1,
            stdout="",
            stderr=str(e),
            cmd=cmd,
        )


