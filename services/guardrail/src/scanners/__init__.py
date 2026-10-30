"""Concrete scanner implementations and the shared inference executor.

Model inference is CPU or GPU bound and blocking. To avoid stalling the asyncio
event loop, blocking inference runs inside a shared thread pool executor. The
executor is created lazily so importing this package never spins up threads.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

_executor: ThreadPoolExecutor | None = None


def get_inference_executor(max_workers: int = 4) -> ThreadPoolExecutor:
    """Return the process wide inference thread pool executor.

    Args:
        max_workers: Pool size used the first time the executor is created.

    Returns:
        The shared :class:`ThreadPoolExecutor`.
    """

    global _executor  # noqa: PLW0603 - one inference pool per process, shut down on exit
    if _executor is None:
        _executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="vanllm-inference"
        )
    return _executor


def shutdown_inference_executor() -> None:
    """Shut down the shared executor if it was created."""

    global _executor  # noqa: PLW0603 - one inference pool per process, shut down on exit
    if _executor is not None:
        _executor.shutdown(wait=False)
        _executor = None
