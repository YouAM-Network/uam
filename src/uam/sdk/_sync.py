"""Background thread event loop for sync wrappers (SDK-04).

Provides _run_sync() which bridges async coroutines into synchronous
calling contexts without "event loop already running" errors.

Every sync call runs on one event loop, kept in a background daemon thread
for the life of the process.  An agent's connection lives on the loop that
opened it: a WebSocket's reader is a task on that loop, so ``connect_sync()``
followed by ``send_sync()`` needs both on the same loop.  (A fresh
``asyncio.run()`` per call ended the first loop, which cancelled the reader
and closed the socket under the agent: QA-001.)

The thread is a daemon, so it never holds the process open; ``close_sync()``
closes what an agent opened on it (its databases and its connection).
"""

from __future__ import annotations

import asyncio
import os
import threading
from typing import Coroutine, TypeVar

T = TypeVar("T")

_loop: asyncio.AbstractEventLoop | None = None
_thread: threading.Thread | None = None
_pid: int | None = None
_lock = threading.Lock()


def _get_loop() -> asyncio.AbstractEventLoop:
    """Get or create the background event loop running in a daemon thread."""
    global _loop, _thread, _pid
    with _lock:
        # A forked child inherits the loop object but not the thread running it.
        if (
            _loop is None
            or _loop.is_closed()
            or _pid != os.getpid()
            or _thread is None
            or not _thread.is_alive()
        ):
            _loop = asyncio.new_event_loop()
            _thread = threading.Thread(
                target=_loop.run_forever, name="uam-sdk-sync-loop", daemon=True
            )
            _thread.start()
            _pid = os.getpid()
    return _loop


def _run_sync(coro: Coroutine[..., ..., T]) -> T:
    """Run an async coroutine from synchronous code, on the shared loop.

    Works whether or not the calling thread has a loop running (Jupyter, an
    async app calling a sync helper).  Exceptions from the coroutine are
    raised here.  Interrupting the wait (Ctrl-C) cancels the coroutine.
    """
    loop = _get_loop()
    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is loop:
        # Waiting here would block the loop the coroutine needs.
        coro.close()
        raise RuntimeError(
            "A sync method was called from the SDK's own event loop; await the async method instead."
        )

    future = asyncio.run_coroutine_threadsafe(coro, loop)
    try:
        return future.result()
    finally:
        if not future.done():
            future.cancel()
