from __future__ import annotations

import psutil


def kill_process(pid: int) -> bool:
    try:
        p = psutil.Process(pid)
        p.kill()
        return True
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False


def lower_priority(pid: int) -> bool:
    """
    Best-effort priority reduction (platform dependent).
    """
    try:
        p = psutil.Process(pid)
        if hasattr(p, "nice"):
            # On Windows, nice may map to a limited set of classes.
            p.nice(8)
            return True
        return False
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, ValueError):
        return False


def respond(action: str, pid: int) -> bool:
    if action == "alert":
        return True
    if action == "kill":
        return kill_process(pid)
    if action == "contain":
        # Prototype: contain == lower priority.
        return lower_priority(pid)
    return False

