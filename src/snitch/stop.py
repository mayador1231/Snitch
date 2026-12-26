"""Stopping a run the start screen began: after Stop no attempt and no model request starts."""
import threading

_local = threading.local()
gave_up = threading.Event()  # a second Ctrl+C left work behind: the process must not wait for it


class RunStopped(BaseException):
    """BaseException, so that no `except Exception` records a stopped attempt as a failed one.
    summary: what had finished, or None."""

    def __init__(self, summary=None):
        super().__init__("the run was stopped")
        self.summary = summary
        self.path = None  # where the incomplete report goes; set by the command
        self.partial = None  # the run's partial file, to remove once that report is saved or declined


class ProviderRejecting(RunStopped):
    """The run stopped itself: the provider rejected too many attempts in a row."""

    def __init__(self, summary=None, requests_sent=0):
        super().__init__(summary)
        self.requests_sent = requests_sent


class Control:
    """One run's flags. stop: start nothing new. force: stop waiting for what is already running.
    outer: a control whose stop also stops this one, at once."""

    def __init__(self, outer: "Control | None" = None):
        self.outer = outer
        self.stop, self.force = threading.Event(), threading.Event()


def bind(control: Control | None) -> None:
    """Make `control` this worker thread's. Per thread, so a later run cannot re-open an abandoned one."""
    _local.control = control


def current() -> Control | None:
    return getattr(_local, "control", None)


def check(control: Control | None = None) -> None:
    control = control or current()
    while control is not None:
        if control.stop.is_set():
            raise RunStopped
        control = control.outer
