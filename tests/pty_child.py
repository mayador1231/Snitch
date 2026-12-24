"""Run by test_posix_terminal.py. As `job`: a stand-in shell, session leader of a pseudo-terminal, which
starts Snitch as its foreground job. Only this process may read the modes after the end: on macOS the
terminal is gone once its session leader has left. Talks JSON lines over two pipes."""
import json
import os
import signal
import subprocess
import sys
import termios
import time


def job(slave, commands, reports, *child):
    signal.alarm(60)  # whatever happens, this ends, and the terminal with it
    os.login_tty(int(slave))
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)  # so that it can take the terminal back
    before = termios.tcgetattr(0)
    commands, reports = os.fdopen(int(commands)), os.fdopen(int(reports), "w")

    def say(**what):
        now = termios.tcgetattr(0)
        print(json.dumps({**what, "echo": bool(now[3] & termios.ECHO), "same": now == before}),
              file=reports, flush=True)

    p = subprocess.Popen([sys.executable, __file__, "snitch", *child], process_group=0,
                         preexec_fn=lambda: signal.signal(signal.SIGTTOU, signal.SIG_DFL))
    os.tcsetpgrp(0, p.pid)
    say(pid=p.pid)
    while True:
        _, status = os.waitpid(p.pid, os.WUNTRACED)
        os.tcsetpgrp(0, os.getpgrp())
        if not os.WIFSTOPPED(status):
            say(end=os.waitstatus_to_exitcode(status))
            return
        say(stopped=os.WSTOPSIG(status))
        if commands.readline().strip() == "fg":
            os.tcsetpgrp(0, p.pid)
        os.killpg(p.pid, signal.SIGCONT)


def snitch(how="", *_):
    from snitch import cli, posix_terminal, start_screen

    def offline(*a, **k):
        raise OSError("offline")
    if "leak" in how:  # the control: nothing gives the terminal back
        posix_terminal.restore = lambda: None
    if "noclose" in how:  # a way out that skips close(): atexit is the last net
        posix_terminal.single_keys()
        sys.exit(0)
    if "crash" in how:
        def boom(self, action, *a):
            raise RuntimeError("boom")
        start_screen._Screen._key = lambda self: boom(self, "")
    if "run" in how:
        sys.exit(cli.main([], **waiting_target()))
    sys.exit(cli.main([], fetch=offline))


def waiting_target():
    """A ready model and a target whose every call takes a while: no model, no network."""
    from snitch import cli
    from snitch.targets import LocalAgentTarget
    os.environ.update(SNITCH_MODEL="fake:1b", SNITCH_REPEATS="1",
                      SNITCH_AGENT_FILE=os.path.join(os.path.dirname(__file__), "tiny_agent.py"))
    cli.preflight = lambda *a: ("a" * 64, "0.40.19")
    listed = json.dumps({"models": [{"name": "fake:1b", "digest": "a" * 64,
                                     "capabilities": ["completion", "tools"]}]})

    def chat(messages, tools, seed):
        os.write(1, b"\x1b]0;fake-call\x07")  # a window title: seen by the test, not drawn
        time.sleep(0.3)
        return {"reply": "nothing", "tool_calls": []}
    return {"fetch": lambda *a, **k: listed, "sleep": lambda s: None,
            "make_target": lambda settings, defenses, *, agent: LocalAgentTarget(
                settings, defenses, chat_fn=chat, agent=agent)}


if __name__ == "__main__":
    {"job": job, "snitch": snitch}[sys.argv[1]](*sys.argv[2:])
