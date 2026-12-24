"""Replay the checked-in reports in a local terminal. Never opens a SIEM connection."""

import argparse

import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import shlex
import struct
import subprocess
import tempfile
import termios

EXAMPLES = Path(__file__).resolve().parent
BINARY = EXAMPLES.parents[1] / "bin" / "deadair"
ASSETS = EXAMPLES.parent / "assets"
COLS, ROWS = 80, 24


def capture(args, cwd=EXAMPLES):
    """Use an isolated terminal. Only the prompt and typing times are staged."""
    master, slave = pty.openpty()
    try:
        size = struct.pack("HHHH", ROWS, COLS, 0, 0)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, size)
        with subprocess.Popen(
            [BINARY, *args], cwd=cwd, env={"TERM": "xterm-256color"},
            stdin=subprocess.DEVNULL, stdout=slave, stderr=slave,
        ) as proc:
            os.close(slave)
            slave = None
            output = bytearray()
            while True:
                try:
                    block = os.read(master, 4096)
                except OSError as err:
                    if err.errno == errno.EIO:  # Linux PTYs signal EOF this way.
                        break
                    raise
                if not block:
                    break
                output.extend(block)
            if proc.wait():
                raise RuntimeError(output.decode("utf-8", errors="replace"))
            return output.decode("utf-8")
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)


PROMPT = "\033[1;36m$ \033[0m"
HIDE = "\033[?25l"
CLEAR = "\033[2J\033[H\033[?25h"


def replay(*args, cwd=EXAMPLES):
    return shlex.join(["deadair", *args]), capture(args, cwd)


def scale_scan():
    """The first scene is an archived scan. Check its totals against the paired report."""
    folder = EXAMPLES / "scale"
    header, prompt, result, _ = [
        json.loads(line) for line in (folder / "scan.cast").read_text(encoding="utf-8").splitlines()
    ]
    command = "deadair scan --json-out scan.json"
    if (header["width"], header["height"]) != (COLS, ROWS) or prompt[2] != PROMPT + command + "\r\n":
        raise ValueError("Unexpected terminal size or command in scale/scan.cast")
    summary = json.loads((folder / "scan.json").read_text(encoding="utf-8"))["summary"]
    counts = f"{summary['dead_detections']} of {summary['enabled_rules']} rules"
    if counts not in result[2] or f"{summary['sources']} sources" not in result[2]:
        raise ValueError("The original scan and its saved report disagree")
    return command, result[2]


def recordings():
    # Each screen has an optional poster name, a command and its actual terminal output.
    source = replay("inspect", "--source", "logs-windows.sysmon_operational-use1",
                    "scan.json", cwd=EXAMPLES / "scale")
    yield "scale-scan", [("scale-scan", *scale_scan()), ("scale-source", *source)]
    for backend in ("sentinel", "elastic", "opensearch"):
        sentinel = backend == "sentinel"
        name = "sentinel-firewalls" if sentinel else f"{backend}-sysmon"
        before, after = f"{backend}/before.json", f"{backend}/after.json"
        screens = [
            (name, *replay("inspect", before)),
            ("sentinel-recovery" if sentinel else None, *replay("diff", before, after)),
        ]
        if sentinel:
            screens.append(("sentinel-rules", *replay("inspect", "--source", "CommonSecurityLog", after)))
        yield name, screens


def tape(name, screens):
    # Leave a blank row below the last line. Never scroll one case into the next.
    height = max(output.count("\n") + 2 for _, _, output in screens)
    events = [{"version": 2, "width": COLS, "height": height, "title": f"deadair · {name}"}]
    posters = []
    now = 0
    for poster, command, output in screens:
        lines = [f"$ {command}", *re.sub(r"\033\[[0-9;]*m", "", output).splitlines()]
        if height > ROWS or any(len(line) > COLS for line in lines):
            raise ValueError(f"Output no longer fits {COLS} × {ROWS}: {command}")
        events.append([round(now, 3), "o", CLEAR + PROMPT])
        for char in command:
            now += 0.024
            events.append([round(now, 3), "o", char])
        now += 0.14
        events.append([round(now, 3), "o", "\r\n" + output + HIDE])
        if poster:
            posters.append((poster, round(now + 1, 3), len(lines) + 1))
        now += 7
    return "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), posters, height


def render(cast, posters, height, tmp):
    gif = tmp / f"{cast.stem}.gif"
    subprocess.run([
        "agg", "--quiet", "--theme", "dracula", "--font-size", "22",
        "--line-height", "1.23", "--idle-time-limit", "12", "--last-frame-duration", "7",
        cast, gif,
    ], check=True)
    ffmpeg = ["ffmpeg", "-loglevel", "error", "-abort_on", "empty_output", "-nostdin", "-y", "-i", gif]
    pad = "pad=ceil(iw/2)*2+48:ceil(ih/2)*2+32:24:16:0x282a36"
    for name, when, lines in posters:
        # Expand still frames before seeking, then trim only the empty rows at the bottom.
        filters = f"fps=24,crop=iw:ih*{lines}/{height}:0:0,{pad}"
        subprocess.run([*ffmpeg, "-ss", str(when), "-vf", filters, "-frames:v", "1",
                        ASSETS / f"{name}.png"], check=True)
    subprocess.run([
        *ffmpeg, "-vf", f"fps=24,{pad}", "-c:v", "libx264", "-crf", "16",
        "-pix_fmt", "yuv420p", "-movflags", "+faststart", ASSETS / f"{cast.stem}.mp4",
    ], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare terminal output with the saved casts")
    args = parser.parse_args()
    if args.check:
        reports = list((EXAMPLES / "scale").rglob("*.json"))
        size = sum(path.stat().st_size for path in reports)
        print(f"Scale reports · {len(reports)} JSON · {size / 1024:.1f} KiB")
        if size > 1024 * 1024:
            print("Scale reports exceed 1 MiB. Check whether the existing scan can cover this example.")
    with tempfile.TemporaryDirectory() as tmp:
        for name, screens in recordings():
            content, posters, height = tape(name, screens)
            cast = ASSETS / f"{name}.cast"
            if args.check:
                if cast.read_text(encoding="utf-8") != content:
                    raise SystemExit(f"Stale terminal recording: {cast.name}. Run make record-examples.")
            else:
                temp_cast = Path(tmp) / cast.name
                temp_cast.write_text(content, encoding="utf-8")
                render(temp_cast, posters, height, Path(tmp))
                cast.write_text(content, encoding="utf-8")
            print(name, "checked" if args.check else "recorded")


if __name__ == "__main__":
    main()
