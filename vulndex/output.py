"""Everything the command line writes."""

import os
import sys


def configure_streams() -> None:
    """Send UTF-8 without line-end translation to files and pipes. Terminals are left alone.

    Only the command entry points call this, so importing VulnDex never changes global streams.
    """
    for stream, newline in ((sys.stdout, ''), (sys.stderr, None)):
        if hasattr(stream, 'reconfigure') and not stream.isatty():
            stream.reconfigure(encoding='utf-8', newline=newline)
        elif hasattr(stream, 'reconfigure'):
            stream.reconfigure(errors='replace')


def write_report(text: str) -> None:
    # CSV already ends every row with CRLF. An extra line feed would be an empty record.
    try:
        sys.stdout.write(text if text.endswith('\r\n') else text + '\n')
        sys.stdout.flush()
    except BrokenPipeError:
        # The reader, such as "head", is gone. Python would fail again when it flushes at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)


def note(message: str) -> None:
    print(message, file=sys.stderr)
