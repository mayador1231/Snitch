"""`python -m snitch` is the same command as `snitch`."""
import sys

try:
    from snitch.cli import main
except ModuleNotFoundError as e:
    if e.name != "yaml":
        raise
    print("Snitch is not installed for this Python. In Snitch's folder run:\n"
          "  uv tool install --editable . --python 3.12\n"
          "Then start it with: snitch", file=sys.stderr)
    sys.exit(1)

sys.exit(main())
