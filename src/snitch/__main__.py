"""`python -m snitch` is the same command as `snitch`."""
import sys

from snitch.cli import main

sys.exit(main())
