"""Entry point for `python -m airgap_lock` and `python path/to/airgap_lock`."""
import os
import sys

if sys.version_info < (3, 11):
    print("airgap-lock: error: Python 3.11 or newer is needed", file=sys.stderr)
    sys.exit(2)
if not __package__:  # run as a directory, as the GitHub Action does
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from airgap_lock.cli import main

sys.exit(main())
