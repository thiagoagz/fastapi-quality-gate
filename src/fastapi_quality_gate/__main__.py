"""Allow ``python -m fastapi_quality_gate``."""

import sys

from fastapi_quality_gate.cli import main

sys.exit(main())
