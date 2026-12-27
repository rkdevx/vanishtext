"""Vercel serverless entry point.

Author: Radhakrishan
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from main import app  # noqa: E402,F401  (Vercel serves this ASGI app)
