"""Path kept for 1.x. This name and ``vulndex.cli`` are one module object, so replacing a name affects both."""

import sys

from vulndex import cli as _module

sys.modules[__name__] = _module
