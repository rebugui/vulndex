"""Path kept for 1.x. This name and ``vulndex.reports.terminal`` are one module object, so replacing a name affects both."""

import sys

from vulndex.reports import terminal as _module

sys.modules[__name__] = _module
