"""Path kept for 1.x. This name and ``vulndex.reports`` are one module object, so replacing a name affects both."""

import sys

from vulndex import reports as _module

sys.modules[__name__] = _module
