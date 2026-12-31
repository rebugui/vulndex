"""Path kept for 1.x. This name and ``vulndex.scanner`` are one module object, so replacing a name affects both."""

import sys

from vulndex import scanner as _module

sys.modules[__name__] = _module

if __name__ == '__main__':
    _module.main()
