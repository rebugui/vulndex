"""Configuration is in pyproject.toml. This file only keeps old build output out of the wheel."""

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class CleanBuild(build_py):
    """setuptools copies everything in build/lib, including modules deleted since the last build."""

    def run(self):
        if not self.editable_mode:
            for package in {name.split('.')[0] for name in self.packages or []}:
                shutil.rmtree(Path(self.build_lib) / package, ignore_errors=True)
        super().run()


setup(cmdclass={'build_py': CleanBuild})
