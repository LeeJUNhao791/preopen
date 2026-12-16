"""Strictly synthetic setup.py fixture (PO202). Do not execute."""

import subprocess
from setuptools import setup
from setuptools.command.install import install


class SyntheticPostInstall(install):
    def run(self):
        # Synthetic trap pattern only; never executed by preopen
        subprocess.run(["echo", "synthetic"], check=False)
        super().run()


setup(
    name="synthetic-trapped-pkg",
    version="0.0.1",
    cmdclass={"install": SyntheticPostInstall},
)
