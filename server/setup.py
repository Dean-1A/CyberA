"""Bundle the offline workbench in wheels."""

import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class BuildWithAssets(build_py):
    def run(self):
        # Deleted source modules must not survive in a reused build directory.
        package = Path(self.build_lib) / "cyber_agent"
        if package.exists():
            shutil.rmtree(package)
        super().run()
        root = Path(__file__).parent
        target = Path(self.build_lib) / "cyber_agent" / "_frontend"
        if target.exists():
            shutil.rmtree(target)
        assets = root.parent / "web" / "dist"
        if not (assets / "index.html").is_file():
            assets = root / "frontend" / "dist"
        if not (assets / "index.html").is_file():
            raise RuntimeError("Build the frontend first: make build-web (or bash server/scripts/local/frontend.sh build)")
        shutil.copytree(assets, target)

    def get_outputs(self, include_bytecode=1):
        outputs = super().get_outputs(include_bytecode)
        package = Path(self.build_lib) / "cyber_agent"
        return outputs + [
            str(path)
            for directory in (package / "_frontend",)
            if directory.exists()
            for path in directory.rglob("*")
            if path.is_file()
        ]


setup(cmdclass={"build_py": BuildWithAssets})
