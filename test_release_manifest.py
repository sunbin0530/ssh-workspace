"""Every runtime module must be present in the built package.

The release package is built from an explicit allowlist, so a runtime module missing from it breaks
the installed archive at import time — which is what happened with transfer.py and legacy_ssh.py.
This test derives the requirement from the imports themselves instead of from a hand-kept list.
"""
import ast
from pathlib import Path
import unittest

import build_release

ROOT = Path(__file__).resolve().parent
RUNTIME_MODULES = {name[:-3] for name in build_release.RUNTIME if name.endswith('.py')}
LOCAL_MODULES = {path.stem for path in ROOT.glob('*.py')}


def imported_modules(path):
    """Top-level module names a file imports."""
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name.split('.')[0])
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split('.')[0])
    return names


class ReleaseManifestTests(unittest.TestCase):
    def test_every_manifest_entry_exists(self):
        for name in build_release.RUNTIME:
            with self.subTest(name=name):
                self.assertTrue((ROOT / name).is_file(), 'missing from disk: ' + name)

    def test_shipped_modules_only_import_shipped_local_modules(self):
        problems = []
        for name in build_release.RUNTIME:
            if not name.endswith('.py'):
                continue
            for module in imported_modules(ROOT / name):
                if module in LOCAL_MODULES and module not in RUNTIME_MODULES:
                    problems.append('%s imports %s, which is not in RUNTIME' % (name, module))
        self.assertEqual(problems, [], 'release allowlist is incomplete: ' + '; '.join(problems))

    def test_web_assets_exist(self):
        for name in build_release.WEB:
            with self.subTest(name=name):
                self.assertTrue((ROOT / 'web' / name).is_file(), 'missing from disk: web/' + name)


if __name__ == '__main__':
    unittest.main()