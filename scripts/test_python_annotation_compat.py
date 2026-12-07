#!/usr/bin/env python3
import ast
from pathlib import Path
import unittest


SCRIPTS = Path(__file__).resolve().parent


def annotation_nodes(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            annotations = [node.returns]
            annotations.extend(arg.annotation for arg in node.args.posonlyargs)
            annotations.extend(arg.annotation for arg in node.args.args)
            annotations.extend(arg.annotation for arg in node.args.kwonlyargs)
            if node.args.vararg is not None:
                annotations.append(node.args.vararg.annotation)
            if node.args.kwarg is not None:
                annotations.append(node.args.kwarg.annotation)
            yield from (annotation for annotation in annotations if annotation is not None)
        elif isinstance(node, ast.AnnAssign):
            yield node.annotation


def uses_runtime_union_annotations(tree):
    return any(
        isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr)
        for annotation in annotation_nodes(tree)
        for node in ast.walk(annotation)
    )


def postpones_annotations(tree):
    return any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    )


class PythonAnnotationCompatibilityTests(unittest.TestCase):
    def test_union_annotations_are_safe_on_macos_python39(self):
        unsafe = []
        for path in sorted(SCRIPTS.rglob("*.py")):
            tree = ast.parse(path.read_text(), filename=str(path))
            if uses_runtime_union_annotations(tree) and not postpones_annotations(tree):
                unsafe.append(str(path.relative_to(SCRIPTS.parent)))
        self.assertEqual(
            unsafe,
            [],
            "PEP 604 annotations evaluate at import time on macOS Python 3.9; add "
            "`from __future__ import annotations`: " + ", ".join(unsafe),
        )


if __name__ == "__main__":
    unittest.main()
