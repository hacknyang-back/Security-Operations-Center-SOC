"""Read release-test permissions from source without importing a live configuration."""
import ast
import json
from pathlib import Path


def _path(expr, constants):
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name) and expr.id in constants:
        return constants[expr.id]
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _path(expr.left, constants) + _path(expr.right, constants)
    raise ValueError(f"Unsupported route declaration at line {expr.lineno}")


def routes():
    root = Path(__file__).resolve().parents[2] / "soc"
    result = []
    for file in (root / "web.py", *sorted((root / "routes").glob("*.py"))):
        tree = ast.parse(file.read_text(encoding="utf8"))
        constants = {stmt.targets[0].id: stmt.value.value for stmt in tree.body
                     if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name)
                     and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)}
        for fn in tree.body:
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in fn.decorator_list:
                if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                    continue
                method = decorator.func.attr.upper()
                if method not in ("GET", "POST"):
                    continue
                path = _path(decorator.args[0], constants)
                perm = None
                for node in ast.walk(fn.args):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "need":
                        perm = _path(node.args[0], constants) if node.args else "read"
                result.append(dict(method=method, path=path, perm=perm))
    return result


if __name__ == "__main__":
    print(json.dumps(routes()))
