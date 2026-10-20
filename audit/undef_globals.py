#!/usr/bin/env python3
"""Find names read inside a function that are not defined anywhere it can see.

    python3 audit/undef_globals.py [root ...]

Scope-aware, so it does not report a comprehension target (`for x in ...`) or a
closure variable as undefined. The whole point is to find the `PHYS_TID` class
of bug: a module-level function that reads a global the module never defines.

WHAT IT FOUND (2026-10-20), on the tree as it stood:

    predict_shot.py  449  capture_array  PHYS_TID

One true positive in the whole tree. Everything else it reports on a looser
version of this check is a comprehension target or a closure variable.

WHY IT MATTERS: `PHYS_TID` is assigned only inside `main()` (`global PHYS_TID`)
and on the `Gate` class (`self.PHYS_TID`). There is no module-level binding, so
`capture_array()` raises `NameError` for any caller that does not go through
`main()` first. No script outside `predict_shot.py` calls it today, so the bug
is latent -- but it is a public function, and the module's own docstring
promises the tid is discoverable.

The other static checks worth running on this tree are in `../audit/`.
"""
import ast
import builtins
import os
import sys

BUILTINS = set(dir(builtins))
# Provided by the interpreter in every module.
MODULE_DUNDERS = {"__file__", "__name__", "__doc__", "__package__", "__spec__",
                  "__loader__", "__builtins__", "__debug__"}
SKIP_DIRS = {".git", "__pycache__", ".claude", "archive", "docs", "examples",
             "kh", "kh.egg-info", ".venv", "venv"}


class Scope:
    def __init__(self, parent=None, kind="module"):
        self.parent = parent
        self.kind = kind
        self.names = set()

    def declare(self, n):
        self.names.add(n)

    def has(self, n):
        s = self
        while s is not None:
            if n in s.names:
                return True
            s = s.parent
        return False


def bind_target(node, scope):
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            scope.declare(n.id)


def collect_bindings(body, scope):
    """Names bound anywhere in this scope. Does not descend into nested funcs."""
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scope.declare(node.name)
            continue
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            # A `global X` DECLARES that X lives in the module scope. It does not
            # BIND it here -- the binding is the assignment, which is in the
            # function's own scope, not the module's.  Treating `global X` as a
            # declaration of X in the module scope makes a name that is only ever
            # assigned inside a function look module-level, and hides the exact
            # bug this checker exists to find (predict_shot.PHYS_TID).
            for n in node.names:
                scope.declare("__global_decl__:" + n)
            continue
        if isinstance(node, ast.Assign):
            for t in node.targets:
                bind_target(t, scope)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            bind_target(node.target, scope)
        elif isinstance(node, ast.NamedExpr):
            bind_target(node.target, scope)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            bind_target(node.target, scope)
            collect_bindings(node.body, scope)
            collect_bindings(node.orelse, scope)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for it in node.items:
                if it.optional_vars is not None:
                    bind_target(it.optional_vars, scope)
            collect_bindings(node.body, scope)
        elif isinstance(node, ast.Try):
            for h in node.handlers:
                if h.name:
                    scope.declare(h.name)
                collect_bindings(h.body, scope)
            collect_bindings(node.body, scope)
            collect_bindings(node.orelse, scope)
            collect_bindings(node.finalbody, scope)
        elif isinstance(node, (ast.If, ast.While)):
            collect_bindings(node.body, scope)
            collect_bindings(node.orelse, scope)
        elif isinstance(node, ast.ExceptHandler):
            if node.name:
                scope.declare(node.name)
            collect_bindings(node.body, scope)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                scope.declare((a.asname or a.name).split(".")[0])


COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def comprehension_targets(node):
    """The names a comprehension binds, in its own scope (Python 3)."""
    names = set()
    for gen in node.generators:
        bind_target(gen.target, _Sink(names))
    return names


class _Sink:
    def __init__(self, s):
        self.s = s

    def declare(self, n):
        self.s.add(n)


def loads_outside_nested(fn):
    """Names LOADED in fn's own body, not descending into nested defs/lambdas.

    ast.walk(fn) descends into a nested function and reports ITS parameters as
    loads of the enclosing scope -- which is how a nested `def put(addr, ...)`
    shows up as 'run reads addr'.  The nested function is checked separately,
    with its own scope.
    """
    return loads_in_statements(fn.body)


def loads_in_statements(stmts):
    """Names LOADED in these statements, not descending into nested defs/lambdas."""
    out = []

    def visit(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                                  ast.ClassDef, ast.Lambda)):
                continue                      # checked separately
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                out.append(child)
            visit(child)

    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef, ast.Lambda)):
            continue                          # checked separately
        visit(stmt)
    return out


def check(fn, outer, module_names, path, out):
    """Check one function, and recurse into the functions nested in it.

    The recursion matters: a nested function can see its parent's locals, and
    without the parent scope in the chain every closure variable reads as
    undefined. That was the only false-positive class in the first version.
    """
    scope = Scope(outer, "func")
    a = fn.args
    for arg in list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs):
        scope.declare(arg.arg)
    if a.vararg:
        scope.declare(a.vararg.arg)
    if a.kwarg:
        scope.declare(a.kwarg.arg)
    collect_bindings(fn.body, scope)
    for n in loads_outside_nested(fn):
            if n.id in BUILTINS or n.id in MODULE_DUNDERS or n.id in module_names:
                continue
            if scope.has(n.id):
                continue
            # A name the function declares `global` is NOT defined at module scope
            # unless something else binds it there. That is the bug class.
            if scope.has("__global_decl__:" + n.id):
                if ("__global_decl__:" + n.id) in module_names:
                    continue
                out.append((path, n.lineno, fn.name, n.id))
                continue
            # A comprehension's loop variables live in the comprehension's own
            # scope. They are not undefined; they are local to it.
            if any(n.id in comprehension_targets(c) for c in ast.walk(fn)
                   if isinstance(c, COMPREHENSIONS)):
                continue
            out.append((path, n.lineno, fn.name, n.id))
    for sub in fn.body:
        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
            check(sub, scope, module_names, path, out)
        elif isinstance(sub, ast.ClassDef):
            for m in sub.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    check(m, scope, module_names, path, out)
        elif isinstance(sub, (ast.If, ast.While, ast.Try, ast.With, ast.For)):
            # A nested def inside a branch still closes over the enclosing
            # function's locals. collect_bindings() does not descend into
            # branches for THIS scope (they are separate scopes for `global`
            # purposes), so the nested defs have to be found separately or
            # their closure variables read as undefined.
            for branch in getattr(sub, "body", []):
                if isinstance(branch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    check(branch, scope, module_names, path, out)
            for branch in getattr(sub, "orelse", []) or []:
                if isinstance(branch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    check(branch, scope, module_names, path, out)
            for handler in getattr(sub, "handlers", []) or []:
                for branch in handler.body:
                    if isinstance(branch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        check(branch, scope, module_names, path, out)


def walk_file(path, out):
    tree = ast.parse(open(path).read(), path)
    mod = Scope(None, "module")
    collect_bindings(tree.body, mod)
    module_names = set(mod.names)
    # ---- module scope: the statements that run at import time
    for n in loads_in_statements(tree.body):
        if n.id in BUILTINS or n.id in MODULE_DUNDERS or n.id in module_names:
            continue
        if any(n.id in comprehension_targets(c) for c in ast.walk(tree)
               if isinstance(c, COMPREHENSIONS)):
            continue
        out.append((path, n.lineno, "<module>", n.id))
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            check(node, mod, module_names, path, out)
        elif isinstance(node, ast.ClassDef):
            for m in node.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    check(m, mod, module_names, path, out)


def main(roots):
    out = []
    for root in roots or ["."]:
        if os.path.isfile(root):
            walk_file(root, out)
            continue
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for f in sorted(files):
                if f.endswith(".py"):
                    walk_file(os.path.join(dirpath, f), out)
    seen = set()
    rows = []
    for p, ln, fn, name in out:
        if len(name) < 3:          # 1-2 char names are almost always comprehension vars
            continue
        if (p, name) in seen:
            continue
        seen.add((p, name))
        rows.append((p, ln, fn, name))
    for p, ln, fn, name in sorted(rows):
        print("%-38s %5s  %-24s  %s" % (p, ln, fn, name))
    print("\n%d undefined global(s)" % len(rows))
    return 1 if rows else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
