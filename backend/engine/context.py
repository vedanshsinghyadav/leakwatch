"""Context and AST-based false-positive scoring for candidate secret matches."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from backend.engine.entropy import looks_like_placeholder, shannon_entropy
from backend.engine.rules import DetectionRule

ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW"]

_TEST_DIR_SEGMENTS: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "mock",
        "mocks",
        "fixture",
        "fixtures",
        "testdata",
        "test_data",
    }
)

_DOC_DIR_SEGMENTS: frozenset[str] = frozenset(
    {
        "doc",
        "docs",
        "example",
        "examples",
        "sample",
        "samples",
    }
)

_NON_PROD_TOKENS: frozenset[str] = frozenset(
    {
        "dummy",
        "mock",
        "fake",
        "sample",
        "example",
        "placeholder",
        "fixture",
        "test",
        "stub",
    }
)

_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "description",
        "comment",
        "comments",
        "example",
        "examples",
        "docs",
        "documentation",
        "placeholder",
        "schema",
        "$schema",
        "note",
        "notes",
        "hint",
    }
)

_TEMPLATE_ENV_FILENAMES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
    }
)

_TEST_FILE_SUFFIXES: tuple[str, ...] = (
    "_test.py",
    "_test.go",
    "_test.ts",
    "_test.js",
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".test.jsx",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    ".spec.jsx",
)

_DOC_FILE_SUFFIXES: tuple[str, ...] = (".md", ".mdx", ".rst", ".adoc", ".txt")

_LHS_ASSIGNMENT_RE = re.compile(
    r"""^\s*(?:export\s+)?["']?([A-Za-z0-9_.-]+)["']?\s*[:=]"""
)

_ENV_LINE_RE = re.compile(
    r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$"""
)

_YAML_LINE_RE = re.compile(
    r"""^\s*(?:-\s+)?["']?([A-Za-z0-9_.-]+)["']?\s*:\s*(.*)$"""
)

_JSON_LINE_RE = re.compile(
    r"""^\s*"([^"]+)"\s*:\s*(.*)$"""
)

_ENV_LOOKUP_CALL_RE = re.compile(
    r"""(?:os\.getenv|os\.environ\.get|os\.environ|process\.env|System\.getenv|getenv)\s*[\[(]\s*["']([^"']+)["']"""
)


@dataclass(frozen=True)
class ContextAssessment:
    """Result of evaluating surrounding path, AST, and config context for a secret match."""

    confidence: ConfidenceLevel
    reason: str
    suppress_by_default: bool


def _split_identifier_tokens(name: str) -> set[str]:
    """Split snake_case, kebab-case, and camelCase identifier names into lowercase tokens."""
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    parts = re.split(r"[_\-.\s]+", camel_split.lower())
    return {part for part in parts if part}


def _is_non_prod_identifier(name: str | None) -> bool:
    """Return True if an identifier or key name suggests mock, dummy, or test usage."""
    if not name:
        return False
    tokens = _split_identifier_tokens(name)
    return bool(tokens & _NON_PROD_TOKENS)


def _classify_path(file_path: str) -> str | None:
    """Return a plain-English reason if file_path points to tests, mocks, fixtures, or docs."""
    normalized = file_path.replace("\\", "/").strip()
    if not normalized:
        return None

    parts = [part.lower() for part in normalized.split("/") if part and part != "."]
    dir_parts = parts[:-1]
    filename = parts[-1] if parts else ""

    for segment in dir_parts:
        if segment in _TEST_DIR_SEGMENTS:
            return (
                f"Located inside test/fixture directory '{segment}' ({file_path}); "
                "likely synthetic test data."
            )
        if segment in _DOC_DIR_SEGMENTS:
            return (
                f"Located inside documentation/example directory '{segment}' ({file_path}); "
                "likely illustrative sample."
            )

    if filename in _TEMPLATE_ENV_FILENAMES or filename.endswith(
        (".example", ".sample", ".template")
    ):
        return (
            f"Located in template/example file '{filename}'; "
            "likely placeholder configuration."
        )

    if (
        filename.startswith(("test_", "mock_", "fake_", "fixture_"))
        or filename.endswith(_TEST_FILE_SUFFIXES)
    ):
        return (
            f"Located in test/mock file '{filename}'; "
            "likely synthetic test fixture."
        )

    if filename.endswith(_DOC_FILE_SUFFIXES):
        return (
            f"Located in documentation file '{filename}'; "
            "likely illustrative documentation example."
        )

    return None


def _is_comment_line(line: str, file_path: str) -> bool:
    """Return True when the trimmed line is a source or config comment."""
    stripped = line.lstrip()
    if not stripped:
        return False
    path = Path(file_path)
    name = path.name.lower()
    suffix = path.suffix.lower()
    if name == ".env" or name.startswith(".env.") or suffix in {".py", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml"}:
        return stripped.startswith("#")
    if suffix in {".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".rs", ".c", ".cpp", ".cs", ".php", ".swift", ".kt"}:
        return stripped.startswith(("//", "/*", "*"))
    return stripped.startswith(("#", "//"))


def _extract_lhs_identifier(line: str) -> str | None:
    """Extract the left-hand variable or property key name from an assignment line."""
    match = _LHS_ASSIGNMENT_RE.match(line)
    return match.group(1) if match else None


def _is_env_lookup_call(call_node: ast.Call, target_const: ast.Constant) -> bool:
    """Return True if target_const is the env-var name argument to os.getenv / os.environ.get."""
    func = call_node.func
    is_getenv_func = False
    if isinstance(func, ast.Name) and func.id == "getenv":
        is_getenv_func = True
    elif isinstance(func, ast.Attribute) and func.attr in {"getenv", "get"}:
        if func.attr == "getenv":
            is_getenv_func = True
        elif isinstance(func.value, ast.Attribute) and func.value.attr == "environ":
            is_getenv_func = True
        elif isinstance(func.value, ast.Name) and func.value.id == "environ":
            is_getenv_func = True

    if not is_getenv_func:
        return False

    if call_node.args and call_node.args[0] is target_const:
        return True
    for kw in call_node.keywords:
        if kw.arg == "key" and kw.value is target_const:
            return True
    return False


def _is_environ_subscript(sub_node: ast.Subscript, target_const: ast.Constant) -> bool:
    """Return True if target_const is the subscript key in os.environ['...']."""
    value = sub_node.value
    is_environ = (
        (isinstance(value, ast.Attribute) and value.attr == "environ")
        or (isinstance(value, ast.Name) and value.id == "environ")
    )
    return is_environ and sub_node.slice is target_const


def _assignment_target_name(ancestors: list[ast.AST], const_node: ast.Constant) -> str | None:
    """Recover the target variable or dict key name for a string literal assignment."""
    for parent in reversed(ancestors):
        if isinstance(parent, ast.Assign) and parent.targets:
            target = parent.targets[0]
            if isinstance(target, ast.Name):
                return target.id
            if isinstance(target, ast.Attribute):
                return target.attr
        elif isinstance(parent, ast.AnnAssign):
            if isinstance(parent.target, ast.Name):
                return parent.target.id
            if isinstance(parent.target, ast.Attribute):
                return parent.target.attr
        elif isinstance(parent, ast.Dict):
            for key_node, val_node in zip(parent.keys, parent.values):
                if val_node is const_node and isinstance(key_node, ast.Constant) and isinstance(key_node.value, str):
                    return key_node.value
        elif isinstance(parent, ast.keyword):
            if parent.value is const_node and parent.arg:
                return parent.arg
    return None


def _in_annotation_context(ancestors: list[ast.AST], target_const: ast.Constant) -> bool:
    """Return True if target_const is placed inside a Python type annotation."""
    for idx, node in enumerate(ancestors):
        next_child = ancestors[idx + 1] if idx + 1 < len(ancestors) else target_const
        if isinstance(node, ast.AnnAssign) and node.annotation is next_child:
            return True
        if isinstance(node, ast.arg) and node.annotation is next_child:
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns is next_child:
            return True
    return False


def _assess_python_ast(
    file_content: str | None,
    line: str,
    raw_secret: str,
    line_number: int | None,
) -> tuple[str, str | None] | None:
    """Classify a Python occurrence using ast.parse when syntax is valid."""
    source = file_content if file_content is not None else line.strip()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    matches: list[tuple[ast.Constant, list[ast.AST]]] = []

    def visit(node: ast.AST, ancestors: list[ast.AST]) -> None:
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and raw_secret in node.value
        ):
            matches.append((node, list(ancestors)))
            return
        ancestors.append(node)
        for child in ast.iter_child_nodes(node):
            visit(child, ancestors)
        ancestors.pop()

    visit(tree, [])

    if not matches:
        return ("comment", None)

    if line_number is not None and file_content is not None:
        line_matches = [
            item
            for item in matches
            if item[0].lineno <= line_number <= (item[0].end_lineno or item[0].lineno)
        ]
        if line_matches:
            matches = line_matches

    for const_node, ancestors in matches:
        if (
            ancestors
            and isinstance(ancestors[-1], ast.Expr)
            and ancestors[-1].value is const_node
        ):
            return ("docstring", None)
        if _in_annotation_context(ancestors, const_node):
            return ("annotation", None)
        for idx, anc in enumerate(ancestors):
            child = ancestors[idx + 1] if idx + 1 < len(ancestors) else const_node
            if isinstance(anc, ast.Call) and child is const_node and _is_env_lookup_call(anc, const_node):
                return ("env_lookup", None)
            if isinstance(anc, ast.Subscript) and child is const_node and _is_environ_subscript(anc, const_node):
                return ("env_lookup", None)

    const_node, ancestors = matches[0]
    return ("assignment", _assignment_target_name(ancestors, const_node))


def _assess_config_context(
    file_path: str,
    line: str,
    raw_secret: str,
    rule: DetectionRule,
    file_content: str | None,
) -> ContextAssessment | None:
    """Inspect .env, YAML, and JSON key/value structure for confidence scoring."""
    name = Path(file_path).name.lower()
    suffix = Path(file_path).suffix.lower()

    if name == ".env" or name.startswith(".env."):
        env_match = _ENV_LINE_RE.match(line)
        if not env_match:
            return None
        key_name, raw_val = env_match.group(1), env_match.group(2).strip()
        if _is_non_prod_identifier(key_name):
            return ContextAssessment(
                confidence="LOW",
                reason=f"Assigned to non-production .env key '{key_name}'.",
                suppress_by_default=True,
            )
        if raw_val.startswith("$"):
            return ContextAssessment(
                confidence="LOW",
                reason=f".env key '{key_name}' references an environment variable interpolation.",
                suppress_by_default=True,
            )
        return ContextAssessment(
            confidence="HIGH",
            reason=f"Assigned to sensitive environment variable '{key_name}' in {Path(file_path).name}.",
            suppress_by_default=False,
        )

    if suffix == ".json":
        if file_content:
            try:
                json.loads(file_content)
            except json.JSONDecodeError:
                pass
        json_match = _JSON_LINE_RE.match(line)
        key_name = json_match.group(1) if json_match else None
        if key_name and (key_name.lower() in _METADATA_KEYS or _is_non_prod_identifier(key_name)):
            return ContextAssessment(
                confidence="LOW",
                reason=f"Stored under non-secret JSON key '{key_name}'.",
                suppress_by_default=True,
            )
        conf: ConfidenceLevel = (
            "HIGH"
            if rule.category != "generic" or shannon_entropy(raw_secret) >= 3.5
            else "MEDIUM"
        )
        key_label = f"'{key_name}'" if key_name else "JSON payload"
        return ContextAssessment(
            confidence=conf,
            reason=f"Hardcoded {rule.provider} credential under JSON key {key_label}.",
            suppress_by_default=False,
        )

    if suffix in {".yml", ".yaml"}:
        yaml_match = _YAML_LINE_RE.match(line)
        key_name = yaml_match.group(1) if yaml_match else None
        raw_val = yaml_match.group(2).strip() if yaml_match else ""
        if "${{" in raw_val or raw_val.startswith("${"):
            return ContextAssessment(
                confidence="LOW",
                reason=f"YAML key '{key_name}' uses template/CI secret interpolation.",
                suppress_by_default=True,
            )
        if key_name and (key_name.lower() in _METADATA_KEYS or _is_non_prod_identifier(key_name)):
            return ContextAssessment(
                confidence="LOW",
                reason=f"Stored under non-secret YAML key '{key_name}'.",
                suppress_by_default=True,
            )
        conf = (
            "HIGH"
            if rule.category != "generic" or shannon_entropy(raw_secret) >= 3.5
            else "MEDIUM"
        )
        key_label = f"'{key_name}'" if key_name else "YAML mapping"
        return ContextAssessment(
            confidence=conf,
            reason=f"Hardcoded value under YAML key {key_label} in {Path(file_path).name}.",
            suppress_by_default=False,
        )

    return None


def assess_context(
    file_path: str,
    line: str,
    raw_secret: str,
    rule: DetectionRule,
    file_content: str | None = None,
    line_number: int | None = None,
) -> ContextAssessment:
    """Evaluate file path, Python AST, config structure, and placeholder heuristics."""
    if looks_like_placeholder(raw_secret):
        return ContextAssessment(
            confidence="LOW",
            reason="Candidate secret matches a known placeholder, template, or low-complexity pattern.",
            suppress_by_default=True,
        )

    path_reason = _classify_path(file_path)
    if path_reason is not None:
        return ContextAssessment(
            confidence="LOW",
            reason=path_reason,
            suppress_by_default=True,
        )

    suffix = Path(file_path).suffix.lower()
    if _is_comment_line(line, file_path):
        return ContextAssessment(
            confidence="LOW",
            reason="Appears inside a source code or configuration comment rather than active code.",
            suppress_by_default=True,
        )

    if suffix == ".py":
        ast_result = _assess_python_ast(file_content, line, raw_secret, line_number)
        if ast_result is not None:
            kind, target_name = ast_result
            if kind == "docstring":
                return ContextAssessment(
                    confidence="LOW",
                    reason="Appears inside a Python docstring rather than an active assignment.",
                    suppress_by_default=True,
                )
            if kind == "annotation":
                return ContextAssessment(
                    confidence="LOW",
                    reason="Appears inside a Python type annotation rather than a runtime value.",
                    suppress_by_default=True,
                )
            if kind == "env_lookup":
                return ContextAssessment(
                    confidence="LOW",
                    reason="Passed as an environment variable lookup key (os.getenv/os.environ), not a hardcoded secret.",
                    suppress_by_default=True,
                )
            if kind == "comment":
                return ContextAssessment(
                    confidence="LOW",
                    reason="Appears in a Python comment outside active string literals.",
                    suppress_by_default=True,
                )
            if kind == "assignment":
                if _is_non_prod_identifier(target_name):
                    return ContextAssessment(
                        confidence="LOW",
                        reason=f"Assigned to non-production Python identifier '{target_name}'.",
                        suppress_by_default=True,
                    )
                entropy = shannon_entropy(raw_secret)
                conf: ConfidenceLevel = (
                    "HIGH"
                    if (rule.category != "generic" and rule.rule_id != "internal-staging-url") or entropy >= 3.8
                    else "MEDIUM"
                )
                reason = (
                    f"Confirmed Python string-literal assignment to '{target_name}' (AST-verified, entropy {entropy:.2f})."
                    if target_name
                    else f"Confirmed Python string-literal usage in active code (AST-verified, entropy {entropy:.2f})."
                )
                return ContextAssessment(
                    confidence=conf,
                    reason=reason,
                    suppress_by_default=False,
                )

    config_assessment = _assess_config_context(file_path, line, raw_secret, rule, file_content)
    if config_assessment is not None:
        return config_assessment

    lhs_name = _extract_lhs_identifier(line)
    if _is_non_prod_identifier(lhs_name):
        return ContextAssessment(
            confidence="LOW",
            reason=f"Assigned to non-production identifier '{lhs_name}'.",
            suppress_by_default=True,
        )

    env_lookup_match = _ENV_LOOKUP_CALL_RE.search(line)
    if env_lookup_match and env_lookup_match.group(1) == raw_secret:
        return ContextAssessment(
            confidence="LOW",
            reason="Used as a runtime environment lookup key rather than a hardcoded secret.",
            suppress_by_default=True,
        )

    entropy = shannon_entropy(raw_secret)
    if rule.rule_id == "internal-staging-url":
        has_embedded_auth = "@" in raw_secret and "://" in raw_secret
        return ContextAssessment(
            confidence="HIGH" if has_embedded_auth else "MEDIUM",
            reason="Internal or staging infrastructure endpoint exposed in source configuration.",
            suppress_by_default=False,
        )

    if rule.category == "generic" or rule.rule_id == "dotenv-sensitive-assignment":
        conf = "HIGH" if entropy >= 3.8 else "MEDIUM"
        return ContextAssessment(
            confidence=conf,
            reason=f"High-entropy literal assignment ({entropy:.2f} bits/char) in production file.",
            suppress_by_default=False,
        )

    return ContextAssessment(
        confidence="HIGH",
        reason=f"Matched {rule.provider} signature ({rule.name}) in production source path.",
        suppress_by_default=False,
    )
