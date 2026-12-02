"""Static logging audit (Task 3.2.6). No database and no app needed.

Reads every module under ``app/`` and fails if a logging call, ``print`` or ``flash``
is given a value whose name suggests a secret (token, secret, key, password, code,
state, ciphertext), if a traceback or exception object is logged, or if a model's
``__repr__`` mentions a token or hash. The run-time half is ``test_token_leak_audit.py``.
"""
import ast
import pathlib
import re

APP_DIR = pathlib.Path(__file__).resolve().parent.parent / "app"
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
SENSITIVE = re.compile(r"token|secret|password|ciphertext|encrypt|key|^code$|^state$|^plaintext$", re.I)
# Names that match the pattern but are not secrets (ids, counts, flags).
HARMLESS = re.compile(r"key_id|key_prefix|api_key\.id|keys?_count|idempotency", re.I)
# Reviewed exceptions: the console mail backend prints the whole message by design
# (local development only, documented in app/mailer.py and the README).
SAFE_ATTRIBUTES = {"id", "project_id", "user_id"}
ALLOWED = {("mailer.py", "print")}


def _names(node):
    """Every identifier read inside an expression, except under ``type(x).__name__``."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "type":
        return
    if isinstance(node, ast.Name):
        yield node.id
    elif isinstance(node, ast.Attribute):
        if node.attr in SAFE_ATTRIBUTES:  # ``api_key.id`` is a row number, not the key
            return
        yield node.attr
        yield from _names(node.value)
        return
    for child in ast.iter_child_nodes(node):
        yield from _names(child)


def _output_calls(tree):
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in LOG_METHODS:
            yield node, func.attr
        elif isinstance(func, ast.Name) and func.id in ("print", "flash"):
            yield node, func.id
        elif isinstance(func, ast.Attribute) and func.attr == "flash":
            yield node, "flash"


def test_no_logging_print_or_flash_call_is_given_a_secret_looking_value():
    offences = []
    for path in sorted(APP_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(), filename=str(path))
        for call, kind in _output_calls(tree):
            if (path.name, kind) in ALLOWED:
                continue
            skip = {"log": 2, "print": 0, "flash": 0}.get(kind, 1)  # level and format string are literals
            args = list(call.args[skip:]) + [k.value for k in call.keywords if k.arg != "exc_info"]
            for arg in args:
                for name in _names(arg):
                    if SENSITIVE.search(name) and not HARMLESS.search(name):
                        offences.append(f"{path.name}:{call.lineno} {kind}() uses {name!r}")
    assert not offences, "possible secret in log/print/flash:\n" + "\n".join(offences)


def test_no_log_call_uses_exc_info_or_logs_an_exception_object():
    """A traceback or an exception's text can carry a token; only the class name is allowed."""
    offences = []
    for path in sorted(APP_DIR.rglob("*.py")):
        for call, kind in _output_calls(ast.parse(path.read_text())):
            if kind not in LOG_METHODS:
                continue
            for kw in call.keywords:
                if kw.arg == "exc_info" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    offences.append(f"{path.name}:{call.lineno} exc_info")
            if kind == "exception":
                offences.append(f"{path.name}:{call.lineno} logger.exception")
    assert not offences, "\n".join(offences)


def test_models_keep_tokens_out_of_repr():
    source = (APP_DIR / "models.py").read_text()
    for cls in ("ApiKey", "EmailSender", "OAuthState", "PasswordReset"):
        body = source[source.index(f"class {cls}("):]
        repr_src = body[body.index("def __repr__"):].split("\n\n")[0]
        assert not re.search(r"hash|token|secret", repr_src.split("return", 1)[1], re.I), cls
