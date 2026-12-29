"""AST-based defensive scanner. Read-only; never executes scanned code.

Design: deterministic first pass. Each rule looks for a dangerous *sink*
(eval, pickle.loads, cursor.execute, subprocess shell=True, requests.get,
open/Path joins, random.* in a security context, ...) and asks whether the
argument reaching it is dynamic / user-influenced, rather than flagging the
sink name alone. That is why parameterized SQL, subprocess list-args,
hashlib.sha256, os.environ secrets, json.loads, ast.literal_eval,
secrets.token_hex, fixed-host URLs and basename-sanitised paths are *not*
flagged -- see samples/clean_*.py and eval/labels.json.

Known limits (kept in the eval on purpose, see samples/vuln_hard_missed.py
and samples/clean_hard_whitelist.py):
- No interprocedural dataflow: a query/token built in a helper function
  and passed to a sink in another function is missed.
- No whitelist reasoning: a value chosen from a fixed dict of allowed
  options still looks dynamic, so it is flagged (false positive).
- Bare variables of unknown origin are only flagged at sinks where a
  variable argument is itself the risk (shell=True, requests.get(url));
  open(some_var) / execute(some_var) need assignment evidence in-file.
"""
import ast
import re
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    file: str
    line: int
    vuln_class: str
    evidence: str
    confidence: float
    placeholder: bool = False  # hardcoded_secret only: value is a dummy like "changeme"


# password = "..."  /  "api_key": "..."  (dict form). Env lookups have no
# quoted literal right after = / : so they do not match.
_SECRET_NAME = r"""(?i)(api[_-]?key|secret|password|passwd|token)["']?\s*[:=]\s*"""
SECRET_RE = re.compile(_SECRET_NAME + r"""(["'])((?:\\.|(?!\2).){8,})\2""")
# Wider than SECRET_RE (any length, b"" / r"" prefixes): only used to hide values.
REDACT_RE = re.compile(
    "(?P<name>" + _SECRET_NAME[4:] + r""")[rbuf]{0,2}(["'])(?:\\.|(?!\3).)+(?:\3|$)""", re.I)
# Must match the whole value, so a real secret near a word like "your_" is kept.
PLACEHOLDER_RE = re.compile(
    r"(?i)change[_-]?me|x[x-]{3,}|(your|insert)[_-][a-z_-]+|[a-z_-]*placeholder[a-z_-]*")
SAFE_QUOTERS = {"shlex.quote", "pipes.quote"}


def _evidence(text):
    """Source snippet for a finding, with secret values hidden before truncating."""
    return REDACT_RE.sub(lambda m: m.group("name") + '"<redacted>"', text).strip()[:120]

SECURITY_WORDS = (
    "token", "password", "passwd", "secret", "otp", "session", "reset",
    "api_key", "apikey", "auth", "credential", "verification",
)
RANDOM_FUNCS = {
    "random", "randint", "randrange", "choice", "choices",
    "getrandbits", "uniform", "shuffle",
}
UNSAFE_DESERIALIZERS = {"pickle", "marshal", "dill"}
SSRF_METHODS = {"get", "post", "put", "patch", "delete", "head", "request"}
PATHISH = ("BASE", "DIR", "PATH", "ROOT", "FOLDER")


def _dotted(func):
    """'urllib.request.urlopen' for an Attribute chain, bare name, or ''."""
    parts = []
    node = func
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _root_name(node):
    while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else ""


class _Scanner(ast.NodeVisitor):
    def __init__(self, source, filename):
        self.filename = filename
        self.lines = source.splitlines()
        self.findings = []
        self.func_name = ""
        self.func_node = None
        self.assign_targets = []
        self.constants = {}         # name -> constant string value
        self.dynamic_names = set()  # names assigned a dynamic string/expr
        self.from_imports = {}      # local name -> (module, original name)

    def add(self, node, vuln_class, confidence):
        line = getattr(node, "lineno", 1)
        ev = _evidence(self.lines[line - 1]) if 1 <= line <= len(self.lines) else ""
        self.findings.append(Finding(self.filename, line, vuln_class, ev, confidence))

    def is_dynamic(self, node):
        """Expression whose value is built at runtime / user-influenced."""
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(v, ast.FormattedValue) for v in node.values)
        if isinstance(node, ast.BinOp):
            return self.is_dynamic(node.left) or self.is_dynamic(node.right) \
                or isinstance(node.right, (ast.Name, ast.Subscript, ast.Attribute, ast.Call))
        if isinstance(node, ast.Name):
            return node.id in self.dynamic_names
        if isinstance(node, ast.Subscript):
            return _root_name(node) == "request" or self.is_dynamic(node.slice) \
                or isinstance(node.slice, ast.Name)
        if isinstance(node, ast.Attribute):
            return _root_name(node) == "request"
        if isinstance(node, ast.Call):
            dotted = _dotted(node.func)
            if dotted.endswith(".format") or dotted in ("input", "os.path.join"):
                if dotted == "os.path.join" and self._has_basename(node):
                    return False
                return any(self.is_dynamic(a) or isinstance(a, (ast.Name, ast.Subscript))
                           for a in node.args)
            return _root_name(node) == "request"
        return False

    def _has_basename(self, node):
        return any(_dotted(n.func).endswith("basename")
                   for n in ast.walk(node) if isinstance(n, ast.Call))

    def _func_has(self, names):
        if self.func_node is None:
            return False
        return any(
            (isinstance(n, ast.Attribute) and n.attr in names)
            or (isinstance(n, ast.Name) and n.id in names)
            for n in ast.walk(self.func_node))

    def _is_shell_quote(self, node):
        """True only for shlex.quote / pipes.quote, not e.g. urllib.parse.quote."""
        if not isinstance(node, ast.Call):
            return False
        name = _dotted(node.func)
        if name in self.from_imports:
            name = ".".join(self.from_imports[name])
        return name in SAFE_QUOTERS

    def _all_shlex_quoted(self, node):
        if not isinstance(node, ast.JoinedStr):
            return False
        formatted = [v for v in node.values if isinstance(v, ast.FormattedValue)]
        return bool(formatted) and all(
            self._is_shell_quote(v.value) for v in formatted)

    @staticmethod
    def _fixed_host_prefix(prefix):
        """'https://api.example.com/users/' pins the host; 'https://' does not."""
        m = re.match(r"https?://([^/]+)/", prefix)
        return bool(m and "." in m.group(1))

    def _url_is_dynamic(self, node):
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.Name):
            return node.id not in self.constants  # variable URL = the risk
        if isinstance(node, ast.JoinedStr):
            prefix = ""
            for v in node.values:
                if not isinstance(v, ast.Constant):
                    break
                prefix += str(v.value)
            return not self._fixed_host_prefix(prefix)
        if isinstance(node, ast.BinOp):
            if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                return not self._fixed_host_prefix(node.left.value)
            return True
        if isinstance(node, ast.Call) and _dotted(node.func).endswith(".format"):
            recv = node.func.value
            if isinstance(recv, ast.Constant) and isinstance(recv.value, str):
                return not self._fixed_host_prefix(recv.value)
            return True
        return self.is_dynamic(node) or isinstance(node, (ast.Subscript, ast.Attribute))

    # -- bookkeeping -----------------------------------------------------
    def visit_ImportFrom(self, node):
        for alias in node.names:
            self.from_imports[alias.asname or alias.name] = (node.module or "", alias.name)
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        outer = (self.func_name, self.func_node)
        self.func_name, self.func_node = node.name, node
        self.generic_visit(node)
        self.func_name, self.func_node = outer

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for t in targets:
                self.constants[t] = node.value.value
        if self.is_dynamic(node.value):
            self.dynamic_names.update(targets)
        outer = self.assign_targets
        self.assign_targets = targets
        self.generic_visit(node)
        self.assign_targets = outer

    def visit_AugAssign(self, node):
        # query += f" WHERE name = '{name}'" taints query;
        # query += " ORDER BY created_at" does not.
        if isinstance(node.target, ast.Name) and self.is_dynamic(node.value):
            self.dynamic_names.add(node.target.id)
        self.generic_visit(node)

    # -- sinks -----------------------------------------------------------
    def visit_BinOp(self, node):
        # BASE_DIR / filename  or  Path(BASE) / filename
        if isinstance(node.op, ast.Div) and isinstance(
                node.right, (ast.Name, ast.Subscript, ast.Attribute)):
            left = node.left
            pathish = (isinstance(left, ast.Call) and _dotted(left.func).endswith("Path")) or \
                (isinstance(left, ast.Name) and any(p in left.id.upper() for p in PATHISH)) or \
                (isinstance(left, ast.Attribute) and any(p in left.attr.upper() for p in PATHISH))
            if pathish and not self._func_has({"is_relative_to", "basename"}):
                self.add(node, "path_traversal", 0.75)
        self.generic_visit(node)

    def visit_Call(self, node):
        dotted = _dotted(node.func)
        parts = dotted.split(".") if dotted else []
        attr = parts[-1] if parts else ""
        module = parts[-2] if len(parts) >= 2 else ""
        if isinstance(node.func, ast.Name) and node.func.id in self.from_imports:
            module, attr = self.from_imports[node.func.id]  # from pickle import loads
            dotted = f"{module}.{attr}"
        arg0 = node.args[0] if node.args else None
        kwargs = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        # Dynamic eval/exec only; ast.literal_eval has a different attr.
        if attr in ("eval", "exec") and module == "" and arg0 is not None \
                and not isinstance(arg0, ast.Constant):
            self.add(node, "code_execution", 0.9)

        # Unsafe deserialization (json.loads / yaml.safe_load are fine).
        if attr in ("loads", "load") and module in UNSAFE_DESERIALIZERS:
            self.add(node, "unsafe_deserialization", 0.9)
        if module == "yaml" and attr == "unsafe_load":
            self.add(node, "unsafe_deserialization", 0.9)
        if module == "yaml" and attr == "load":
            loader = kwargs.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if "Safe" not in (_dotted(loader) if loader is not None else ""):
                self.add(node, "unsafe_deserialization", 0.85)

        # Weak hash; md5(..., usedforsecurity=False) is explicit non-security use.
        non_security = isinstance(kwargs.get("usedforsecurity"), ast.Constant) \
            and kwargs["usedforsecurity"].value is False
        if attr in ("md5", "sha1") and not non_security:
            self.add(node, "weak_hash", 0.65)
        if attr == "new" and module == "hashlib" and arg0 is not None and not non_security:
            algo = arg0.value if isinstance(arg0, ast.Constant) else \
                self.constants.get(arg0.id) if isinstance(arg0, ast.Name) else None
            if isinstance(algo, str) and algo.lower() in ("md5", "sha1"):
                self.add(node, "weak_hash", 0.65)

        # SQL injection: dynamic query reaching execute. Parameterized
        # execute("... WHERE id = ?", (user_id,)) passes a constant.
        if attr in ("execute", "executemany") and arg0 is not None and self.is_dynamic(arg0):
            self.add(node, "sql_injection", 0.9)

        # Command injection. shell=True with a static string has no
        # injection point; list-args without shell=True never reach here.
        shell_true = isinstance(kwargs.get("shell"), ast.Constant) \
            and kwargs["shell"].value is True
        if module == "subprocess" and attr in ("run", "Popen", "call", "check_output", "check_call") \
                and shell_true and arg0 is not None \
                and not isinstance(arg0, ast.Constant) and not self._all_shlex_quoted(arg0):
            self.add(node, "command_injection", 0.85)
        if dotted in ("os.system", "os.popen") and arg0 is not None \
                and not isinstance(arg0, ast.Constant) and not self._all_shlex_quoted(arg0):
            self.add(node, "command_injection", 0.85)

        # Insecure randomness: random.* in a security context only.
        # Dice / deck shuffles / jitter are not flagged; secrets.* differs.
        if module == "random" and attr in RANDOM_FUNCS:
            line = self.lines[node.lineno - 1].lower() if node.lineno <= len(self.lines) else ""
            context = " ".join([self.func_name] + self.assign_targets).lower()
            if any(w in context or w in line for w in SECURITY_WORDS):
                self.add(node, "insecure_randomness", 0.8)

        # Path traversal: dynamic path reaching open/Path/send_file,
        # unless a basename / is_relative_to guard is in the function.
        if arg0 is not None and not self._func_has({"is_relative_to", "basename"}):
            if attr in ("open", "send_file") and module in ("", "io", "os") \
                    and self.is_dynamic(arg0):
                self.add(node, "path_traversal", 0.8)
            if attr == "Path" and (
                    (len(node.args) >= 2 and any(
                        isinstance(a, (ast.Name, ast.Subscript, ast.Attribute))
                        or self.is_dynamic(a) for a in node.args[1:]))
                    or (len(node.args) == 1 and self.is_dynamic(arg0))):
                self.add(node, "path_traversal", 0.8)

        # SSRF: user-controlled URL reaching an HTTP client, unless the
        # function validates the host against an allowlist first.
        is_http = (module in ("requests", "httpx", "aiohttp") and attr in SSRF_METHODS) \
            or dotted.endswith("urlopen")
        if is_http and arg0 is not None and self._url_is_dynamic(arg0) \
                and not self._func_has({"ALLOWED_HOSTS", "ALLOWED", "hostname"}):
            self.add(node, "ssrf", 0.8)

        self.generic_visit(node)


def scan_source(source: str, filename: str = "<memory>") -> list[Finding]:
    findings = []
    for i, line in enumerate(source.splitlines(), 1):
        secrets = list(SECRET_RE.finditer(line))
        if secrets and "os.environ" not in line and "getenv" not in line:
            # Stop at the last match so nothing after the value is echoed.
            findings.append(Finding(
                filename, i, "hardcoded_secret", _evidence(line[:secrets[-1].end()]), 0.8,
                placeholder=all(PLACEHOLDER_RE.fullmatch(m.group(3)) for m in secrets)))
    scanner = _Scanner(source, filename)
    try:
        scanner.visit(ast.parse(source))
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        # Say so: a file that was not fully scanned must not look clean.
        findings.append(Finding(filename, getattr(exc, "lineno", None) or 1, "scan_error",
                                f"not fully scanned: {type(exc).__name__}", 1.0))
    findings.extend(scanner.findings)
    seen, unique = set(), []
    for f in sorted(findings, key=lambda x: (x.line, x.vuln_class)):
        if (f.line, f.vuln_class) not in seen:
            seen.add((f.line, f.vuln_class))
            unique.append(f)
    return unique


def scan_file(path: str) -> list[dict]:
    with open(path, encoding="utf-8", errors="ignore") as f:
        return [asdict(x) for x in scan_source(f.read(), path)]
