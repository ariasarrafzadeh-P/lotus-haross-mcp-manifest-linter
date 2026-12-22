#!/usr/bin/env python3
"""lotus-haross-mcp-manifest-linter core v0.2.1: deterministic MCP checks.

Born from a real failure 2026-12-22: a published MCP server discovered
0 tools because required manifest files/fields were missing. v0.2 closes
Lagertha Layer-2 defects D2-D5 (2026-12-22 1129UTC review, 84/100):
pricing bypasses, shallow inputSchema checks, calibration gaps, and the
missing mcpize.yaml / server.json adapters with entry/startCommand/
install checks and yaml-vs-server tool drift detection. v0.2.1 closes the
1158UTC re-audit fix list (90/100): yaml version line, inline comments,
flow args, price-before-name entries, duplicate keys, server_tools type
guard, items/enum/additionalProperties deep checks, real registry
server.json shape, publish-block/install/entry content checks,
case-insensitive protocol/network, duplicate tool_names, and EIP-55
recipient checksum validation.

Stdlib only, no network, no keys. Heuristic checks only; a clean lint
does not guarantee a marketplace will accept or discover a server.
`ok` means fully clean: zero errors AND zero warnings.
"""
import math
import re

NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
TOOL_RE = re.compile(r"^[a-z][a-z0-9_]*$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
EVM_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
ZERO_ADDRESS = "0x" + "0" * 40
USDC_BASE = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
GENERIC_NAMES = {"mcp", "server", "tool", "tools", "api", "app", "test",
                 "my-mcp", "mcp-server", "trading", "signal", "data"}
JSON_TYPES = {"string", "number", "integer", "boolean", "object",
              "array", "null"}
MIN_PRICE = 0.01
MAX_TOOL_NAME = 64


def _issue(code, severity, message):
    return {"code": code, "severity": severity, "message": message}


# Pure-python Keccak-256 (stdlib sha3_256 is NIST SHA-3, not Keccak).
_KECCAK_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
              0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
              0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
              0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
              0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
              0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
              0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
              0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_KECCAK_R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
             [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_MASK64 = (1 << 64) - 1


def _rol64(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _keccak256(data):
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)
    for off in range(0, len(padded), rate):
        blk = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(blk[i * 8:i * 8 + 8], "little")
        for rc in _KECCAK_RC:
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15]
                 ^ state[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(
                        state[x + 5 * y], _KECCAK_R[x][y])
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ (
                        (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                    ) & _MASK64
            state[0] ^= rc
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))[:32].hex()


def _eip55_checksum(address):
    body = address[2:].lower()
    digest = _keccak256(body.encode("ascii"))
    return "0x" + "".join(
        ch.upper() if int(digest[i], 16) >= 8 else ch
        for i, ch in enumerate(body))


def _clean(issues):
    return not issues


def lint_name(name):
    issues = []
    if not isinstance(name, str) or not name.strip():
        return {"ok": False,
                "issues": [_issue("NAME_MISSING", "error", "name is required")]}
    if name != name.strip():
        issues.append(_issue("NAME_PADDED", "error",
                             "name has leading/trailing whitespace"))
    n = name.strip()
    if not NAME_RE.match(n):
        issues.append(_issue("NAME_FORMAT", "error",
                             "name must be lowercase kebab-case [a-z0-9-]"))
    if n.replace("-", "").isdigit():
        issues.append(_issue("NAME_ALL_DIGITS", "error",
                             "name is all digits; not discoverable"))
    if len(n) < 8:
        issues.append(_issue("NAME_TOO_SHORT", "warning",
                             "name under 8 chars is hard to discover"))
    if len(n) > 64:
        issues.append(_issue("NAME_TOO_LONG", "error", "name over 64 chars"))
    if n in GENERIC_NAMES or all(p in GENERIC_NAMES for p in n.split("-")):
        issues.append(_issue("NAME_GENERIC", "warning",
                             "name is generic; use a specific name buyers can search"))
    return {"ok": _clean(issues), "issues": issues}


def _lint_property(pname, prop, depth=0):
    issues = []
    if not isinstance(prop, dict):
        return [_issue("TOOL_PROP_NOT_OBJECT", "error",
                       f"property '{pname}' must be an object")]
    if depth > 10:
        return [_issue("TOOL_PROP_DEPTH", "error",
                       f"property '{pname}' nested over 10 levels")]
    ptype = prop.get("type")
    if ptype is not None:
        types = ptype if isinstance(ptype, list) else [ptype]
        if not types or any(not isinstance(t, str) or t not in JSON_TYPES
                            for t in types):
            issues.append(_issue("TOOL_PROP_TYPE", "error",
                                 f"property '{pname}' type must be a JSON "
                                 f"Schema type, got {ptype!r}"))
    # Structural keys are checked whenever present, whatever `type`
    # claims (re-audit D3 residual: garbage properties/items/additional
    # Properties passed when type was absent or mismatched).
    if "properties" in prop:
        sub = prop["properties"]
        if not isinstance(sub, dict):
            issues.append(_issue("TOOL_PROP_NOT_OBJECT", "error",
                                 f"property '{pname}'.properties must be an object"))
        else:
            for sname, sprop in sub.items():
                issues += _lint_property(f"{pname}.{sname}", sprop, depth + 1)
    if "items" in prop:
        if not isinstance(prop["items"], dict):
            issues.append(_issue("TOOL_PROP_ITEMS", "error",
                                 f"property '{pname}'.items must be an object"))
        else:
            issues += _lint_property(f"{pname}[]", prop["items"], depth + 1)
    if "additionalProperties" in prop:
        addl = prop["additionalProperties"]
        if isinstance(addl, dict):
            issues += _lint_property(f"{pname}.*", addl, depth + 1)
        elif not isinstance(addl, bool):
            issues.append(_issue("TOOL_ADDITIONAL_TYPE", "error",
                                 f"property '{pname}'.additionalProperties "
                                 "must be boolean or object"))
    if "enum" in prop:
        enum = prop["enum"]
        if not isinstance(enum, list) or not enum:
            issues.append(_issue("TOOL_PROP_ENUM", "error",
                                 f"property '{pname}'.enum must be a "
                                 "non-empty list"))
    return issues


def lint_tool(tool):
    issues = []
    if not isinstance(tool, dict):
        return [_issue("TOOL_NOT_OBJECT", "error", "tool must be an object")]
    name = tool.get("name")
    if not isinstance(name, str) or not TOOL_RE.match(name or ""):
        issues.append(_issue("TOOL_NAME", "error",
                             "tool name must be snake_case starting with a letter"))
    elif len(name) > MAX_TOOL_NAME:
        issues.append(_issue("TOOL_NAME_TOO_LONG", "error",
                             f"tool name over {MAX_TOOL_NAME} chars"))
    desc = tool.get("description")
    if not isinstance(desc, str) or len(desc.strip()) < 20:
        issues.append(_issue("TOOL_DESC_SHORT", "warning",
                             "tool description under 20 chars hurts discovery"))
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        issues.append(_issue("TOOL_SCHEMA_MISSING", "error",
                             "inputSchema missing; discovery may show 0 tools"))
    else:
        if schema.get("type") != "object":
            issues.append(_issue("TOOL_SCHEMA_TYPE", "error",
                                 "inputSchema.type must be 'object'"))
        props = schema.get("properties")
        if not isinstance(props, dict) or not props:
            issues.append(_issue("TOOL_SCHEMA_PROPS", "warning",
                                 "inputSchema.properties empty"))
            props = props if isinstance(props, dict) else {}
        for pname, prop in props.items():
            issues += _lint_property(pname, prop)
        req = schema.get("required", [])
        if not isinstance(req, list) or any(not isinstance(r, str) for r in req):
            issues.append(_issue("TOOL_REQUIRED_TYPE", "error",
                                 "inputSchema.required must be a list of strings"))
        else:
            if len(req) != len(set(req)):
                issues.append(_issue("TOOL_REQUIRED_DUPLICATE", "error",
                                     "inputSchema.required has duplicates"))
            for r in req:
                if r not in props:
                    issues.append(_issue("TOOL_REQUIRED_UNKNOWN", "error",
                                         f"required field '{r}' not in properties"))
        addl = schema.get("additionalProperties")
        if addl is not None and not isinstance(addl, (bool, dict)):
            issues.append(_issue("TOOL_ADDITIONAL_TYPE", "error",
                                 "additionalProperties must be boolean or object"))
        elif isinstance(addl, dict):
            issues += _lint_property("*", addl)
    return issues


def _lint_price(entry):
    """Return (issues, numeric price or None)."""
    name = entry.get("name")
    raw = entry.get("price")
    if isinstance(raw, bool) or raw is None:
        return [_issue("PRICE_UNPARSEABLE", "error",
                       f"tool '{name}' price not a number")], None
    try:
        price = float(raw)
    except (TypeError, ValueError):
        return [_issue("PRICE_UNPARSEABLE", "error",
                       f"tool '{name}' price not a number")], None
    if not math.isfinite(price):
        return [_issue("PRICE_NOT_FINITE", "error",
                       f"tool '{name}' price must be finite")], None
    issues = []
    if price <= 0:
        issues.append(_issue("PRICE_NONPOSITIVE", "error",
                             f"tool '{name}' price must be > 0"))
    elif price < MIN_PRICE:
        issues.append(_issue("PRICE_BELOW_MINIMUM", "error",
                             f"tool '{name}' price under ${MIN_PRICE}/call "
                             "minimum; x402 settlement cannot clear it"))
    if price > 5:
        issues.append(_issue("PRICE_HIGH", "warning",
                             f"tool '{name}' price over $5/call"))
    return issues, price


def lint_pricing(pricing, tool_names):
    issues = []
    if not isinstance(tool_names, list) or any(
            not isinstance(t, str) for t in tool_names):
        return [_issue("TOOL_NAMES_TYPE", "error",
                       "tool_names must be a list of strings")]
    if len(tool_names) != len(set(tool_names)):
        return [_issue("TOOL_NAMES_DUPLICATE", "error",
                       "tool_names has duplicates")]
    if pricing is None:
        return [_issue("PRICING_MISSING", "warning",
                       "no pricing block; server publishes unmonetized")]
    if not isinstance(pricing, dict):
        return [_issue("PRICING_NOT_OBJECT", "error", "pricing must be an object")]
    protocol = pricing.get("protocol")
    if not isinstance(protocol, str) or protocol.strip().lower() != "x402":
        issues.append(_issue("PRICING_PROTOCOL", "error",
                             "pricing.protocol must be 'x402'; absent/other "
                             "protocol skips payout checks and cannot settle"))
    # Recipient/network/asset are checked unconditionally for a monetized
    # block, whatever protocol claims to be (D2: no skip path).
    recipient = pricing.get("recipient")
    if not isinstance(recipient, str) or not EVM_RE.match(recipient):
        issues.append(_issue("X402_RECIPIENT", "error",
                             "x402 recipient must be a 0x EVM address"))
    elif recipient.lower() == ZERO_ADDRESS:
        issues.append(_issue("X402_RECIPIENT_ZERO", "error",
                             "x402 recipient is the zero address; "
                             "payments would be burned"))
    elif recipient[2:] not in (recipient[2:].lower(), recipient[2:].upper()) \
            and recipient != _eip55_checksum(recipient):
        issues.append(_issue("X402_RECIPIENT_CHECKSUM", "error",
                             "x402 recipient mixed-case but EIP-55 "
                             "checksum invalid; likely a typo'd address"))
    network = pricing.get("network")
    if not isinstance(network, str) \
            or network.strip().lower() not in ("base", "base-sepolia"):
        issues.append(_issue("X402_NETWORK", "error",
                             "x402 network must be base or base-sepolia"))
    asset = pricing.get("asset")
    if not isinstance(asset, str) or asset.lower() not in ("usdc", USDC_BASE):
        issues.append(_issue("X402_ASSET", "error",
                             "x402 asset must be 'usdc' or the Base USDC "
                             "contract address"))
    priced = pricing.get("tools")
    priced_names = []
    if priced is None:
        priced = []
    if not isinstance(priced, list):
        issues.append(_issue("PRICING_TOOLS_NOT_LIST", "error",
                             "pricing.tools must be a list"))
        priced = []
    for p in priced:
        if not isinstance(p, dict):
            issues.append(_issue("PRICED_ENTRY_NOT_OBJECT", "error",
                                 "pricing.tools entries must be objects"))
            continue
        pname = p.get("name")
        if not isinstance(pname, str) or not pname:
            issues.append(_issue("PRICED_NAME_MISSING", "error",
                                 "pricing.tools entry missing tool name"))
            continue
        if pname in priced_names:
            issues.append(_issue("PRICED_DUPLICATE", "error",
                                 f"tool '{pname}' priced more than once"))
        priced_names.append(pname)
        p_issues, _ = _lint_price(p)
        issues += p_issues
    for t in tool_names:
        if t not in priced_names:
            issues.append(_issue("TOOL_UNPRICED", "warning",
                                 f"tool '{t}' has no price; it may serve free"))
    for t in sorted(set(priced_names) - set(tool_names)):
        issues.append(_issue("PRICED_UNKNOWN_TOOL", "error",
                             f"priced tool '{t}' not in tools list"))
    return issues


def lint_publish(publish):
    """Entry/runtime/startCommand/install: the publish-failure surface."""
    issues = []
    if not isinstance(publish, dict):
        return [_issue("PUBLISH_NOT_OBJECT", "error",
                       "publish block must be an object")]
    runtime = publish.get("runtime")
    if runtime not in ("python", "node"):
        issues.append(_issue("PUBLISH_RUNTIME", "error",
                             "runtime must be 'python' or 'node'"))
    entry = publish.get("entry")
    if not isinstance(entry, str) or not entry.strip():
        issues.append(_issue("PUBLISH_ENTRY_MISSING", "error",
                             "entry file missing; marketplace cannot start "
                             "the server"))
    elif runtime == "python" and not entry.endswith(".py"):
        issues.append(_issue("PUBLISH_ENTRY_EXT", "error",
                             "python runtime entry must end .py"))
    elif runtime == "node" and not entry.endswith((".js", ".mjs", ".cjs")):
        issues.append(_issue("PUBLISH_ENTRY_EXT", "error",
                             "node runtime entry must end .js/.mjs/.cjs"))
    if isinstance(entry, str) and entry.strip():
        parts = entry.replace("\\", "/").split("/")
        if entry.startswith(("/", "~")) or ".." in parts or ":" in parts[0]:
            issues.append(_issue("PUBLISH_ENTRY_PATH", "error",
                                 "entry must be a relative path inside "
                                 "the package, no traversal/absolute"))
    start = publish.get("startCommand")
    if not isinstance(start, dict):
        issues.append(_issue("PUBLISH_START_MISSING", "error",
                             "startCommand missing"))
    else:
        if start.get("type") != "stdio":
            issues.append(_issue("PUBLISH_START_TYPE", "error",
                                 "startCommand.type must be 'stdio'"))
        cmd = start.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            issues.append(_issue("PUBLISH_START_COMMAND", "error",
                                 "startCommand.command missing"))
        args = start.get("args", [])
        if not isinstance(args, list) or any(not isinstance(a, str) for a in args):
            issues.append(_issue("PUBLISH_START_ARGS", "error",
                                 "startCommand.args must be a list of strings"))
        elif isinstance(entry, str) and entry and entry not in args \
                and entry not in (cmd or "").split():
            # Exact token match: `python notserver.py` must not satisfy
            # entry `server.py` by substring (re-audit D4 residual).
            issues.append(_issue("PUBLISH_START_ENTRY_DRIFT", "error",
                                 "startCommand does not run the entry file"))
    install = publish.get("install")
    if install is not None and (not isinstance(install, str)
                                or not install.strip()):
        issues.append(_issue("PUBLISH_INSTALL", "error",
                             "build.install must be a non-empty command"))
    elif isinstance(install, str):
        lowered = install.lower()
        unsafe = ("rm -rf", "rm -fr", "curl ", "wget ", "| sh", "|sh",
                  "| bash", "|bash", "sudo ", "chmod 777", "mkfs",
                  "dd if=", "> /dev/", ":(){")
        if any(token in lowered for token in unsafe):
            issues.append(_issue("PUBLISH_INSTALL_UNSAFE", "error",
                                 "build.install contains a destructive or "
                                 "remote-code-execution pattern"))
    return issues


def lint_manifest(manifest):
    """manifest: dict with name, description, version, tools[], pricing{},
    optional publish{} (entry/runtime/startCommand/install)."""
    if not isinstance(manifest, dict):
        return {"ok": False, "score": 0,
                "issues": [_issue("MANIFEST_NOT_OBJECT", "error",
                                  "manifest must be an object")]}
    issues = []
    issues += lint_name(manifest.get("name"))["issues"]
    desc = manifest.get("description")
    if not isinstance(desc, str) or len(desc.strip()) < 40:
        issues.append(_issue("DESC_SHORT", "warning",
                             "description under 40 chars hurts discovery"))
    if isinstance(desc, str) and len(desc) > 500:
        issues.append(_issue("DESC_LONG", "warning", "description over 500 chars"))
    version = manifest.get("version")
    if version is None:
        issues.append(_issue("VERSION_MISSING", "error",
                             "version is required"))
    elif not isinstance(version, str) or not SEMVER_RE.match(version):
        issues.append(_issue("VERSION_FORMAT", "warning",
                             "version should be semver X.Y.Z"))
    tools = manifest.get("tools")
    tool_names = []
    if not isinstance(tools, list) or not tools:
        issues.append(_issue("TOOLS_EMPTY", "error",
                             "tools list empty; marketplace will discover 0 tools"))
    else:
        seen = set()
        for tool in tools:
            issues += lint_tool(tool)
            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                if tool["name"] in seen:
                    issues.append(_issue("TOOL_DUPLICATE", "error",
                                         f"duplicate tool '{tool['name']}'"))
                seen.add(tool["name"])
                tool_names.append(tool["name"])
    issues += lint_pricing(manifest.get("pricing"), tool_names)
    if "publish" in manifest:
        issues += lint_publish(manifest.get("publish"))
    else:
        issues.append(_issue("PUBLISH_MISSING", "warning",
                             "no publish block; entry/startCommand "
                             "unchecked, marketplace start unverified"))
    errors = sum(1 for i in issues if i["severity"] == "error")
    warnings = sum(1 for i in issues if i["severity"] == "warning")
    score = max(0, 100 - 20 * errors - 5 * warnings)
    return {"ok": errors == 0 and warnings == 0, "score": score,
            "errors": errors, "warnings": warnings, "issues": issues,
            "disclaimer": "heuristic lint only; clean result does not "
                          "guarantee marketplace acceptance or discovery"}


# --- Adapters: lint the file a publisher actually ships (D4/D5) ---

def _strip_yaml_comment(raw):
    """Strip an inline ` #comment` outside quotes (valid YAML that the
    v0.2 subset parser false-positived on, re-audit D5)."""
    quote = None
    for i, ch in enumerate(raw):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and i > 0 and raw[i - 1] in " \t":
            return raw[:i].rstrip()
    return raw


def _yaml_scalar(raw):
    raw = _strip_yaml_comment(raw.strip())
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    return raw


def _yaml_flow_list(raw):
    """Parse `args: [server.py, --flag]` flow style; None if not flow."""
    raw = _strip_yaml_comment(raw.strip())
    if not (raw.startswith("[") and raw.endswith("]")):
        return None
    inner = raw[1:-1].strip()
    if not inner:
        return []
    return [_yaml_scalar(part) for part in inner.split(",")]


def parse_mcpize_yaml(text):
    """Parse the mcpize.yaml subset this product ships against: top-level
    scalars (incl. version), folded description, build.install,
    startCommand (block or flow args), and the pricing block with its
    tools list in any key order. Inline comments are stripped.
    Duplicate top-level/pricing keys are reported in `_parse_issues`
    instead of silently overwriting. Not a general YAML parser; unknown
    structure is reported by lint_mcpize_yaml as missing fields."""
    if not isinstance(text, str):
        raise ValueError("yaml text must be a string")
    out = {"publish": {"startCommand": {}}, "pricing": {"tools": []},
           "_parse_issues": []}
    section = None
    desc_lines = []
    in_desc = False
    current_tool = None
    seen_top = set()
    seen_pricing = set()
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if in_desc:
            if indent >= 2:
                desc_lines.append(stripped)
                continue
            in_desc = False
        if indent == 0:
            key, _, val = stripped.partition(":")
            key, val = key.strip(), val.strip()
            if key in seen_top:
                out["_parse_issues"].append(_issue(
                    "YAML_DUPLICATE_KEY", "error",
                    f"duplicate top-level yaml key '{key}'"))
            seen_top.add(key)
            section = key if key in ("build", "startCommand", "pricing") else None
            current_tool = None
            if key == "description" and _strip_yaml_comment(val) in (
                    ">-", ">", "|-", "|"):
                in_desc = True
            elif key in ("name", "description", "runtime", "entry", "version"):
                out[key] = _yaml_scalar(val)
            continue
        # List entries under pricing.tools, any first key (name/price/...).
        if section in ("pricing", "pricingTools") and stripped.startswith("- "):
            current_tool = {}
            out["pricing"]["tools"].append(current_tool)
            section = "pricingTools"
            stripped = stripped[2:].strip()
            if not stripped:
                continue
        key, _, val = stripped.partition(":")
        key, val = key.strip(), val.strip()
        if section == "build" and key == "install":
            out["publish"]["install"] = _yaml_scalar(val)
        elif section == "startCommand":
            if key == "args":
                flow = _yaml_flow_list(val)
                out["publish"]["startCommand"]["args"] = flow if flow is not None else []
                if flow is None:
                    section = "startArgs"
            else:
                out["publish"]["startCommand"][key] = _yaml_scalar(val)
        elif section == "startArgs" and stripped.startswith("- "):
            out["publish"]["startCommand"]["args"].append(
                _yaml_scalar(stripped[2:]))
        elif section == "pricing":
            if key == "tools":
                section = "pricingTools"
            else:
                if key in seen_pricing:
                    out["_parse_issues"].append(_issue(
                        "YAML_DUPLICATE_KEY", "error",
                        f"duplicate pricing yaml key '{key}'"))
                seen_pricing.add(key)
                out["pricing"][key] = _yaml_scalar(val)
        elif section == "pricingTools":
            if current_tool is not None and key in (
                    "name", "price", "description"):
                if key in current_tool:
                    out["_parse_issues"].append(_issue(
                        "YAML_DUPLICATE_KEY", "error",
                        f"duplicate priced-tool yaml key '{key}'"))
                current_tool[key] = _yaml_scalar(val)
    if desc_lines:
        out["description"] = " ".join(desc_lines)
    out["publish"]["runtime"] = out.pop("runtime", None)
    out["publish"]["entry"] = out.pop("entry", None)
    return out


def _normalize_yaml_version(raw):
    """Yaml `version: 1` is the mcpize schema version, not product
    semver. Semver passes through; a bare integer schema version
    normalizes to X.0.0 so version-presence is credited without
    claiming it is the product version (re-audit D5 semantics)."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    raw = raw.strip()
    if SEMVER_RE.match(raw):
        return raw
    if raw.isdigit():
        return f"{raw}.0.0"
    return raw


def lint_mcpize_yaml(text, server_tools=None, version=None):
    """Lint an mcpize.yaml file. server_tools: the server's real TOOLS
    list; when given, yaml priced names are drift-checked against it and
    the tools themselves are linted. Without it, tools are derived from
    pricing names only and TOOL definitions cannot be verified.
    Version resolution: explicit argument, else the yaml version line."""
    try:
        parsed = parse_mcpize_yaml(text)
    except ValueError as e:
        return {"ok": False, "score": 0,
                "issues": [_issue("YAML_UNPARSEABLE", "error", str(e))]}
    issues = list(parsed.pop("_parse_issues", []))
    if server_tools is not None and not isinstance(server_tools, list):
        return {"ok": False, "score": 0,
                "issues": issues + [_issue(
                    "YAML_SERVER_TOOLS_TYPE", "error",
                    "server_tools must be a list of tool objects")]}
    if server_tools is None:
        issues.append(_issue("YAML_NO_SERVER_TOOLS", "warning",
                             "server tool definitions not supplied; "
                             "yaml-vs-server drift unchecked"))
        tools = [{"name": t.get("name"),
                  "description": t.get("description", ""),
                  "inputSchema": {"type": "object",
                                  "properties": {"_": {"type": "string"}}}}
                 for t in parsed["pricing"]["tools"]]
    else:
        tools = server_tools
        server_names = [t.get("name") for t in server_tools
                        if isinstance(t, dict)]
        priced = [t.get("name") for t in parsed["pricing"]["tools"]]
        for n in priced:
            if n not in server_names:
                issues.append(_issue("YAML_TOOL_DRIFT", "error",
                                     f"yaml prices '{n}' but server does "
                                     "not define it"))
        for n in server_names:
            if n not in priced:
                issues.append(_issue("YAML_TOOL_DRIFT", "error",
                                     f"server defines '{n}' but yaml does "
                                     "not price it"))
    manifest = {"name": parsed.get("name"),
                "description": parsed.get("description"),
                "version": version if version is not None
                           else _normalize_yaml_version(parsed.get("version")),
                "tools": tools,
                "pricing": parsed["pricing"],
                "publish": parsed["publish"]}
    result = lint_manifest(manifest)
    result["issues"] = issues + result["issues"]
    result["errors"] = sum(1 for i in result["issues"]
                           if i["severity"] == "error")
    result["warnings"] = sum(1 for i in result["issues"]
                             if i["severity"] == "warning")
    result["score"] = max(0, 100 - 20 * result["errors"]
                          - 5 * result["warnings"])
    result["ok"] = result["errors"] == 0 and result["warnings"] == 0
    return result


def from_server_json(doc):
    """Map an MCP registry server.json document to linter manifest shape."""
    if not isinstance(doc, dict):
        raise ValueError("server.json must be an object")
    tools = doc.get("tools") or []
    return {"name": doc.get("name"),
            "description": doc.get("description"),
            "version": doc.get("version"),
            "tools": tools,
            "pricing": doc.get("pricing")}


REGISTRY_NAME_RE = re.compile(
    r"^[a-z0-9]+(\.[a-z0-9-]+)+/[a-z0-9]+(-[a-z0-9]+)*$")
REGISTRY_TRANSPORTS = {"stdio", "streamable-http", "sse"}


def _lint_registry_server_json(doc):
    """Real MCP registry shape: namespaced name, packages[]/remotes[]
    with transport, no tools/pricing in the document. Those absences
    are unverifiable-from-doc warnings, not TOOLS_EMPTY errors
    (re-audit D4: the real shape scored 50)."""
    issues = []
    name = doc.get("name")
    if not isinstance(name, str) or not REGISTRY_NAME_RE.match(name):
        issues.append(_issue("REGISTRY_NAME_FORMAT", "error",
                             "registry name must be namespaced "
                             "'reverse.domain/server-name'"))
    desc = doc.get("description")
    if not isinstance(desc, str) or len(desc.strip()) < 40:
        issues.append(_issue("DESC_SHORT", "warning",
                             "description under 40 chars hurts discovery"))
    version = doc.get("version")
    if version is None:
        issues.append(_issue("VERSION_MISSING", "error",
                             "version is required"))
    elif not isinstance(version, str) or not SEMVER_RE.match(version):
        issues.append(_issue("VERSION_FORMAT", "warning",
                             "version should be semver X.Y.Z"))
    packages = doc.get("packages")
    remotes = doc.get("remotes")
    if not packages and not remotes:
        issues.append(_issue("REGISTRY_NO_PACKAGE", "error",
                             "registry doc has neither packages nor "
                             "remotes; nothing installable"))
    if packages is not None and not isinstance(packages, list):
        issues.append(_issue("REGISTRY_PACKAGES_TYPE", "error",
                             "packages must be a list"))
        packages = []
    for pkg in packages or []:
        if not isinstance(pkg, dict):
            issues.append(_issue("REGISTRY_PACKAGE_NOT_OBJECT", "error",
                                 "packages entries must be objects"))
            continue
        if not pkg.get("registryType") or not pkg.get("identifier"):
            issues.append(_issue("REGISTRY_PACKAGE_FIELDS", "error",
                                 "package needs registryType and identifier"))
        transport = pkg.get("transport")
        ttype = transport.get("type") if isinstance(transport, dict) else None
        if ttype not in REGISTRY_TRANSPORTS:
            issues.append(_issue("REGISTRY_TRANSPORT", "error",
                                 "package transport.type must be stdio, "
                                 "streamable-http or sse"))
    if remotes is not None and not isinstance(remotes, list):
        issues.append(_issue("REGISTRY_REMOTES_TYPE", "error",
                             "remotes must be a list"))
        remotes = []
    for remote in remotes or []:
        if not isinstance(remote, dict) \
                or remote.get("type") not in REGISTRY_TRANSPORTS:
            issues.append(_issue("REGISTRY_TRANSPORT", "error",
                                 "remote type must be stdio, "
                                 "streamable-http or sse"))
        elif not str(remote.get("url", "")).startswith("https://"):
            issues.append(_issue("REGISTRY_REMOTE_URL", "error",
                                 "remote url must be https"))
    issues.append(_issue("REGISTRY_TOOLS_NOT_IN_DOC", "warning",
                         "registry doc carries no tool definitions; "
                         "discovery unverifiable from this file"))
    if not doc.get("pricing"):
        issues.append(_issue("PRICING_NOT_IN_DOC", "warning",
                             "registry doc carries no pricing; "
                             "monetization unverifiable from this file"))
    errors = sum(1 for i in issues if i["severity"] == "error")
    warnings = sum(1 for i in issues if i["severity"] == "warning")
    return {"ok": errors == 0 and warnings == 0,
            "score": max(0, 100 - 20 * errors - 5 * warnings),
            "errors": errors, "warnings": warnings, "issues": issues,
            "disclaimer": "heuristic lint only; clean result does not "
                          "guarantee marketplace acceptance or discovery"}


def lint_server_json(doc):
    if not isinstance(doc, dict):
        return {"ok": False, "score": 0,
                "issues": [_issue("SERVER_JSON_NOT_OBJECT", "error",
                                  "server.json must be an object")]}
    if doc.get("packages") is not None or doc.get("remotes") is not None:
        return _lint_registry_server_json(doc)
    return lint_manifest(from_server_json(doc))
