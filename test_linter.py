#!/usr/bin/env python3
"""Tests v0.2.1: v0.2 suite (Lagertha D1-D5) + 1158UTC re-audit fix-list
regressions (yaml subset, registry shape, publish content, checksum).
Run: python3 test_linter.py"""
import copy
import json
import pathlib
import subprocess
import sys

from linter import (lint_manifest, lint_mcpize_yaml, lint_name,
                    lint_pricing, lint_server_json, lint_tool)
from server import TOOLS, VERSION

HERE = pathlib.Path(__file__).parent
RECIPIENT = "0xc47a70730d39f2207a6506c0FD05E0EE014bBE91"
GOOD = {
    "name": "lotus-haross-mcp-manifest-linter",
    "description": "Deterministic MCP manifest lint for publishers: name, "
                   "tools, inputSchema and x402 pricing checks before publish.",
    "version": "0.2.0",
    "tools": [{"name": "lint_manifest",
               "description": "Full manifest lint with score and coded issues.",
               "inputSchema": {"type": "object",
                               "properties": {"manifest": {"type": "object"}},
                               "required": ["manifest"]}}],
    "pricing": {"protocol": "x402", "network": "base",
                "recipient": RECIPIENT, "asset": "usdc",
                "tools": [{"name": "lint_manifest", "price": "0.02"}]},
    "publish": {"runtime": "python", "entry": "server.py",
                "install": "pip install .",
                "startCommand": {"type": "stdio", "command": "python",
                                 "args": ["server.py"]}},
}

passed = failed = 0
def check(label, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print(f"FAIL: {label}")

def codes(issues):
    return {i["code"] for i in issues}

# --- original behaviour kept ---
r = lint_manifest(GOOD)
check("good manifest ok 100", r["ok"] and r["score"] == 100 and r["issues"] == [])
r = lint_manifest({**GOOD, "tools": []})
check("empty tools error", not r["ok"] and "TOOLS_EMPTY" in codes(r["issues"]))
r = lint_manifest({**GOOD, "name": "My MCP!"})
check("bad name format", "NAME_FORMAT" in codes(r["issues"]))
check("generic name warned", "NAME_GENERIC" in codes(lint_name("mcp-server")["issues"]))
check("specific name clean", lint_name("lotus-haross-ema-rsi-bollinger-signal")["ok"])
check("missing name error", not lint_name(None)["ok"])
check("non-string name error", not lint_name(42)["ok"])
bad_tool = {"name": "BadName", "description": "short"}
check("bad tool codes", {"TOOL_NAME", "TOOL_DESC_SHORT",
                         "TOOL_SCHEMA_MISSING"} <= codes(lint_tool(bad_tool)))
req_tool = {"name": "ok_tool", "description": "a long enough description here",
            "inputSchema": {"type": "object",
                            "properties": {"a": {"type": "string"}},
                            "required": ["b"]}}
check("required not in properties",
      "TOOL_REQUIRED_UNKNOWN" in codes(lint_tool(req_tool)))
dup = {**GOOD, "tools": GOOD["tools"] * 2}
check("duplicate tool", "TOOL_DUPLICATE" in codes(lint_manifest(dup)["issues"]))
check("manifest not object", lint_manifest("nope")["score"] == 0)
check("score floors at 0", lint_manifest(
    {"name": "!", "tools": [], "pricing": {"protocol": "x402"}})["score"] >= 0)

# --- D2 pricing bypasses closed ---
base_pricing = copy.deepcopy(GOOD["pricing"])
def pricing_codes(mut):
    p = copy.deepcopy(base_pricing)
    mut(p)
    return codes(lint_pricing(p, ["lint_manifest"]))

check("D2 protocol absent", "PRICING_PROTOCOL" in pricing_codes(
    lambda p: p.pop("protocol")))
check("D2 protocol other + junk recipient",
      {"PRICING_PROTOCOL", "X402_RECIPIENT"} <= pricing_codes(
          lambda p: p.update(protocol="stripe", recipient="junk")))
check("D2 asset doge", "X402_ASSET" in pricing_codes(
    lambda p: p.update(asset="doge")))
check("D2 asset missing", "X402_ASSET" in pricing_codes(
    lambda p: p.pop("asset")))
check("D2 asset contract ok", "X402_ASSET" not in pricing_codes(
    lambda p: p.update(
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")))
for label, price, code in [("nan", "nan", "PRICE_NOT_FINITE"),
                           ("inf", "inf", "PRICE_NOT_FINITE"),
                           ("-inf", "-inf", "PRICE_NOT_FINITE"),
                           ("sub-minimum", "1e-9", "PRICE_BELOW_MINIMUM"),
                           ("bool", True, "PRICE_UNPARSEABLE"),
                           ("zero", "0", "PRICE_NONPOSITIVE"),
                           ("junk", "abc", "PRICE_UNPARSEABLE")]:
    check(f"D2 price {label}", code in pricing_codes(
        lambda p, v=price: p["tools"][0].update(price=v)))
check("D2 zero recipient", "X402_RECIPIENT_ZERO" in pricing_codes(
    lambda p: p.update(recipient="0x" + "0" * 40)))
check("D2 duplicate priced conflicting", "PRICED_DUPLICATE" in pricing_codes(
    lambda p: p["tools"].append({"name": "lint_manifest", "price": "0.99"})))
check("D2 pricing.tools non-list", "PRICING_TOOLS_NOT_LIST" in pricing_codes(
    lambda p: p.update(tools={"lint_manifest": "0.02"})))
check("D2 non-object priced entry", "PRICED_ENTRY_NOT_OBJECT" in pricing_codes(
    lambda p: p["tools"].extend(["junk", 42])))
check("D2 empty pricing dict errors",
      {"PRICING_PROTOCOL", "X402_RECIPIENT", "X402_NETWORK",
       "X402_ASSET"} <= codes(lint_pricing({}, ["lint_manifest"])))
check("D2 network junk", "X402_NETWORK" in pricing_codes(
    lambda p: p.update(network="solana")))
check("extra tool_names None", "TOOL_NAMES_TYPE" in codes(
    lint_pricing(base_pricing, None)))
check("extra tool_names string", "TOOL_NAMES_TYPE" in codes(
    lint_pricing(base_pricing, "lint_manifest")))
check("extra tool_names int", "TOOL_NAMES_TYPE" in codes(
    lint_pricing(base_pricing, 42)))

# --- D3 deep inputSchema ---
deep = {"name": "ok_tool", "description": "a long enough description here",
        "inputSchema": {"type": "object",
                        "properties": {"a": "not-a-dict",
                                       "b": {"type": "banana"}},
                        "required": "a"}}
check("D3 prop not object + bad type + required string",
      {"TOOL_PROP_NOT_OBJECT", "TOOL_PROP_TYPE",
       "TOOL_REQUIRED_TYPE"} <= codes(lint_tool(deep)))
dup_req = copy.deepcopy(req_tool)
dup_req["inputSchema"]["required"] = ["a", "a"]
check("D3 duplicate required",
      "TOOL_REQUIRED_DUPLICATE" in codes(lint_tool(dup_req)))
long_tool = copy.deepcopy(req_tool)
long_tool["name"] = "a" * 500
check("D3 500-char tool name",
      "TOOL_NAME_TOO_LONG" in codes(lint_tool(long_tool)))
nested = copy.deepcopy(req_tool)
nested["inputSchema"]["properties"] = {
    "a": {"type": "object", "properties": {"x": {"type": "banana"}}}}
nested["inputSchema"]["required"] = ["a"]
check("D3 nested prop type", "TOOL_PROP_TYPE" in codes(lint_tool(nested)))

# --- D4 calibration + publish surface ---
no_version = {k: v for k, v in GOOD.items() if k != "version"}
check("D4 version missing error",
      "VERSION_MISSING" in codes(lint_manifest(no_version)["issues"]))
check("D4 padded name", "NAME_PADDED" in codes(
    lint_name("  lotus-haross-linter  ")["issues"]))
check("D4 all-digit name", "NAME_ALL_DIGITS" in codes(
    lint_name("12345678")["issues"]))
unmonetized = {**GOOD, "description": "short", "pricing": None}
r = lint_manifest(unmonetized)
check("D4 unmonetized+short not ok", r["ok"] is False and r["score"] == 90)
no_entry = copy.deepcopy(GOOD)
no_entry["publish"]["entry"] = ""
check("D4 entry missing",
      "PUBLISH_ENTRY_MISSING" in codes(lint_manifest(no_entry)["issues"]))
drift = copy.deepcopy(GOOD)
drift["publish"]["startCommand"]["args"] = ["other.py"]
check("D4 start entry drift",
      "PUBLISH_START_ENTRY_DRIFT" in codes(lint_manifest(drift)["issues"]))
bad_runtime = copy.deepcopy(GOOD)
bad_runtime["publish"]["runtime"] = "ruby"
check("D4 runtime", "PUBLISH_RUNTIME" in codes(
    lint_manifest(bad_runtime)["issues"]))

# --- D5 disk self-lint: real yaml + real server TOOLS, drift-checked ---
yaml_text = (HERE / "mcpize.yaml").read_text()
r = lint_mcpize_yaml(yaml_text, server_tools=TOOLS, version=VERSION)
check(f"D5 self-lint yaml+server = 100 (got {r['score']} {r['issues']})",
      r["ok"] and r["score"] == 100 and r["issues"] == [])
check("D5 server discovers 6 tools", len(TOOLS) == 6)
drifted = yaml_text.replace("lint_name", "lint_ghost")
r = lint_mcpize_yaml(drifted, server_tools=TOOLS, version=VERSION)
check("D5 yaml drift caught", "YAML_TOOL_DRIFT" in codes(r["issues"]))
r = lint_mcpize_yaml(yaml_text)
check("D5 no server tools warns, yaml version credited",
      "YAML_NO_SERVER_TOOLS" in codes(r["issues"])
      and "VERSION_MISSING" not in codes(r["issues"]))
r = lint_server_json({"name": GOOD["name"],
                      "description": GOOD["description"],
                      "version": "0.2.0", "tools": GOOD["tools"],
                      "pricing": GOOD["pricing"]})
check("server.json manifest-shape warns publish missing",
      r["score"] == 95 and codes(r["issues"]) == {"PUBLISH_MISSING"})
check("server.json non-object", lint_server_json("nope")["score"] == 0)

# --- D1 server survives malformed lines, ping still answered ---
lines_in = ["not json at all", "[1,2]", '"hello"', "42",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                        "params": {"name": "lint_manifest",
                                   "arguments": {"manifest": GOOD}}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                        "params": {"name": "lint_pricing",
                                   "arguments": {"pricing": base_pricing,
                                                 "tool_names": None}}}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "ping"})]
proc = subprocess.run([sys.executable, "server.py"], cwd=HERE,
                      input="\n".join(lines_in),
                      capture_output=True, text=True, timeout=30)
check("D1 server exit 0", proc.returncode == 0)
out = [json.loads(x) for x in proc.stdout.strip().splitlines()]
check("D1 replies all 9", len(out) == 9)
check("D1 parse error code", out[0]["error"]["code"] == -32700)
check("D1 non-object codes",
      all(o["error"]["code"] == -32600 for o in out[1:4]))
check("D1 initialize after garbage",
      out[4]["result"]["serverInfo"]["version"] == VERSION)
check("D1 discovers 6 tools", len(out[5]["result"]["tools"]) == 6)
call_out = json.loads(out[6]["result"]["content"][0]["text"])
check("D1 call lint_manifest 100", call_out["score"] == 100)
pricing_out = json.loads(out[7]["result"]["content"][0]["text"])
check("D1 tool_names None coded not crash",
      "TOOL_NAMES_TYPE" in codes(pricing_out["issues"]))
check("D1 ping answered last", out[8]["id"] == 5 and out[8]["result"] == {})

# --- v0.2.1 re-audit fix list (Lagertha 1158UTC, 90/100) ---
r = lint_mcpize_yaml(yaml_text, server_tools=TOOLS)
check(f"v021 self-lint no version arg = 100 (got {r['score']} {r['issues']})",
      r["ok"] and r["score"] == 100)
r = lint_mcpize_yaml(yaml_text.replace("asset: usdc",
                                       "asset: usdc # settlement asset"),
                     server_tools=TOOLS)
check("v021 inline comment ok", r["ok"] and r["score"] == 100)
flow = yaml_text.replace("  args:\n    - server.py", "  args: [server.py]")
r = lint_mcpize_yaml(flow, server_tools=TOOLS)
check("v021 flow args ok", r["ok"] and r["score"] == 100)
price_first = yaml_text.replace(
    '    - name: lint_manifest\n      price: "0.02"',
    '    - price: "0.02"\n      name: lint_manifest')
r = lint_mcpize_yaml(price_first, server_tools=TOOLS)
check("v021 price-before-name ok", r["ok"] and r["score"] == 100)
r = lint_mcpize_yaml(yaml_text + "\nname: other-valid-name\n",
                     server_tools=TOOLS)
check("v021 duplicate top key error",
      "YAML_DUPLICATE_KEY" in codes(r["issues"]) and not r["ok"])
r = lint_mcpize_yaml(yaml_text, server_tools=123)
check("v021 server_tools=123 coded not crash",
      r["score"] == 0 and "YAML_SERVER_TOOLS_TYPE" in codes(r["issues"]))
for label, props in [
        ("items bogus", {"a": {"type": "array", "items": {"type": "bogus"}}}),
        ("nested items bogus",
         {"a": {"type": "array", "items": {"type": "array",
                                           "items": {"type": "bogus"}}}}),
        ("enum empty", {"a": {"type": "string", "enum": []}}),
        ("enum non-list", {"a": {"type": "string", "enum": "x"}}),
        ("additionalProperties bogus",
         {"a": {"type": "object", "additionalProperties": {"type": "bogus"}}}),
        ("no-type garbage", {"a": {"properties": "junk", "items": 42}})]:
    t = {"name": "ok_tool", "description": "a long enough description here",
         "inputSchema": {"type": "object", "properties": props}}
    check(f"v021 D3 {label}", len(lint_tool(t)) > 0)
registry = {"name": "io.github.lotushaross/mcp-manifest-linter",
            "description": "Deterministic MCP manifest lint for publishers "
                           "before publish, score plus coded issues.",
            "version": "0.2.1",
            "packages": [{"registryType": "pypi",
                          "identifier": "lotus-haross-mcp-manifest-linter",
                          "version": "0.2.1",
                          "transport": {"type": "stdio"}}]}
r = lint_server_json(registry)
check(f"v021 registry shape 90 warnings only (got {r['score']})",
      r["score"] == 90 and r["errors"] == 0 and codes(r["issues"]) == {
          "REGISTRY_TOOLS_NOT_IN_DOC", "PRICING_NOT_IN_DOC"})
bad_reg = copy.deepcopy(registry)
bad_reg["packages"][0]["transport"] = {"type": "carrier-pigeon"}
check("v021 registry bad transport",
      "REGISTRY_TRANSPORT" in codes(lint_server_json(bad_reg)["issues"]))
no_publish = {k: v for k, v in GOOD.items() if k != "publish"}
r = lint_manifest(no_publish)
check("v021 publish absent warns 95",
      r["score"] == 95 and "PUBLISH_MISSING" in codes(r["issues"]))
evil = copy.deepcopy(GOOD)
evil["publish"]["install"] = "rm -rf /"
check("v021 install rm -rf",
      "PUBLISH_INSTALL_UNSAFE" in codes(lint_manifest(evil)["issues"]))
evil2 = copy.deepcopy(GOOD)
evil2["publish"]["entry"] = "../server.py"
evil2["publish"]["startCommand"]["args"] = ["../server.py"]
check("v021 entry traversal",
      "PUBLISH_ENTRY_PATH" in codes(lint_manifest(evil2)["issues"]))
substr = copy.deepcopy(GOOD)
substr["publish"]["startCommand"] = {"type": "stdio",
                                     "command": "python notserver.py",
                                     "args": []}
check("v021 startCommand substring bypass closed",
      "PUBLISH_START_ENTRY_DRIFT" in codes(lint_manifest(substr)["issues"]))
check("v021 duplicate tool_names",
      "TOOL_NAMES_DUPLICATE" in codes(
          lint_pricing(base_pricing, ["lint_manifest", "lint_manifest"])))
check("v021 network Base ok", "X402_NETWORK" not in pricing_codes(
    lambda p: p.update(network="Base")))
check("v021 protocol X402 ok", "PRICING_PROTOCOL" not in pricing_codes(
    lambda p: p.update(protocol="X402")))
check("v021 recipient checksum valid (own wallet)",
      "X402_RECIPIENT_CHECKSUM" not in pricing_codes(lambda p: None))
check("v021 recipient checksum typo caught",
      "X402_RECIPIENT_CHECKSUM" in pricing_codes(
          lambda p: p.update(
              recipient="0xc47a70730d39f2207a6506c0FD05E0EE014bBE91"
                        .swapcase().replace("0X", "0x"))))
check("v021 recipient lowercase ok",
      "X402_RECIPIENT_CHECKSUM" not in pricing_codes(
          lambda p: p.update(recipient=RECIPIENT.lower())))

print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
