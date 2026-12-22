#!/usr/bin/env python3
"""lotus-haross-mcp-manifest-linter MCP server v0.2.1 (stdio JSON-RPC).

Tools: lint_manifest, lint_name, lint_tool, lint_pricing,
lint_mcpize_yaml, lint_server_json. Deterministic heuristic checks;
no network, no keys, no guarantee of marketplace acceptance.
The loop survives malformed lines: parse/shape errors return JSON-RPC
errors and following requests are still answered (Layer-2 D1 fix).
"""
import json
import sys

from linter import (lint_manifest, lint_mcpize_yaml, lint_name,
                    lint_pricing, lint_server_json, lint_tool)

VERSION = "0.2.1"

TOOLS = [
 {"name": "lint_manifest",
  "description": "Full MCP manifest lint: name, description, version, tools, inputSchema, pricing/x402, publish entry/startCommand. Returns score 0-100 plus coded issues. Catches the 0-tools-discovered publish failure before it happens.",
  "inputSchema": {"type": "object",
                  "properties": {"manifest": {"type": "object"}},
                  "required": ["manifest"]}},
 {"name": "lint_name",
  "description": "Check an MCP server name: kebab-case format, padding, all-digit, length, generic-name discovery risk.",
  "inputSchema": {"type": "object",
                  "properties": {"name": {"type": "string"}},
                  "required": ["name"]}},
 {"name": "lint_tool",
  "description": "Check one MCP tool definition: snake_case name and length, description length, deep inputSchema shape, property types, required fields present in properties without duplicates.",
  "inputSchema": {"type": "object",
                  "properties": {"tool": {"type": "object"}},
                  "required": ["tool"]}},
 {"name": "lint_pricing",
  "description": "Check MCP pricing block: protocol, x402 recipient (non-zero), network, asset, per-tool prices finite and at or above the $0.01 minimum, covering every tool exactly once, no priced unknown tools.",
  "inputSchema": {"type": "object",
                  "properties": {"pricing": {"type": "object"},
                                 "tool_names": {"type": "array"}},
                  "required": ["pricing", "tool_names"]}},
 {"name": "lint_mcpize_yaml",
  "description": "Lint the actual mcpize.yaml file text a publisher ships: name, description, runtime, entry, build install, startCommand, x402 pricing. Optionally drift-check priced tools against the server tool definitions.",
  "inputSchema": {"type": "object",
                  "properties": {"yaml_text": {"type": "string"},
                                 "server_tools": {"type": "array"},
                                 "version": {"type": "string"}},
                  "required": ["yaml_text"]}},
 {"name": "lint_server_json",
  "description": "Lint an MCP registry server.json document: maps name, description, version, tools and pricing into the manifest checks and returns score plus coded issues.",
  "inputSchema": {"type": "object",
                  "properties": {"server_json": {"type": "object"}},
                  "required": ["server_json"]}},
]


def call(name, a):
    if not isinstance(a, dict):
        raise ValueError("arguments must be an object")
    if name == "lint_manifest":
        return lint_manifest(a["manifest"])
    if name == "lint_name":
        return lint_name(a["name"])
    if name == "lint_tool":
        issues = lint_tool(a["tool"])
        return {"ok": not issues, "issues": issues}
    if name == "lint_pricing":
        issues = lint_pricing(a["pricing"], a["tool_names"])
        return {"ok": not issues, "issues": issues}
    if name == "lint_mcpize_yaml":
        return lint_mcpize_yaml(a["yaml_text"], a.get("server_tools"),
                                a.get("version"))
    if name == "lint_server_json":
        return lint_server_json(a["server_json"])
    raise ValueError(f"unknown tool {name}")


def _send(payload):
    print(json.dumps(payload), flush=True)


def handle(req):
    method, rid = req.get("method"), req.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05",
                  "capabilities": {"tools": {}},
                  "serverInfo": {"name": "lotus-haross-mcp-manifest-linter",
                                 "version": VERSION}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        p = req.get("params")
        if not isinstance(p, dict):
            result = {"content": [{"type": "text", "text": json.dumps(
                {"error": "params must be an object"})}], "isError": True}
        else:
            try:
                out = call(p.get("name"), p.get("arguments", {}))
                result = {"content": [{"type": "text",
                                       "text": json.dumps(out)}],
                          "isError": False}
            except Exception as e:  # structured error, never crash the loop
                result = {"content": [{"type": "text",
                                       "text": json.dumps({"error": str(e)})}],
                          "isError": True}
    elif method == "ping":
        result = {}
    else:
        if rid is not None:
            _send({"jsonrpc": "2.0", "id": rid,
                   "error": {"code": -32601,
                             "message": f"method not found: {method}"}})
        return
    if rid is not None:
        _send({"jsonrpc": "2.0", "id": rid, "result": result})


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            _send({"jsonrpc": "2.0", "id": None,
                   "error": {"code": -32700, "message": "parse error"}})
            continue
        if not isinstance(req, dict):
            _send({"jsonrpc": "2.0", "id": None,
                   "error": {"code": -32600,
                             "message": "request must be an object"}})
            continue
        try:
            handle(req)
        except Exception as e:  # last-resort guard: loop must survive
            rid = req.get("id")
            if rid is not None:
                _send({"jsonrpc": "2.0", "id": rid,
                       "error": {"code": -32603,
                                 "message": f"internal error: {e}"}})


if __name__ == "__main__":
    main()
