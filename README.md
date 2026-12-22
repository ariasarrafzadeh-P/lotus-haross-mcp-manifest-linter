# lotus-haross-mcp-manifest-linter v0.2.1

Deterministic MCP manifest lint for publishers. Born from a real
2026-12-22 failure: a published MCP server discovered **0 tools** because
required manifest pieces were missing. This server catches that defect
class before publish — including in the actual `mcpize.yaml` file you
ship, drift-checked against your server's real tool definitions.

Tools (stdio JSON-RPC, Python stdlib only, no network, no keys):

- `lint_manifest` — full check: name, description, version, tools,
  inputSchema, pricing/x402, publish entry/startCommand. Score 0-100,
  coded issues. `ok` means fully clean (zero errors, zero warnings).
- `lint_name` — kebab-case, padding, all-digit, generic-name risk.
- `lint_tool` — snake_case name/length, deep inputSchema: property
  objects and JSON types (nested), required list-of-strings, no
  duplicates, required fields present in properties.
- `lint_pricing` — protocol, non-zero EIP-55-checksummed x402 recipient,
  network, asset,
  finite prices at/above $0.01, every tool priced exactly once.
- `lint_mcpize_yaml` — lint the shipped `mcpize.yaml` text: runtime,
  entry, build install, startCommand, pricing, yaml-vs-server drift.
- `lint_server_json` — lint an MCP registry `server.json` document
  (namespaced name, packages/remotes, transport; tools/pricing absence
  is an unverifiable-from-doc warning, not an error).

The server loop survives malformed input lines and keeps answering.

Honest limits: heuristic checks only. A clean lint does not guarantee a
marketplace will accept, discover, or rank a server, and it does not
validate against any marketplace's private rules. The yaml parser covers
the mcpize.yaml subset (scalars, folded description, build/startCommand/
pricing blocks), not general YAML.

Run tests: `python3 test_linter.py` (83 checks, incl. disk self-lint of
this repo's own `mcpize.yaml` + server tools = 100 with no version
argument; yaml `version:` line is parsed, inline comments, flow-style
args and price-before-name priced entries are accepted, duplicate yaml
keys error).
