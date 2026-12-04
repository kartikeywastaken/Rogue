# 🗡️ Rogue

An AI-powered security assessment harness built in Go. Eight specialized agents — Coordinator, Recon, Scanner, four domain specialists, and Analyst — run a dependency-aware pipeline against a target. Every mission gets its own task queue, evidence vault, communication channel, and encrypted checkpoint.

```
go build -o rogue . && ./rogue
```

---

## ⚡ Quick Start

```sh
export ROGUE_PROVIDER=anthropic        # or openai, groq, ollama, etc.
export ANTHROPIC_API_KEY=sk-...
export ROGUE_MODEL=claude-sonnet-4-5
export ROGUE_SCOPE=target.com          # what the agents are allowed to touch
go run .
```

No provider set? `go run .` opens a setup wizard — pick provider, paste key, pick model, done.

---

## 🔌 Providers

| Provider | Env var | 
|---|---|
| `openrouter` *(default)* | `OPENROUTER_API_KEY` |
| `anthropic` | `ANTHROPIC_API_KEY` |
| `openai` | `OPENAI_API_KEY` |
| `gemini` / `google` | `GEMINI_API_KEY` |
| `mistral` | `MISTRAL_API_KEY` |
| `deepseek` | `DEEPSEEK_API_KEY` |
| `xai` / `grok` | `XAI_API_KEY` |
| `groq` | `GROQ_API_KEY` |
| `together` | `TOGETHER_API_KEY` |
| `fireworks` | `FIREWORKS_API_KEY` |
| `cerebras` | `CEREBRAS_API_KEY` |
| `ollama` / `local` | *(none)* |
| `lmstudio` | *(none)* |
| `custom` | `ROGUE_CUSTOM_API_KEY` + `ROGUE_BASE_URL` |

All providers except `anthropic` use the OpenAI Chat Completions protocol. Pick a model that supports tool/function calling. Local models need streaming + function call support.

---

## ⚙️ Configuration

| Variable | Default | Description |
|---|---|---|
| `ROGUE_PROVIDER` | `openrouter` | LLM provider |
| `ROGUE_MODEL` | *(required)* | Model ID |
| `ROGUE_SCOPE` | *(required)* | Comma-separated targets — DNS names, IPs, CIDRs |
| `ROGUE_EXCLUDED` | — | Hosts/IPs/CIDRs to block even if in scope |
| `ROGUE_ALLOWED_PORTS` | *(all)* | Comma-separated TCP ports |
| `ROGUE_ALLOWED_TOOLS` | *(all)* | Tool name allowlist |
| `ROGUE_PREAPPROVED_TOOLS` | — | Pre-authorize named tools in default mode |
| `ROGUE_TIMEOUT` | `3m` | Mission deadline |
| `ROGUE_MAX_ITERATIONS` | `15` | Model rounds per operator |
| `ROGUE_MAX_TOOL_CALLS` | `64` | Total tool executions |
| `ROGUE_MAX_TOKENS` | `50000` | Token budget per mission |
| `ROGUE_MAX_OUTPUT_TOKENS` | `8192` | Output ceiling per response |
| `ROGUE_CONCURRENCY` | `2` | Parallel operators (1–8) |
| `ROGUE_LAB` | `false` | Enable lab/loopback tools |
| `ROGUE_CLOUD` | `false` | Enable cloud enumeration tools |
| `ROGUE_COST_LIMIT_USD` | — | Optional spend cap per mission |
| `ROGUE_STATE_DIR` | `.rogue/` | Encrypted checkpoint directory |
| `ROGUE_RETENTION_DAYS` | `30` | Mission retention |

Credentials are saved to `~/Library/Application Support/rogue/credentials.json` (macOS) with `0600` permissions. Environment variables always override saved values.

---

## 🎯 Execution Modes

| Mode | Behavior |
|---|---|
| **default** | Tools need explicit preapproval (`ROGUE_PREAPPROVED_TOOLS`) |
| **auto** | Tools run freely within scope and capability policy |
| **plan** | No tools — model explains what it would do |

Cycle modes with `shift+tab` in the TUI, or pass `--assessment-mode` headlessly.

---

## 🧰 Arsenal

**Recon**
`dns_lookup` `port_scan` `http_request` `header_analysis` `host_lookup` `dig_lookup` `subdomain_enum` `technology_detect` `whois_cli`

**Web**
`nmap_scan` `curl_request` `ssl_scan` `dir_bruteforce` `active_web_scan` `web_crawl` `form_submit`
`nikto_scan` `nuclei_scan` `dirb_scan` `gobuster_scan` `ffuf_scan` `wfuzz_scan` `wget_fetch` `openssl_scan`

**Binary & File**
`binary_triage` `binwalk_analyze` `strings_extract` `xxd_dump` `exiftool_meta` `file_identify`

**Cloud** *(requires `ROGUE_CLOUD=true`)*
`aws_enum` `gcp_enum` `azure_enum` `cloud_metadata_check`

**Exploit Sandbox** *(requires `ROGUE_LAB=true`)*
`python_exec` `bash_exec` `script_write` `exploit_verify`

**CTF**
`ctf_submit_flag` `ctf_challenge_info` `ctf_start_container` `ctf_stop_container` `ctf_list_containers`

**Auth & Crypto**
`hash_crack` `active_password_spray` `crypto_analyze` `crypto_hash` `jwt_decode` `base64_decode` `cvss_score` `secret_scan`

**Intel / AI**
`ai_redteam` `griffin_secrets` `hydra_probe` `leviathan_plan` `gorgon_assess` `arachne_chains` `cve_lookup` `cve_correlate`

Run `./rogue --list-tools` to see what's available on your system. Missing binaries (nmap, nuclei, etc.) are excluded automatically — install them separately.

---

## 💻 CLI

```sh
# Run the TUI
./rogue

# Headless assessment
./rogue --assess "assess target.com" --assessment-mode auto

# Inspect missions
./rogue --list-missions
./rogue --show-mission <id>
./rogue --show-mission <id> --report-format markdown
./rogue --export-mission <id> --report-format html --output report.html
./rogue --merge-reports <id1>,<id2>
./rogue --delete-mission <id>

# Debug / info
./rogue --check-provider
./rogue --list-tools
./rogue --tool-info nuclei_scan
./rogue --capabilities
./rogue --show-config
./rogue --validate-config
./rogue --list-presets
./rogue --list-operators

# Run a single tool directly (no model needed)
./rogue --tool dns_lookup --operator recon --arguments '{"host":"target.com"}'

# Integrations
./rogue --serve :8080 --api-key <token>   # HTTP API
./rogue --mcp                              # MCP stdio server

# Benchmarks
./rogue --benchmark juice-shop --benchmark-target http://localhost:3000
./rogue --benchmark nyu-ctf --benchmark-target ./challenges/
```

---

## 🖥️ TUI Controls

| Key | Action |
|---|---|
| `enter` | Send |
| `shift+enter` / `ctrl+j` | Newline |
| `/` | Command palette |
| `shift+tab` | Cycle mode: default → auto → plan |
| `esc` | Interrupt running turn |
| `↑` / `↓` | Prompt history |
| `pgup` / `pgdn` | Scroll transcript |
| `ctrl+w` | Toggle War Room |
| `ctrl+c` | Quit |

**Commands:** `/help` `/model` `/provider` `/mode` `/warroom` `/clear` `/new` `/quit`

---

## 🏴 War Room

`ctrl+w` opens a live inspector alongside the transcript. Six tabs:

| Tab | Key | What it shows |
|---|---|---|
| Ops | `1` | Mission lifecycle and task graph |
| Operators | `2` | Agent health and capacity |
| Targets | `3` | Discovered hosts and services |
| Vault | `4` | Findings and observations |
| Arsenal | `5` | Tool availability and quick-run |
| OPSEC & Bench | `6` | Detection log and benchmarks |

**Vault:** `c/h/m/l/i` filter by severity · `e` export (JSON, SARIF, HTML, Markdown, PDF)  
**Arsenal:** `/` filter · `enter` quick-run form  
**OPSEC:** `p/r/t` set profile/RoE/team · `d` detection log · `b` run benchmark  
**Approval dialogs:** `y` once · `a` always (exact args) · `n` deny

---

## 🔐 State & Security

- Missions are checkpointed with **AES-256-GCM** encryption to `.rogue/` (gitignored)
- Process lease separates live missions from crashed ones — startup recovers cleanly
- Scope is enforced in code, never from model output — models cannot widen their own scope
- Tool grants via `Harness.ApproveTool` are single-use, expiring within one hour
- Child processes get a minimal env — no provider credentials leak to tools
- Credential exports redact secret values; raw observations stay in the vault

---

## 🏗️ Code Layout

```
main.go / config.go      flags, provider setup, inspection commands
internal/engine/         mission composition, cell orchestration
internal/agent/loop.go   model → tool → observation loop
internal/arsenal/        all tools — recon, web, cloud, binary, CTF, sandbox
internal/llm/            provider adapters, streaming, retries, budget
internal/mission/        lifecycle, task graph, phases
internal/evidence/       vault, finding dedup, provenance
internal/storage/        AES-GCM checkpoints, recovery
internal/sandbox/        confined Python/bash execution
internal/whitebox/       static source analysis
internal/cloud/          AWS/GCP/Azure enumeration
internal/research/       exploit chains, privilege escalation
internal/api/            HTTP API (--serve)
internal/mcp/            MCP JSON-RPC 2.0 server (--mcp)
internal/bench/          benchmark suites
internal/export/         report serialization (JSON/MD/SARIF/HTML/PDF)
internal/opsec/          detection signals, IOC recording
internal/tui/            terminal UI
```

```sh
GOCACHE=/private/tmp/rogue-go-build go test ./...
GOCACHE=/private/tmp/rogue-go-build go build -o rogue .
```
