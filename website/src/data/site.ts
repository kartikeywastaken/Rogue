// All content. Facts come from Rogue's README.md and internal/tui. Session output is illustrative
// (a lab, example hosts). `placeholder: true` marks what the owner must confirm or replace.

export const site = {
  name: 'Rogue',
  role: 'Security-focused harness',
  description:
    'Rogue is a Go security-assessment harness. Eight operators share one plan, one budget and one scope, and nothing runs that you did not allow.',
  url: 'https://rogue.example.dev', // placeholder
  github: 'https://github.com/kartikeywastaken/rogue', // placeholder
  updated: 'November 2026',
};

/** The TUI's three spellings (internal/tui/wordmark.go). */
export const wordmarks = [
  { word: 'RΘԌЦΣ', note: 'R latin · Θ Σ greek · Ԍ Ц cyrillic' },
  { word: 'RФБЏΞ', note: 'R latin · Ф Б Џ cyrillic · Ξ greek' },
  { word: 'RΘԌЏЁ', note: 'R latin · Θ greek · Ԍ Џ Ё cyrillic' },
];

export const install = [
  { label: 'Build', cmd: 'go build -o rogue . && ./rogue' },
  { label: 'Local model', cmd: 'ROGUE_PROVIDER=ollama ROGUE_SCOPE=127.0.0.1 ./rogue' },
  { label: 'Check', cmd: './rogue --check-provider' },
];

type Line = { t: string; k?: 'cmd' | 'dim' | 'hit' | 'ok' | 'tool' | 'warn' };
export type Chapter = { id: string; role: string; title: string; text: string; session: Line[] };

export const chapters: Chapter[] = [
  {
    id: 'coordinator', role: 'coordinator', title: 'Rules before sockets.',
    text: 'Coordinator reads the constraints before anyone touches the network: scope, excluded hosts, allowed ports, the mode and the budget. Nine baseline tasks, eight roles, one plan.',
    session: [
      { k: 'cmd', t: "./rogue --assess 'Assess the configured target'" },
      { k: 'dim', t: 'scope     lab.local, 10.0.8.0/29' },
      { k: 'dim', t: 'excluded  10.0.8.1' },
      { t: 'mode      default · preapproved dns_lookup, header_analysis' },
      { t: 'budget    50000 tokens · 64 tool calls · 3m' },
      { k: 'ok', t: 'plan      9 tasks · 8 roles · recon first' },
    ],
  },
  {
    id: 'recon', role: 'recon', title: 'Discover inside the fence.',
    text: 'Recon resolves names and finds what answers. Redirects and the sockets they really resolve to are checked against scope too, so a 301 cannot walk the run off your lab.',
    session: [
      { k: 'tool', t: 'dns_lookup   lab.local → 10.0.8.4' },
      { k: 'tool', t: 'port_scan    10.0.8.4 · 22 open · 80 open · 443 open' },
      { k: 'tool', t: 'http_request http://lab.local → 301 https://cdn.example.net' },
      { k: 'warn', t: 'refused      cdn.example.net is not in ROGUE_SCOPE' },
    ],
  },
  {
    id: 'scanner', role: 'scanner', title: 'Check what answered.',
    text: 'Up to four observed services become their own Scanner tasks. Nmap runs against one pinned, checked IP with explicit ports; its XML is kept as a protected artifact and the model gets the services.',
    session: [
      { k: 'tool', t: 'nmap_scan    10.0.8.4 -p 22,80,443' },
      { t: '22/tcp   ssh    OpenSSH 9.6' },
      { t: '80/tcp   http   nginx 1.25.3' },
      { t: '443/tcp  https  nginx 1.25.3' },
      { k: 'dim', t: 'xml kept in the vault · 3 services to the model' },
    ],
  },
  {
    id: 'specialists', role: 'specialists', title: 'Four specialists, one budget.',
    text: 'Specialists review the evidence within capacity. A tool that was not pre-approved does not run: it comes back as an approval-required observation, never as a pretend result.',
    session: [
      { k: 'tool', t: 'cve_lookup   nginx 1.25.3 · 4 candidates, unverified' },
      { k: 'tool', t: 'header_analysis https://lab.local · HSTS missing' },
      { k: 'warn', t: 'sqli_scan    approval required · lab only' },
      { k: 'dim', t: 'exfiltrator  no access path observed' },
    ],
  },
  {
    id: 'analyst', role: 'analyst', title: 'A report you can check.',
    text: 'Analyst writes the report from the vault, not from memory. Findings carry their evidence, CVSS v3.1 comes from an explicit vector, and CVE matches stay candidates until something proves them.',
    session: [
      { t: 'report    2 findings · 1 informational · 14 observations' },
      { k: 'hit', t: 'medium 5.3  TLS 1.0 accepted on 10.0.8.4:443' },
      { k: 'dim', t: 'info   ---  Missing HSTS header (needs review)' },
      { k: 'cmd', t: './rogue --show-mission M-7f3a --report-format markdown' },
    ],
  },
];

export const flags = [
  { name: 'assess', summary: 'Run a full assessment without the TUI', synopsis: "rogue --assess 'GOAL' [--assessment-mode default|auto|plan]", detail: 'Executes the same engine headless. Status and tool summaries go to stderr; stdout carries the JSON or Markdown report. Failed assessments export partial evidence and exit non-zero. Ctrl-C cancels through the same lifecycle controls.' },
  { name: 'list-tools', summary: 'Show which tools are available here', synopsis: 'rogue --list-tools', detail: 'Lists the registry and whether each tool’s program is installed. Needs no model credentials. Missing programs are never advertised to the model.' },
  { name: 'check-provider', summary: 'Prove a model can stream and call tools', synopsis: 'rogue --check-provider', detail: 'One small paid request: streaming, a harmless echo tool call, and the model using that result. No assessment target is contacted.' },
  { name: 'tool', summary: 'Run one tool yourself, no model', synopsis: 'rogue --tool NAME --operator ROLE --arguments -', detail: 'Reads one JSON argument object from stdin and runs the real tool. The command grants only that exact action; role, host and port scope and lab gates still apply.' },
  { name: 'list-missions', summary: 'List saved missions', synopsis: 'rogue --list-missions', detail: 'Reads encrypted checkpoints from the state directory. Inspection neither recovers nor prunes missions.' },
  { name: 'show-mission', summary: 'Load a redacted report', synopsis: 'rogue --show-mission ID [--report-format markdown]', detail: 'Raw request and response bodies, artifacts and credential values are left out of the default report.' },
  { name: 'capabilities', summary: 'Probe what the configured model can do', synopsis: 'rogue --capabilities', detail: 'Needs a model key, except with a running local model.' },
];

export const slash = [
  ['/warroom', 'Open the live mission War Room'],
  ['/help', 'Show commands and keys'],
  ['/model', 'Choose the model'],
  ['/provider', 'Change provider, API key, or model'],
  ['/mode', 'Cycle mode: default · auto · plan'],
  ['/clear', 'Clear the transcript'],
  ['/new', 'Start a fresh session'],
  ['/quit', 'Exit Rogue'],
] as const;

export const env = [
  ['ROGUE_SCOPE', 'Exact DNS names, IPs or CIDRs. Subdomains need their own entries. Empty scope blocks every target network tool.'],
  ['ROGUE_EXCLUDED', 'Hosts, IPs or CIDRs denied even when otherwise in scope.'],
  ['ROGUE_ALLOWED_PORTS', 'Optional TCP port list; empty keeps host-level scope.'],
  ['ROGUE_PREAPPROVED_TOOLS', 'Explicit prior authorization for named tools in default mode.'],
  ['ROGUE_PROVIDER', 'openrouter (default), anthropic, openai, gemini, groq, ollama, lmstudio, custom and more.'],
  ['ROGUE_MODEL', 'Required. A tool-capable model at that provider.'],
  ['ROGUE_TIMEOUT', 'Mission deadline, default 3m.'],
  ['ROGUE_MAX_TOOL_CALLS', 'Executions attempted, default 64.'],
  ['ROGUE_MAX_TOKENS', 'Per-mission token budget, default 50000.'],
  ['ROGUE_CONCURRENCY', 'Active operators, default 2, range 1 to 8.'],
  ['ROGUE_LAB', 'Enable gated loopback lab tools; default false.'],
  ['ROGUE_STATE_DIR', 'Checkpoints and key, default .rogue/ in the working directory.'],
] as const;

export const files = [
  ['.rogue/', 'State directory, mode 0700. Ignored by Git.'],
  ['.rogue/state.key', 'The local AES-256-GCM key, mode 0600. Back it up with the checkpoints.'],
  ['.rogue/*.state', 'Encrypted mission checkpoints with raw evidence, up to 32 MiB each, written by atomic rename. Terminal missions older than 30 days, or beyond the newest 100, are cleaned at startup.'],
  ['credentials.json', 'Saved provider keys in your user config dir (macOS: ~/Library/Application Support/rogue/), mode 0600. A key file readable by others is refused.'],
] as const;

export const modes = [
  ['default', 'Tools need explicit pre-approval and still obey scope and role restrictions.'],
  ['auto', 'Tools may run within the configured scope and capability policy.'],
  ['plan', 'No tools are advertised or run. The model can explain a plan.'],
] as const;

export const killChain = ['recon', 'weaponize', 'deliver', 'exploit', 'install', 'c2', 'actions'];
export const roles = ['coordinator', 'recon', 'scanner', 'exploiter', 'infiltrator', 'exfiltrator', 'ghost', 'analyst'];
