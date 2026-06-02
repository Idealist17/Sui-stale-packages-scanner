# Sui Stale Packages Scanner

`Sui Stale Packages Scanner` is a Python CLI plus a Codex skill for auditing Sui package families for stale package and stale capability risk. It maps package lineage, extracts Move object/function facts, recognizes high-value object categories, searches live shared/owned objects and dynamic fields, and prioritizes old-version attack paths with endpoint/runtime metadata.

The scanner is designed for protocol security review, CTF/research workflows, and repeatable stale-package triage on Sui mainnet or a custom Sui GraphQL/RPC endpoint.

## What it detects

- Old package versions or old capability paths that may still reach newer shared objects.
- Missing, weak, safe, or unknown version/package gates on functions that mutate candidate objects.
- High-priority live objects based on category, owner, dynamic fields, balance snapshots, and TVL adapter signals.
- Dynamic-field mounted assets under pools, vaults, reserves, managers, registries, and similar containers.
- Partial interaction scan state when endpoints are unstable or long scans are interrupted.

## Repository layout

```text
sui_stale_package_scan/          Python CLI implementation
skills/sui-stale-package-scan/   Codex skill, references, and agent metadata
scripts/install_codex_skill.sh   Local installer for the CLI and Codex skill
tests/                           Unit tests for heuristics and pipeline helpers
```

## Install

### From source

```bash
git clone git@github.com:Idealist17/Sui-stale-packages-scanner.git
cd Sui-stale-packages-scanner
python3 -m pip install -e .
```

Then verify:

```bash
sui-stale-package-scan --help
```

### Install the CLI and Codex skill locally

```bash
./scripts/install_codex_skill.sh
```

This installs the editable Python package, symlinks the CLI into `~/.local/bin`, and copies the skill to:

```text
~/.codex/skills/sui-stale-package-scan
```

Restart Codex after installing the skill.

## Quick start

Run the full pipeline:

```bash
sui-stale-package-scan scan <PACKAGE_ID> \
  --output-dir artifacts \
  --print \
  --format pretty \
  --progress
```

For reproducible endpoint-specific scans, pass explicit endpoints and disable fallback:

```bash
sui-stale-package-scan scan <PACKAGE_ID> \
  --graphql-endpoint <GRAPHQL_URL> \
  --rpc-endpoint <RPC_URL> \
  --no-fallback \
  --progress \
  --output-dir artifacts
```

Default endpoints:

- GraphQL: `https://sui-mainnet.mystenlabs.com/graphql`
- JSON-RPC: `https://fullnode.mainnet.sui.io:443`

If the default GraphQL endpoint is unavailable and fallback is enabled, the scanner may try configured fallback endpoints. Use `--no-fallback` when you need strict reproducibility.

## Pipeline commands

You can run the full scan with `scan`, or run each phase separately:

```bash
sui-stale-package-scan lineage <PACKAGE_ID> --output-dir artifacts
sui-stale-package-scan extract --output-dir artifacts
sui-stale-package-scan recognize --output-dir artifacts
sui-stale-package-scan search --output-dir artifacts
sui-stale-package-scan interactions --output-dir artifacts --progress
```

### `lineage`

Resolves the package family and versions for an input package id.

```bash
sui-stale-package-scan lineage <PACKAGE_ID> --print --format pretty
```

### `extract`

Extracts immutable package, module, struct, and function facts from package versions.

```bash
sui-stale-package-scan extract --output-dir artifacts --refresh-cache
```

### `recognize`

Classifies key structs into categories such as `pool`, `vault`, `reserve`, `config`, `registry`, `admin_cap`, `operator_cap`, and `treasury_cap`.

```bash
sui-stale-package-scan recognize --output-dir artifacts --print --format pretty
```

### `search`

Searches live shared/owned objects and recursively explores selected dynamic fields.

```bash
sui-stale-package-scan search \
  --output-dir artifacts \
  --object-page-size 50 \
  --max-objects-per-type 10000 \
  --dynamic-depth 3
```

### `interactions`

Correlates transactions, old package calls, capability paths, and live objects. If the phase fails or is interrupted, inspect `interactions.partial.json`.

```bash
sui-stale-package-scan interactions \
  --output-dir artifacts \
  --tx-limit 1000 \
  --tx-page-size 50 \
  --progress
```

## Artifacts

The scanner writes JSON artifacts under `--output-dir` (`artifacts` by default):

```text
lineage.json
extract.json
recognize.json
search.json
interactions.json
interactions.partial.json
report.json
```

The most important review targets are:

- `search.high_priority_hits`
- `search.results[].tvl_priority`
- `search.results[].tvl_adapter`
- `interactions.attack_paths`
- `interactions.partial.json.progress`
- `report.top_findings`
- `report.review_queue`
- `report.warnings`

## How to read risk signals

Gate status:

- `SAFE`: candidate core object mutation has a complete version gate or package gate.
- `WEAK`: partial gate signals exist, but the chain is incomplete.
- `MISSING`: candidate core object mutation is visible, but no effective version/package gate is detected.
- `UNKNOWN`: the scanner cannot make a stable determination.

Priority signals:

- `tvl_priority.band` and `score` indicate review priority, not guaranteed USD TVL.
- `proxy_balance_score` captures proxy or nested asset contribution.
- `adapter_bonus` captures structural high-value signals such as manager/vault/pool patterns.
- `score_cap` records the scoring ceiling for that object class.

High-confidence review usually starts with entries where:

```text
review_needed = true
vulnerability_risk in [HIGH, CRITICAL]
tvl_priority.band in [high, critical]
finding_kind in [static_high_risk_hit, live_old_type_acceptance]
```

## Codex skill usage

After installing the skill, ask Codex to use `sui-stale-package-scan` on a package family. The skill guides Codex to run the CLI, focus on high-priority artifacts, and summarize only the decisive evidence instead of dumping full JSON.

The skill files live in:

```text
skills/sui-stale-package-scan/SKILL.md
skills/sui-stale-package-scan/references/
skills/sui-stale-package-scan/agents/openai.yaml
```

## Development

Run tests:

```bash
python3 -m unittest discover -s tests
```

Run the CLI module directly during development:

```bash
python3 -m sui_stale_package_scan --help
```

Generated runtime data is intentionally ignored by git:

```text
artifacts/
.cache/
*.egg-info/
__pycache__/
```

## Notes and limitations

- The scanner uses public Sui endpoints by default; endpoint schema and availability can affect results.
- Some phases are heuristic by design and should be reviewed manually before making audit claims.
- No price oracle is required; value priority can be based on balance snapshots and structural signals.
- `interactions.partial.json` is expected and useful when long scans are interrupted or endpoint bootstrap fails.

## License

No license has been selected yet. Add a license before distributing or accepting external contributions.
