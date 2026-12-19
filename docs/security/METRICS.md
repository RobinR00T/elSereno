# Security metrics

The few numbers that say whether the security programme of this
repository is moving. Each has a definition, a source and the command
that produces it. Record a value with its date; do not quote a number
from memory.

| # | Metric | Definition | Source | Baseline (2026-12-19) | Target |
|---|---|---|---|---|---|
| M1 | Time to verified fix | Median days from a public advisory affecting a dependency or the Go toolchain to the merge on `main` that removes it, verified by govulncheck on `main` | govulncheck and OSV-Scanner runs, Dependabot security PRs | Not measured yet | Critical and reachable: 1 day. Other reachable: 7 days |
| M2 | Reviewed changes | Share of PRs merged to `main` in the period with a completed `ai-security-review` run | GitHub checks API | 0 % (workflow added 2026-12-19) | 100 % of non-Dependabot PRs |
| M3 | Threat model freshness | Days since `docs/security/THREAT-MODEL.md` last changed, compared with the last PR that added an entry point | `git log -1 --format=%cs -- docs/security/THREAT-MODEL.md` | 0 days | Never older than the newest entry point |
| M4 | Pinned actions | Share of `uses:` lines pinned to a full commit SHA | `scripts/audit.sh` section 3 | 71 of 71 (100 %); 0 of 69 before 2026-12-19 | 100 %, enforced |
| M5 | Pinned CI tools | Share of `go install` lines in workflows with a fixed version | `grep -n 'go install' .github/workflows/*.yml` | All but one (`benchstat`, benchmarks only) | All that publish tags |
| M6 | Crypto inventory coverage | Crypto imports found by the search in CRYPTO-INVENTORY.md that appear in the inventory | That search | 15 of 15 import paths (non-test) | 100 % |
| M7 | Fuzz coverage of parsers | Protocol plugins with at least one fuzz target, over plugins registered | `go test -list 'Fuzz' ./internal/protocols/...` against the plugin registry | Not measured yet | Every plugin that parses device bytes |

## Commands

```bash
# M3: threat model age
git log -1 --format=%cs -- docs/security/THREAT-MODEL.md

# M4 and M5: what the audit enforces
scripts/audit.sh --quick

# M6: crypto imports to compare with CRYPTO-INVENTORY.md
grep -rhoE '"(crypto/[a-z0-9/]+|golang.org/x/crypto/[a-z0-9/]+)"' --include='*.go' --exclude='*_test.go' . | sort -u

# M2: AI review runs on merged PRs (needs gh with repo read access)
gh pr list --state merged --base main --limit 50 --json number,mergedAt \
  | jq -r '.[].number' \
  | while read -r n; do
      gh pr checks "$n" --json name,state \
        -q '.[] | select(.name=="review") | "\(.state)"' | sed "s/^/$n /"
    done
```

M1 and M7 need a small script that does not exist yet; until then they
are reported as not measured, not as zero.
