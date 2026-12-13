# Crypto winter Solidity Check

[![Crypto Winter Index](https://crypto-winter.xyz/badge/crypto-winter-index.svg)](https://crypto-winter.xyz/crypto-winter/)

Scan Solidity changes in your GitHub Actions runner. Get High, Medium, and Low counts, file and line annotations, suggested fixes, and a SARIF 2.1.0 report. The MIT-licensed Action has no npm dependencies, compiler, API key, or account requirement. It runs on `ubuntu-latest` and `windows-latest` using Node.js 24.

## Quick start

Add these three lines to an existing job. If it already checks out the repository, add only the scan step.

~~~yaml
steps:
  - uses: actions/checkout@v6
  - uses: umbrellayusan/solidity-quick-check-action@v1.1.0
~~~

For a new workflow, save this as `.github/workflows/solidity.yml`.

~~~yaml
name: Solidity Check
on: [pull_request, push]
permissions:
  contents: read
jobs:
  solidity:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: umbrellayusan/solidity-quick-check-action@v1.1.0
~~~

By default, the Action scans the complete content of each added, modified, or renamed `.sol` file on `pull_request`. On other events it scans the workspace recursively. Zero changed Solidity files produces a successful run and an empty SARIF result list. If your workflow checks out the PR head SHA or disables checkout credentials, use `fetch-depth: 0` so the Action can compare the commits locally. A default shallow PR merge checkout can fetch the single base commit through `origin` when needed.

| Input | Default | Behavior |
| --- | --- | --- |
| `paths` | Empty | Override the default scope with workspace-relative files or directories, separated by commas or newlines. Use `.` for the entire workspace, including on a PR. |
| `fail-on-high` | `false` | Set to `'true'` to return exit code 1 when High matches exist. Reports and outputs are available before the step exits. |
| `comment-on-pr` | `false` | Create or update a bot summary on same-repository PRs. |
| `github-token` | GitHub Actions token | Built-in token used for the optional PR comment. |

Automatic scans skip `node_modules`, `lib`, `test`, `out`, `artifacts`, and `.git`. An explicit path may target an excluded directory other than `.git`. Recursive discovery within that path still skips excluded subdirectories. Symlinks are skipped.

| Output | Value |
| --- | --- |
| `files-scanned` | Number of Solidity files scanned |
| `high`, `medium`, `low` | Counts by severity |
| `sarif-file` | Absolute path to the SARIF report on the runner |

## What a run looks like

~~~mermaid
flowchart LR
    PR["Open or update a PR"] --> Scan["Scan changed Solidity files"]
    Scan --> Summary["Actions summary and line annotations"]
    Scan --> SARIF["SARIF → Security tab with optional upload"]
    Scan --> Comment["Optional PR summary comment"]
~~~

For the [unsafe fixture](fixtures/vulnerable/UnsafeVault.sol), the Actions job summary shows these totals.

| Solidity files | High | Medium | Low |
| ---: | ---: | ---: | ---: |
| 1 | 5 | 3 | 1 |

One High row points to `fixtures/vulnerable/UnsafeVault.sol:17:13` for `SWC-115` and suggests using `msg.sender` or an audited trusted-forwarder scheme for authorization. Summaries show up to 25 findings, and Actions logs show up to 10 annotations per severity. SARIF contains the full set of findings.

## Upload to GitHub Code Scanning

For consistent coverage across PR and default-branch analyses, use the same explicit `paths` on both triggers. Add `actions: read` if required for a private repository and enable GitHub Code Security where applicable. The upload step can still run after the High gate fails.

~~~yaml
name: Solidity Code Scanning
on: [pull_request, push]
permissions:
  contents: read
  security-events: write
jobs:
  solidity:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: umbrellayusan/solidity-quick-check-action@v1.1.0
        id: solidity
        with:
          paths: contracts
          fail-on-high: 'true'
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && steps.solidity.outputs.sarif-file != '' }}
        with:
          sarif_file: ${{ steps.solidity.outputs.sarif-file }}
          category: crypto-winter-solidity
~~~

Replace `contracts` with the Solidity directory in your repository, or use `.`. GitHub can generate alert fingerprints from the checked-out sources when it processes the upload. [GitHub SARIF upload documentation](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

A shortened SARIF result from the fixture looks like this.

~~~json
{
  "ruleId": "SWC-115",
  "level": "error",
  "message": {
    "text": "Use of tx.origin. Use msg.sender or an audited trusted-forwarder scheme for authorization."
  },
  "locations": [{
    "physicalLocation": {
      "artifactLocation": { "uri": "fixtures/vulnerable/UnsafeVault.sol" },
      "region": { "startLine": 17, "startColumn": 13 }
    }
  }]
}
~~~

## Optional PR summary

Run the commenting step once per PR workflow. The concurrency group serializes runs of that workflow for the same PR. The built-in token needs `pull-requests: write`. Fork and Dependabot PRs still get the Actions summary and SARIF. Comment API errors are surfaced as warnings.

~~~yaml
name: Solidity PR Summary
on: pull_request
permissions:
  contents: read
  pull-requests: write
concurrency:
  group: solidity-comment-${{ github.event.pull_request.number }}
  cancel-in-progress: false
jobs:
  solidity:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: umbrellayusan/solidity-quick-check-action@v1.1.0
        with:
          comment-on-pr: 'true'
~~~

The Action uses a hidden marker on its GitHub Actions bot comment and updates that comment on reruns. The comment ends with one link to the optional paid service.

## Checks and scope

| Severity | Patterns |
| --- | --- |
| High | Low-level `.call`, `tx.origin`, `delegatecall`, `selfdestruct`, and sensitive entry points without a recognized authorization guard |
| Medium | An older compiler pragma, possible block-derived randomness, spot AMM state, and discarded low-level return values |
| Low | Integer division before multiplication |

The rules are source-level heuristics for review. They can flag intentionally safe patterns and miss vulnerabilities that require compiler, data-flow, or deployment context. The scanner reads your checkout locally. Optional publishing sends findings and locations to GitHub.

[6-chain deep scans and AI fix patches](https://crypto-winter.xyz/portal/) · 0.99/1.99 USDC per run on Base · No monthly subscription.

## Development and release

Run `node --test test.mjs` on Node.js 24. [CI](.github/workflows/ci.yml) runs the suite and invokes the Action on both [fixtures](fixtures) on Windows and Ubuntu.

1. Push the reviewed commit to `main` in the existing public repository. Check the Windows and Ubuntu CI jobs.
2. On GitHub, draft a new release from that commit using the new tag `v1.1.0`. Select **Publish this Action to the GitHub Marketplace**, check the Action name and branding in the release form, and choose the relevant security category. The account owner can accept the Marketplace Developer Agreement if GitHub prompts for it.
3. Publish the release. Confirm that the repository's Marketplace link shows the new version and that `umbrellayusan/solidity-quick-check-action@v1.1.0` resolves from a consumer workflow. [GitHub Marketplace publishing guide](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace)

[MIT License](LICENSE).
