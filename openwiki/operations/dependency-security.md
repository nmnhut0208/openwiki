---
type: operations-guide
title: Dependency Security and Vulnerability Overrides
description: How OpenWiki patches transitive dependency vulnerabilities through pnpm-workspace.yaml overrides and minimumReleaseAgeExclude, and how .trivyignore records source-level mitigations for upstream CVEs that lack a patched release.
tags:
  [dependency-security, pnpm, trivy, overrides, vulnerabilities]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-03T08:07:45.574Z
sources:
  - id: openwiki-source-3c0400fdd30d346d70175158
    resource: repo://.changeset/quiet-gitlab-credentials.md
  - id: openwiki-source-34a5e30966a238b15ae701a9
    resource: repo://.changeset/safe-file-glob-patterns.md
  - id: openwiki-source-03e6ffdf1f1f34d1be5951da
    resource: repo://.trivyignore
  - id: openwiki-source-40275cb92c3610938f16ade3
    resource: repo://pnpm-workspace.yaml
  - id: openwiki-source-0ad86abe7202c4e4d6897f34
    resource: repo://src/agent/agent-backend.ts
generated: { by: "openwiki/0.9.0", at: "2026-12-03T08:07:45.574Z" }
---

# Dependency Security and Vulnerability Overrides

OpenWiki's dependency tree pulls many transitive packages that surface security
advisories. Rather than wait for every upstream to cut a patched release — or
fork code to fix a matcher that has no fix yet — the repository maintains two
distinct layers of defense in `pnpm-workspace.yaml` and `.trivyignore`:

- **`pnpm` overrides** force a patched version of a vulnerable transitive
  dependency into the resolution, so the fixed package is what actually gets
  installed. These are applied once a patched release exists.
- **`.trivyignore`** entries acknowledge a CVE for which *no patched release
  exists yet*. Each entry is paired with an in-repo source-level mitigation that
  neutralizes the vulnerability at the call site, and a maintenance note to
  remove both the ignore and the workaround once a fixed version ships.

The two are complementary, not interchangeable. An override changes what is
installed; a `.trivyignore` entry documents why a scanner finding is safe to
ignore and where the compensating control lives.

This page is distinct from the GitLab CI push-credential hardening documented in
[CI Scheduling and Self-Update](../operations/ci-scheduling.md): that is a
source-level mitigation for a *non-dependency* operational risk (credentials
persisting in remote URLs), addressed by an ephemeral `credential.helper` in the
GitLab example rather than by a package override.

## Supply-chain gating in `pnpm-workspace.yaml`

`pnpm-workspace.yaml` is the single file that holds the workspace's
supply-chain posture. It has four interacting blocks.

### `allowBuilds`

```yaml
allowBuilds:
  better-sqlite3: true
  esbuild: true
```

`allowBuilds` opts the two packages that must compile native code at install
time into pnpm's build execution. Only `better-sqlite3` (the SQLite checkpoint
store) and `esbuild` (the build bundler) are permitted; any other package
requesting a build script is blocked, which is the pnpm supply-chain default the
repo keeps tight.

### `minimumReleaseAge` and `minimumReleaseAgeExclude`

```yaml
minimumReleaseAge: 10080
```

`minimumReleaseAge` (in minutes; `10080` = one week) delays installation of
newly published versions so that a compromised release has time to be detected
and pulled before it can enter the dependency tree. This is pnpm's supply-chain
"hold" gate described at <https://pnpm.io/supply-chain-security>.

Some freshly-patched versions must be admitted *before* the one-week gate would
let them through — typically because an override has just force-bumped a package
to a brand-new patched release. The `minimumReleaseAgeExclude` list exempts
those specific versions from the hold:

- Patched transitive dependencies whose overrides land a new release:
  `brace-expansion@5.0.12`, `fast-uri@3.1.8` / `fast-uri@3.1.9`, `hono@4.13.11`,
  `@hono/node-server@2.1.3`, `ip-address@10.7.4`, `katex@0.18.2`,
  `nanoid@3.3.18`, `launch-editor@2.14.2`, `minimatch@11.0.1`, `picomatch@4.0.5`,
  `qs@6.16.0` / `qs@6.16.1`, `shell-quote@1.11.0`, `source-map-js@1.2.2`,
  `undici@7.29.1`.
- Core runtime/test packages that ship frequently and whose pinning cannot wait
  a week: `@modelcontextprotocol/sdk@1.32.1`, `@langchain/core@1.2.4`,
  `@langchain/openai` plus pinned `@langchain/openai@1.5.4` / `1.5.5`,
  `langchain@1.5.3`, `deepagents@1.12.0`, the `@vitest/*` and `vitest` test
  packages (`@vitest/coverage-v8`, `@vitest/expect`, `@vitest/mocker`,
  `@vitest/pretty-format`, `@vitest/runner`, `@vitest/snapshot`, `@vitest/spy`,
  `@vitest/utils`, `vitest@4.1.10` / `vitest@4.1.12`), and `vite@8.1.6`.
- Supporting entries: `@isaacs/nonrecursive-glob-match@1.0.1`,
  `@azure/identity@4.14.1`, `node-abi@3.94.0`.

### `overrides`

The `overrides` block is where vulnerable transitive dependencies are
force-pinned to patched versions. Each override replaces the resolved version
of a package everywhere it appears transitively, so a vulnerable dependency
deep in the tree is upgraded without waiting on the direct parent to widen its
own range. The block is maintained in response to findings from Dependabot,
`pnpm audit`, and Trivy.

The current overrides and the advisories they address:

| Package | Override | Advisory / CVE |
|---|---|---|
| `brace-expansion` | `5.0.12` | `GHSA-mh99-v99m-4gvg`, `GHSA-rgw5-rvv9-x895`, `CVE-2026-102277` |
| `fast-uri` | `3.1.9` | `CVE-2026-75899`, `CVE-2026-75931`, `CVE-2026-75975`, `CVE-2026-76172`, `CVE-2026-84292`, `CVE-2026-84394`, `CVE-2026-86472` |
| `hono` | `4.13.16` | `CVE-2026-93981` |
| `@hono/node-server` | `2.1.6` | (paired `hono` fix) |
| `js-yaml@3` | `^3.15.1` | `GHSA-5p4m-2wfm-xmqj` (quadratic-CPU DoS in `!!omap` resolution) |
| `js-yaml@4` | `^4.3.1` | `GHSA-5p4m-2wfm-xmqj` |
| `katex` | `0.18.2` | `CVE-2026-103923` |
| `nanoid` | `3.3.18` | `GHSA-2v37-7h3g-55p8` |
| `proxy-addr` | `2.0.8` | `CVE-2026-90711` |
| `qs` | `6.16.1` | `CVE-2026-82417`, `CVE-2026-82562` |
| `shell-quote` | `1.11.0` | `CVE-2026-102422` |
| `source-map-js` | `1.2.2` | `CVE-2026-93749` |
| `undici` | `^7.30.1` | `GHSA-4cwx-7wf7-3272`, `-m8rv-5g2x-5cg5`, `-jr45-8vmc-qm54`, `-v3r7-h72x-cjcm`, `-8xcm-r25x-g524`, `CVE-2026-19534`, `CVE-2026-84961` |
| `ip-address` | `10.7.4` | (transitive hardening) |
| `minimatch` | `11.0.1` | (glob-matcher hardening) |
| `launch-editor` | `2.14.2` | (transitive hardening) |
| `vite` | `8.1.6` | (build-tool hardening) |

Two overrides deserve a note on *why* they look the way they do:

- **`js-yaml` uses both major lines.** `js-yaml` is pulled in only by
  `@changesets/cli`, and both majors coexist in the tree, so each major keeps
  its own patched line (`js-yaml@3: ^3.15.1`, `js-yaml@4: ^4.3.1`). The
  `js-yaml@3` / `js-yaml@4` selector syntax lets pnpm override each resolved
  major independently.
- **`fast-uri` is a deep transitive.** It enters the published runtime via
  `@modelcontextprotocol/sdk -> ajv`, so a direct range bump in `package.json`
  would not reach it; the override is what forces `fast-uri@3.1.9` into the
  resolution.

## Unpatchable CVEs and `.trivyignore`

For two CVEs no patched release exists yet, so an override is impossible.
Instead the repo records each in `.trivyignore` and ships a source-level
mitigation that prevents the vulnerable code path from ever being reached. Each
entry carries a maintenance comment: remove the exception *and* the temporary
workaround once a fixed version exists.

### CVE-2026-93687 — `braces` stack-exhaustion DoS

No patched `braces` release exists for this stack-exhaustion denial of service.
OpenWiki's mitigation lives in `src/agent/agent-backend.ts`:

- A `MAX_GLOB_BRACE_NESTING` constant (100) bounds accepted brace depth.
- `exceedsGlobBraceNesting` counts unescaped `{`/`}` depth without interpreting
  the rest of the glob syntax; a pattern exceeding the bound is rejected *before*
  it reaches the recursive parser.
- A `RangeError` fallback in `OpenWikiCompositeBackend.glob` catches the
  upstream broad-glob recursion overflow (`"Maximum call stack size exceeded"`)
  if a pattern survives pre-validation, converting it into the bounded
  model-facing error `"Glob search was too broad. Retry with a narrower path or
  pattern."` rather than crashing the run.

The `.trivyignore` entry instructs maintainers to remove the exception and the
temporary boundary workaround once a fixed `braces` release exists.

### CVE-2026-112366 — `picomatch` repeated-extglob ReDoS

No patched `picomatch` release exists for this repeated-extglob regular
expression DoS. OpenWiki's mitigation is a blanket syntax restriction:
`globPatternError` rejects *any* pattern whose text contains a parenthesis
(matched with `/[()]/`), so extglob forms like `+(*a)` or `**/+(*a).ts` never
reach the matcher.

Critically, the restriction is applied in `OpenWikiCompositeBackend` before any
backend is consulted — the `glob` override validates the pattern, and the
`grep` override validates the optional `glob` file filter — so it covers the
wiki backend, the `/skills/` mount, and the `/conversation_history/` mount
uniformly. The model-facing error is `"Parenthesized glob patterns are disabled
for safety. Retry with simple wildcards or separate searches."`; literal `grep`
queries are unaffected.

The `.trivyignore` entry instructs maintainers to remove the exception and the
syntax restriction when a fixed `picomatch` release exists. This mitigation is
shipped as a changeset in `.changeset/safe-file-glob-patterns.md` and is
described in full in [Agent Runtime, Models, and Middleware](../architecture/agent-runtime.md),
which covers the `OpenWikiCompositeBackend` glob/grep pre-validation security
boundary and the test that pins it.

### Override vs. ignore, summarized

| Mechanism | File | When used | Effect |
|---|---|---|---|
| `pnpm` override | `pnpm-workspace.yaml` `overrides` | A patched release exists | Forces the patched version into the resolution |
| `.trivyignore` entry | `.trivyignore` | No patched release exists; mitigated in source | Records the CVE and points to the source-level compensating control |

## Related pages

- [Agent Runtime, Models, and Middleware](../architecture/agent-runtime.md) — the
  `OpenWikiCompositeBackend` glob/grep pre-validation boundary, the
  `MAX_GLOB_BRACE_NESTING` guard, and the `RangeError` fallback that realize the
  `.trivyignore` mitigations.
- [CI Scheduling and Self-Update](../operations/ci-scheduling.md) — the
  ephemeral GitLab `credential.helper` mitigation for push-credential leakage, a
  separate source-level control for a non-dependency risk.
- [Testing Guide](../testing/overview.md) — the test layout that pins the
  `allowBuilds`, override, and glob-safety behavior.
