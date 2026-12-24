# ADR-0025: Static analysis, mutation tests and a benchmark in CI

- Status: accepted
- Date: 2026-12-24

## Context

Tests and lint show that the code does what its author thought of. For a tool
that reads hostile input, four more questions matter: does anything dangerous
creep in, does the parser hold for lines nobody thought of, would the tests
notice a bug, and does it stay fast with bounded memory?

## Decision

**Semgrep, with this project's rules only.** `tools/semgrep/rules.yml` states
what must never happen here: code from strings, a shell, values in SQL text,
raw HTML, regexes built from values, and programs or network calls outside the
one file allowed each. Semgrep's public rule packs are fetched from its server
at every run, so a pull request could fail because a pack changed; general
problems are left to CodeQL. `scripts/semgrep.js` first proves that the rules
fire, on samples and on violations planted in every folder. The second part is
there because the first version of the rules had path filters that matched
nothing: all samples passed, and the repository could never have failed.

**CodeQL** (`security-extended`) for the JavaScript and the workflows. It
follows data through the code, which Semgrep's rules don't. It is a workflow
file rather than GitHub's default setup, so that its settings are reviewed like
everything else. The check on a pull request covers the lines it changes; the
job also prints how many results the whole repository has, but not what they
are, because its log is public.

**Property tests** for the parser with fast-check (ADR-0009). The main one: no
username an attacker picks can change the address, the outcome or the count of
an attempt.

**Stryker** for mutation tests of `src/core`, about 3,200 changes. The first
run scored 72%. Tests for the gaps that mattered, mostly rules letting go of old
state, brought it to **89%** (2,872 of 3,223 on 2026-12-24) and found two bugs.
CI runs it in four parts at the same time, about five minutes each, and a part
**fails below 80%**; they scored 83, 87, 89 and 94%. The mark is one number for
all four, so the best part can lose more than the weakest before it fails: the
weekly score is worth a look. It runs when a pull request changes the core,
weekly, and by hand, and is not a required check. The rest of the code is left
out: files, processes and databases make its tests too slow to run thousands of
times.

**Benchmark**: a million hostile lines, compared with the limits stated in the
README, which the check reads from there. The speed limit is well below what CI
measures (about 134,000 lines a second), because shared runners vary; it
catches a rule that became quadratic, not a loss of 10%. Memory is the live heap
after garbage collection, which hardly varies.

**Stryker and Semgrep are installed apart**, in `tools/mutation` and
`tools/semgrep`. Stryker brings about 200 packages and Semgrep about 70, next to
84 for everything else here. Nobody needs them to run the tests or lint, so
`npm ci` doesn't install them. Both are pinned with hashes, no install scripts
run, versions are at least two weeks old (ADR-0003), and Dependabot updates them.

## Alternatives considered

- **Semgrep's `p/javascript` pack**: see above; it also overlaps with CodeQL.
- **Uploading Semgrep's results to code scanning**: another job with write
  access, to show what a failed check already prints.
- **Mutation tests on every pull request**: about 17 minutes of machine time on
  changes that can't affect the result.
- **A mark close to the score**: some changes make no difference to what the code
  does, so 100% can't be reached, and tests would be written for the number.

## Consequences

- A new, legitimate use of something the rules forbid needs a change to the
  rules, in the same pull request, where it is seen.
- `npm audit` in `tools/mutation` reports advisories for packages such as `qs`
  that Stryker uses to upload reports, which is turned off here.
