# What we found scanning the 4,000 most-downloaded Ruby gems

This is the research behind `rubygems-audit`: a real scan of the top of rubygems.org, run with
this exact engine, calibrated so that "clean" means clean before any number is reported. Same
method as [mcp-audit](https://github.com/eltociear/mcp-audit), [npm-audit](https://github.com/eltociear/npm-audit)
and [crate-audit](https://github.com/eltociear/crate-audit).

## Method

1. Ranked gems by all-time downloads (bestgems.org, 210 pages of 20) and took the top 4,000.
2. For each, asked the rubygems.org API for the latest version and downloaded that `.gem` into
   memory. 3,999 were fetched; one download returned 403. Nothing was installed, built or executed.
   Only the files the scanner reads (Ruby / shell sources, `metadata.gz`, and the first bytes of
   image- and text-like files) were kept. The corpus was deleted afterwards.
3. For every gem, worked out what runs when: declared extensions (`extconf.rb`, `mkrf_conf.rb`,
   Rakefile extensions) and everything they `require_relative` / `load` run at **install**;
   `lib/rubygems_plugin.rb` and its requires run on **every `gem` command**; the shipped
   `.gemspec` is evaluated by Bundler for git sources; top-level code in `lib/` (outside any method
   or deferred block) runs at **require**; method bodies and `bin/` run **when called**. `test/`,
   `spec/` and similar are skipped; the gem's own dev `Rakefile` and scripts are capped at MEDIUM.
4. **Calibration set:** ranks 1-1,200 plus every gem in ranks 1,201-4,000 that declares an
   extension or ships a `rubygems_plugin.rb` (135 more): 1,334 gems. **Held-out set:** ranks
   1,201-2,060 minus those, 812 gems. The rules were committed before the held-out run
   (commit `c790673`), and the held-out set was scanned once.
5. **Context-blind baseline:** the same signatures over every file, tests included, at base
   severity, with no comment / message / method-body / combination logic.

Scan date: 2026-11-26.

## Headline

| Result | Calibration (1,334) | Held-out (812) |
| --- | --- | --- |
| Context-blind pass, HIGH+ | 18 (1.3%) | 5 (0.6%) |
| `rubygems-audit`, first pass / frozen rules | 1 (0.07%) | **1 (0.12%)** |
| `rubygems-audit`, final | **0** | **0** |
| MEDIUM (final) | 2 | 2 |
| Fetch errors | 1 | 0 |

**The most-downloaded part of rubygems.org, as published right now, is clean by every
malicious-pattern rule here.** That is the expected result, and it is what makes the scanner
usable. A CRITICAL on a gem you have never heard of only means something if the gems you
already depend on don't trip it.

The calibration hit was a deploy tool whose provider classes declare shell commands as class-body
DSL strings (`cmds install: 'curl … | bash …'`). Class bodies run at `require`, so that string
was escalated, and a doc-option string mentioning `~/.npmrc` next to a URL fired the
credential line rule. Fixes: a pipe-to-shell string in library code with no spawn call on the
line is now a MEDIUM "command string", and the credential line rule needs a read
(`File.read`, `open` …) of the path.

The held-out hit, on the frozen rules, was a configuration-management gem whose parameter doc
(a multi-line `desc "…"` string) shows `rm -rf /` as an example of injected input. The Ruby
model handled heredocs but not multi-line quoted strings. It now tracks them, and the body of
a string or heredoc opened by a message / doc line (`desc`, `puts`, `raise`, `banner =` …) is
demoted. **The final held-out 0 is therefore not blind; the honest held-out number is 1 in 812.**

The four final MEDIUMs are all legitimate: two Chocolatey bootstrap one-liners
(`iex (… DownloadString('https://chocolatey.org/install.ps1'))`, one in a CI script and one in
a Windows provisioning resource), the deploy-tool command string above, and a key-value client
that opens a socket in what the method model reads as top-level code.

## How much of the top of rubygems.org runs code before you call it

| | Gems | Share of 3,999 |
| --- | --- | --- |
| Declares an extension (runs at `gem install`) | **213** | **5.3%** |
| ... `extconf.rb` / Rakefile / `mkrf_conf.rb` / `Cargo.toml` | 222 / 10 / 3 / 1 entries | |
| Ships `lib/rubygems_plugin.rb` (runs on every `gem` command) | **10** | 0.25% |
| Ships its `.gemspec` (Ruby, evaluated for git sources) | 1,929 | 48% |
| Has a `post_install_message` | 136 | 3.4% (47 contain a URL, none a pipe-to-shell) |

Compared with npm (install scripts) or Rust (one crate in five has a build script or is a
proc-macro), RubyGems' install-time surface is small: about one gem in twenty. The plugin
surface is tiny, but those ten gems run code on **every** `gem` invocation, not once.

## What install-time and load-time code actually does

Across the 2,146 gems scanned with context:

| Capability | Gems | |
| --- | --- | --- |
| Extension: mkmf / mini_portile / cmake | 196 | `have_header`, `pkg_config`, `create_makefile` |
| Extension: reads environment | 82 | `*_DIR`, `CC`, `RUBY_CC_VERSION` |
| Extension: spawns a process | 49 | `make`, `pkg-config`, `xcrun`, `git submodule` |
| Extension: installs other gems | 7 | the old `mkrf_conf.rb` trick (`Gem::DependencyInstaller`) |
| **Extension: network I/O** | **2** | both fetch a native library and verify a checksum |
| Gemspec spawns a process | 687 | `git ls-files -z`, almost always |
| Plugin registers an install hook | 5 | `Gem.post_install` / `done_installing` (wrappers, docs, ctags) |
| `lib/` code the method model reads as top-level spawns a process | 539 | INFO only; see the method-model caveat in the README |

**Only 2 of 213 popular extensions touch the network at install, and both verify what they
download.** Popular native gems vendor their C sources or find a system library. A gem whose
`extconf.rb` downloads anything without a checksum, runs an `.exe`, or writes outside its build
directory is unusual enough to review.

## The noise: what looks dangerous but isn't

The context-blind pass flagged 23 gems across both sets. Every one was a false positive:

| Signal | Why it's noise |
| --- | --- |
| `.bashrc` / `authorized_keys` / cron writes (10 gems) | Cloud SDKs provisioning servers, CLIs installing completions, test helpers. All inside methods a user calls. |
| `curl … \| sh` / `iex (iwr …)` (7) | Comments in vendored stdlib code, deploy-tool command templates, CI and Docker scripts that ship in the gem but nothing runs. |
| `security find-generic-password -w` (2) | RubyGems' own macOS keychain credential store. |
| Paste / tunnel host names (2) | Public-suffix data tables, test fixtures. |
| `ENV.inspect` (2) | Debug output in specs and process supervisors, with no network sink. |
| `rm -rf /` (2) | A demo text file and a doc string showing injected input. |
| `gem push --key` (2) | Release tooling, run only when the user asks. |

Beyond HIGH, the engine demoted 140 network calls that the method model placed inside methods
or deferred blocks (`proc { … }`, `define_method`), 35 `verify_mode = VERIFY_NONE` options in
HTTP clients, and 9 persistence writes in CLI methods. The lesson is the same as for MCP servers,
npm and crates: **these are capabilities, not attacks.** The attack is a combination (an
environment dump in a file that POSTs, a credential read next to a webhook, a fetched string
passed to `eval`, a cookie passed to `eval`) or the right capability in the wrong place (a
download in `extconf.rb`, a socket in a plugin).

## Known RubyGems incidents, and the shape each one has

These are public, already-removed incidents. Each has an inert canary in `tests/fixtures/` that
fires at CRITICAL.

- **rest-client 1.6.10-1.6.13 (2019):** a hijacked maintainer account published versions whose
  load-time code fetched Ruby from a paste site, `eval`'d it, and sent the host's environment
  (cloud credentials) to a collector. Shapes: `remote_eval` (fetch into a variable, then `eval`)
  and `env_exfil`, at require time.
- **strong_password 0.0.7 (2019):** a one-line backdoor that, only in production, started a
  thread which slept a random time, then `eval`'d code fetched from a paste site, swallowing
  every exception. `remote_eval` on a top-level line.
- **bootstrap-sass 3.2.0.3 (2019):** a middleware that took a value from a specific cookie,
  base64-decoded it and `eval`'d it: remote code execution on any site that loaded the gem.
  `request_eval`, through the variable flow `x = cookies[…]` then `eval(decode(x))`.
- **atlas-client typosquats (2020):** a Windows executable shipped as `aaa.png`; the gem's
  `extconf.rb` renamed it to `.exe` and ran it at install, and it planted a Startup-folder script
  that swapped cryptocurrency addresses on the clipboard. Shapes: `disguised_binary` (PE header
  under an image extension), `disguised_executable`, `install_runs_exe`, `persistence_write` and
  `clipboard_hijack`.
- **fastlane-plugin typosquats (2025):** plugins imitating a Telegram notifier pointed the bot
  API at an attacker-run Cloudflare Worker, so every bot token, chat id and message went through
  it. Shapes: `token_proxy` (a `/bot#{token}/` path on a host that is not `api.telegram.org`)
  plus a `*.workers.dev` host: `token_exfil`.

The other canaries cover shapes npm and PyPI have been hit with: pipe-to-shell from `extconf.rb`
and from a gemspec, a `rubygems_plugin.rb` posting `~/.gem/credentials`, a reverse shell, a
worm republishing with a stolen key, a CI-gated home-directory wipe, an environment dump at
require time, a base64 `eval` and a DNS beacon.

## Takeaways

1. **`bundle audit` passing tells you nothing about malice.** It covers what has already been
   reported. Scan new and changed dependencies for behaviour: `rubygems_audit.py --lockfile
   Gemfile.lock` on every lockfile change.
2. **Install time is a small, quiet surface.** About 5% of top gems have an extension, and their
   code is boring: header probes and `make`. That is why a download, an `.exe`, a credential path
   or a socket there is worth a human look.
3. **`rubygems_plugin.rb` is the highest-leverage file in the ecosystem.** Only 10 of the top
   4,000 ship one, and it runs on every `gem` command for as long as the gem is installed.
4. **Ruby's real incidents were load-time `eval`.** Four of the five ran no install-time code at
   all; they hid in `lib/`, in code that runs at `require` or on every request. Scanning only
   install hooks would miss them.
5. **Typosquats remain the delivery mechanism** (atlas-client, the fastlane plugins). Check the
   spelling of new dependencies before you scan them.

---

Run it yourself: `python rubygems_audit.py <gem>` or `python rubygems_audit.py --lockfile Gemfile.lock`.
Reproduce the corpus run with `scripts/bulk_scan.py`.

*Findings are pattern matches warranting human review, not verdicts. No gem in the scanned
corpus is accused of anything. Report suspected malicious gems to the RubyGems.org security
team (security@rubygems.org), not as unverified public accusations.*
