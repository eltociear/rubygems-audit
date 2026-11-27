# Recall on real malicious gems (wave 5)

The canaries in `tests/fixtures` were written by us, shaped like the incidents. This file measures
the scanner on the **real artifacts**: removed malicious gems whose extracted contents survive in
public research datasets. Everything was read statically: nothing was installed, built, required
or executed, and no malware is stored in this repository. `recall/manifest.json` lists every
artifact (gem, version, a sha256 over its files, OSV id, group, severity before and after).

Scan date: 2026-11-27.

## Where the artifacts came from

rubygems.org removes malicious gems: of the 5,011 versions that OSV lists as `MAL-` for RubyGems,
5,009 now return 403 from `rubygems.org/downloads`. None of the mirrors we tried (TUNA, USTC,
Aliyun, Tencent, Huawei, Ruby China) still serves a removed version, and Software Heritage only
began archiving rubygems.org in 2026, after most removals. The real copies that survive:

| Source | What it holds | Used as |
| --- | --- | --- |
| [`leedyun/package`](https://github.com/leedyun/package) `RubyGems/` | 825 extracted malicious gem versions; 760 match an OSV `MAL-` id by name and version, the rest are well-known incidents (bootstrap-sass 3.2.0.3, datagrid 1.0.6, simple_captcha2 0.2.3, active-support 5.2.0 ...) | first pass + tuning |
| [`chainguard-sandbox/malcontent-samples`](https://github.com/chainguard-sandbox/malcontent-samples) `ruby/` | loose files from Ruby incidents | held-out (2 gem incidents not in the tuning set) and a non-package stratum |
| rubygems.org | the 2 OSV-listed versions still downloadable | checked separately |

The tuning set is dominated by one campaign: 758 of the 825 are the 2020 typosquat wave that ships a
Windows PE disguised as an image and runs it from `extconf.rb`.

## Results

"HIGH+" means the gem is flagged (exit code 2). 0.1.0 is the engine as published before this
work; 0.2.0 is this commit.

| Group (tuning set, `leedyun/package`) | Gems | 0.1.0 HIGH+ | 0.1.0 MEDIUM+ | 0.2.0 HIGH+ | 0.2.0 MEDIUM+ |
| --- | --- | --- | --- | --- | --- |
| 2020 typosquat wave (disguised PE run at install) | 758 | 758 | 758 | 758 | 758 |
| 2019 `bin/ls` hijack (cryptominer dropper) | 24 | 3 | 3 | 24 | 24 |
| other incidents with code (cookie-eval backdoors, droppers, stealers, beacons) | 31 | 21 | 26 | 29 | 31 |
| **all gems with malicious code** | **813** | **782 (96.2%)** | **787** | **811 (99.8%)** | **813** |
| no code that runs (security placeholder, hello-world, unreferenced data file) | 11 | 0 | 0 | 0 | 0 |
| research PoC beacon (homoglyph name, posts `is_sudo` + Ruby version) | 1 | 0 | 0 | 0 | 0 |

The 0.1.0 column is a genuine blind measurement: those rules were frozen (commit `be74720`)
before anyone looked at these artifacts. The 0.2.0 column is **not** a held-out number; the rules
were tuned on these misses.

**Held-out** (rules frozen in commit `6237532` before the run): the two gem incidents in
malcontent-samples that are not in the tuning set, each placed where the incident ran it
(`extconf.rb` as a declared extension, `Rakefile` as the extension Rakefile).

| Held-out artifact | frozen 0.2.0 (`6237532`) | after post-held-out fixes |
| --- | --- | --- |
| 2020 bitcoin-ruby `extconf.rb` (base64-hidden VBS + `wscript` run) | SAFE (miss) | CRITICAL `encoded_exec` |
| 2023 gunther `Rakefile` (hostname / IP / user beaconed to a raw IP) | MEDIUM (miss at HIGH+) | CRITICAL `host_beacon` |

**Held-out recall at HIGH+: 0 / 2.** Both were fixed afterwards, and that is reported as a fix, not
as recall. Two held-out samples is too few for a rate.

**Non-package stratum** (18 standalone Ruby malware scripts from malcontent-samples, scanned as
single files with no gem context): 1 / 18 HIGH+ before, 7 / 18 after adding the socket-command-loop
rule. The other 11 are GTFOBins-style one-liners (read a file, `setuid`, `dlopen`), an
attacker-side backdoor client and an "infecting simulation". They are capabilities, not
supply-chain payloads, and they stay below HIGH by design.

**Still live on rubygems.org:** 2 of the 5,011 OSV `MAL-` versions. One is now a "Placeholder by
RubyGems security team" (no code, scans SAFE). The other scans CRITICAL (`exfil_host`). We report
it for disclosure instead of naming it here.

## What the real artifacts taught (0.1.0 → 0.2.0)

| Miss | Real shape | Rule change |
| --- | --- | --- |
| bootstrap-sass 3.2.0.3, datagrid 1.0.6, simple_captcha2 0.2.3 | the canary read `req.cookies['___cfduid']`; the real file monkeypatches `Rack::Sendfile#call` and reads `e['http_cookie'.upcase]` | `request_eval` also tracks any Rack-env read of the cookie / `HTTP_X_*` header, however the key is spelled |
| 21 `bin/ls` gems | the gem installs an executable named `ls`; it writes a base64-decoded shell script to `/tmp` and runs it, then calls the real `/bin/ls` | new `shadow` run context (gem executables named like system commands run whenever the user types them), `command_shadowing`, literal base64 payloads decoded and scanned in the same context, `dropper` (write a path, then run it; shell download + `chmod +x` + run) |
| active-support 5.2.0 | `extconf.rb` fetches a binary, writes it to `/tmp`, `system()`s it | `dropper` (written path later executed) |
| ruby-bitcoin 0.0.20, pretty_color 0.8.1 | `system(Base64.decode64("...".gsub("---","")))` | `encoded_exec` |
| chrome_taker 2.0.0 / 4.0.0 | Chrome cookie / Login Data DB read in one file, mailed via SMTP from another; `require_paths` lists files, not dirs | `browser_cred_exfil` (cross-file), `require_paths` entries that name files |

**Still missed:** chrome_taker 0.0.0 / 1.0.0 (MEDIUM). Their code sits at the gem root, outside
`require_paths`, so `require` never loads it. The scanner caps such files at MEDIUM on purpose.
The homoglyph research beacon (SAFE) posts only a flag and the Ruby version. 11 artifacts carry no
code that runs, so there is nothing to detect.

## Precision did not regress

Re-fetched benign sample: the 600 most-downloaded gems (bestgems.org all-time ranking, ranks
1-600, latest versions, fetched 2026-11-27 with `scripts/bulk_scan.py fetch`). Both engines ran
on the same bytes.

| | 0.1.0 | 0.2.0 |
| --- | --- | --- |
| HIGH+ | 0 / 600 | **0 / 600** |
| MEDIUM | 0 | 0 |

## Weaknesses this does not fix

- The tuning set is 93% one campaign. A scanner that only knew "PE file disguised as an image" would
  score 93% on it. Per-group numbers matter more than the total.
- Only 2 real held-out gem incidents could be obtained. Recall on unseen campaigns is unmeasured.
- Payloads that exist only on the attacker's server (the gem fetches stage two) are detected by
  the fetch-and-run shape, never by content.
