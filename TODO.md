# TODO

## Retry Pi's deepseek on NVIDIA

On 2026-10-29 Pi on `nvidia` (`http://127.0.0.1:18733/nvidia`) worked on
`meta/muse-glimmer-30b`: 200s, redaction and swap-back, but no cache read
reported in two requests. `deepseek-ai/deepseek-v4.1-flash` failed once with
`upstream unreachable (The connection was closed.)`, NVIDIA dropping the
connection, and `google/gemma-3-4b-it` got a 404 from NVIDIA. Retry deepseek
after a rebuild with `c7b9e0a`, which names the model on a refusal, and see
whether NVIDIA ever reports a cache read.

Pi on Gemini cannot be checked: Pi's `opencode-go` provider has "no API
implementation for google-generative-ai", so it sends nothing. The proxy's
Gemini path through opencode-go is covered by opencode's own requests
(2026-10-20).

## Verification runs on the committed code

Run when the machine is free (they start a process per session, so RAM is
the limit), one at a time:

- The full test suite: `bun test`.
- Hammer, all four formats: `bun proxy/sim/hammer.ts`.
- Restart sweep, all four formats: `bun proxy/sim/restart.ts`, then again
  with `--crash`.
- 2000-seed shaping run in smaller batches: done for `206cda5` (chat,
  gemini, responses clean; anthropic's 14 failures fixed in `fa2200e`, which
  passed seeds 1–400). Left: anthropic seeds 401–2000 on `fa2200e` or later:
  `bun proxy/sim/run.ts --seeds 250 --rounds 300 --from N --format anthropic`.
- Speed comparison against `7f99ed0`, the commit before the last batch of
  code commits (`057ed16`…`9be2929`): hammer's scan p50/p99 and the bench
  timings on the same seeds, each side in its own worktree.

## Check opencode's cheap-read models before restarting on 3b774f4

`3b774f4` prices `deepseek-v4.1-flash` and `muse-spark-1.3-contributor` on
`opencode-go` at their real 0.02x read, so a step there needs about five
times the saving it did. Nothing forces a step as a prompt grows (`pays`
only weighs cost), and opencode sends bodies up to 1.65 MB that shaping kept
small (CACHING.md). Replay an opencode session at the new prices and check
its prompts stay under the model's context; if not, force a step above some
size. Hold the proxy restart until this is done.

opencode traffic goes through the `opencode-ai` route (`routes.json`), which
`prices.ts` does not know, so today it is priced at the common 0.1x read and
`3b774f4` changes nothing there; mapping it to `opencode-go` is what brings
the risk in. The sim can price a replay on either:
`bun proxy/sim/run.ts --route opencode-go --replay <captured.json>` prints
the largest prompt shaped and raw; seeded runs take `--route` and `--model`
too. Seeded sessions stayed bounded (114K largest, against 685K raw).
Left: a long `mimo-v2.6-flash` session
(hundreds of tool calls, 0.02x read; `-free` is not in the table) captured
with `capture.ts`, replayed at both prices.

## Decide opencode's route prices and step size

In the sim (CACHING.md, "Cheap reads and the step size"), a 0.02x read
grows the largest shaped prompt from 95K to 114K at step 10, and a step of
30 is 11% cheaper there with a 138K prompt. opencode traffic is on
`opencode-ai`, which gets no route prices, so none of it applies yet.
Decide together: map `opencode-ai` to `opencode-go` in `prices.ts`, and
give that route a larger step, once a captured session (the check above)
and the models' context limits show the larger prompt fits.

## OpenCode Go's new endpoint

OpenCode Go's docs give `https://opencode.ai/inference/go/` (`openai/v1/...`,
`anthropic/v1/messages`, `google/v1beta/...`); the proxy routes to
`https://opencode.ai/zen/go` (`server.ts`). Still served today. Through the
`opencode-ai` route, `inference/go/openai/v1/chat/completions` and
`.../responses` answered 200 (2026-10-29), and
`google/v1beta/...:streamGenerateContent` answered 200 with cache reads
growing (2026-10-20); `anthropic/v1/messages` is untested.

## Untracked repro

`proxy/sim/repros/chat-5013.json` passes on HEAD; commit it so
`repros.test.ts` keeps it fixed, or delete it.

## Kinds the engine still lets through

Found on `f1f82ef` with a throwaway probe (226 kinds and layouts, three
made-up values each): 16 of 114 secret kinds and 55 of 112 personal kinds got
through. The probe is not in the repo. The names below are its labels, so
write a failing test for the exact layout before adding a rule. Nothing in the
README calls any of these deliberate.

Secrets, the ones to do first:

- Passwords: Dutch and German labels, XML, a table column, `.pgpass`,
  `htpasswd`, a PIN, a passphrase, a LUKS passphrase, and
  `password = connect("…")`.
- Recovery: seed phrases and recovery codes.
- Keys: Discord bot, New Relic, Airtable.
- URLs: AWS presigned links and OAuth callbacks.

Personal:

- National and tax IDs: BSN, PESEL, NHS, Aadhaar, TFN, AHV, personnummer, EIN.
- Documents and numbers: passport, driving licence, plate, VIN, medical record,
  insurance, CVV, IMEI, ICCID, device serial, disk UUID, Bitcoin address.
- Contact: Dutch mobile, UK and Australian phones, Dutch postcode, obfuscated
  and percent-encoded emails, a name in a sign-off, a birth date in prose or
  Dutch. Canadian and Australian addresses are masked only in part, lowercase
  European ones not at all.
- Accounts: GitHub, LinkedIn and Twitter links, git remotes.
- Machine: the user in `ls`, `ps`, `sudo`, `/run/user` and passwd lines, the
  host in `uname`, journal and ssh config lines, some public IPv4 layouts,
  Cisco-style MACs, ssh fingerprints. Also role host names such as `nas` in a
  prompt, and Wi-Fi names that are common words or one plain word mid-line.
- Cloud: RDS, ECR, Azure vault and blob, GCP project, Atlassian and Slack hosts.

Two kinds are masked but do not come back exactly: link-local IPv6 and `nmcli`.

Decide first: IDs, plates and serials look like ordinary numbers, so mask them
only next to a label. Social handles and cloud hosts are often public, so they
may need a switch. Masked though harmless today: a private IP in prose
(`version <ip> released`) and `API_KEY=changeme`.

## Slow spots left after f1f82ef

- `sim.test.ts`, "shaped requests are pure, valid and stepped": the anthropic
  case takes about 6 s of CPU against a 5 s limit, and all four time out on a
  busy machine. The commit before did the same. Fewer rounds or a longer limit
  would fix it.
- A request with a 1.77 MB log takes 3.5 s of CPU, 7 to 8 s on a busy machine:
  `bun proxy/sim/hammer.ts --seeds 1 --from 5008 --requests 62`.
