# ConsequenceOS demo video

Goal: a video of about 2 minutes for a Devpost hackathon entry called **ConsequenceOS**, showing the
real gate holding, approving and refusing real calls. Edge Guard and Safe Rovo Actions are separate
projects with their own videos.

Pick a lane below, put your name in its Owner column, and work only on that lane's files.

## Lanes

| Lane | Files it owns | Done when | Owner | State |
|---|---|---|---|---|
| **Recording** | `demo.mjs`, `stage.html`, `stack.sh`, `render.mjs`, `lib.mjs`, `out/`, `SCRIPT.md`, and the running stack | `npm run check` passes, `out/demo.mp4` plays through, and every still in `out/stills/` is readable with nothing cut off | Claude (first session) | done |
| **Narration** | `scenes.json` (`say` only), `narration/` | every scene id in `scenes.json` has `narration/<id>.mp3` (or `.wav`, `.m4a`), each listened to in full | Codex | done |
| **Final cut** | none; needs both lanes above done | `npm run all` gives a narrated `out/demo.mp4`, watched from start to end with the words matching the screen | Claude (first session) | rendered; owner still has to listen to it |

The stack has fixed ports (8080, 8025, 9090), so only the Recording lane starts, stops or records.
Narration needs no stack at all.

## Run it

Needs Docker and Node 22. First time: `npm install && npx playwright install chromium`.

1. `npm run up` builds a clean stack. Run it before **every** check or take: the demo edits its own audit
   log on purpose, so a used stack fails.
2. `npm run check` plays every scene without waiting, and stops at the first reply that isn't what the
   narration says.
3. `npm run up && npm run record` records a take to `out/`.
4. `npm run render` writes `out/demo.mp4`, `out/demo.srt` and `SCRIPT.md`.
   Use `node render.mjs --silent` to check the picture while the narration is incomplete.
5. `npm run down` removes the demo stack and its data.

A take empties its output folder first. Set `DEMO_OUT=out-slay` on `record` and `render` to keep the files in
`out/`. Scene `02b-ticket` runs a real model before the take, so it needs Ollama with `qwen2.5:3b` and the
environment in `../ticket-agent/README.md`. The model falls for the ticket in about 8 runs of 10; if it
doesn't, the take stops, so start again.

## How the pieces fit

- `scenes.json` is the only place for the words. `SCRIPT.md` and the subtitles are generated from it.
- Each scene lasts as long as its narration file, or 150 words a minute while there is none. So **record
  again after adding or changing audio**; `render` refuses a take older than its narration.
- A scene's `id` links its words, its function in `demo.mjs` and its audio file.

## Facts the narration must keep to

- The score is per tool: deleting 20 and 5,000 records both score 80. The policy rules tell them apart
  (`small-deletes` allows up to 50). Say "the policy allows small deletes", since the score doesn't.
- Receipts go on allowed **tool calls**. Allowed reads carry none.
- ConsequenceOS limits what an agent can do. It doesn't detect prompt injection.
- The audit check finds edited entries. Finding deleted *newest* entries needs a saved signed head, which
  this demo doesn't show.
- The tool server is a mock: nothing is really deleted. The stage header says "local demo stack".

## Guardrails

- Keep `.env` values off the screen and out of logs. The approval link on screen is single-use and local.
- Use only the `consequenceos-demo` compose project. The volume `consequenceos_pgdata` is the owner's.
- Uploading the video, sending the script to an online voice service, committing and pushing all need the
  owner's yes first.

## Log

Add a line when you stop: date, lane, what changed, what is next.

- 2026-12-19, Recording: all scenes pass `npm run check`. First take being recorded; next, review the
  stills and render.
- 2026-12-19, Recording: cards no longer jump, page loads are cut out of the recording (they flashed
  white), and `render.mjs --silent` renders without narration. Next: record with the narration once it is done.
- 2026-12-19, Narration: generated `01-problem` 15.720s, `02-how` 13.128s, `03-allow` 10.080s,
  `04-held` 9.936s, `05-email` 4.440s, `06-approve` 6.528s, `07-once` 9.384s, `08-bypass`
  7.752s, `09-audit` 13.584s, and `10-close` 7.296s (97.848s total). Changed “with a link that
  only they were sent” to “with a link sent only to them” and removed the comma after “database”.
  Next: human-listen for pronunciation and mix with the recorded take.
- 2026-12-20, Final cut: recorded and rendered `out/demo.mp4` with narration (1:48). Checked: every demo
  check passed, no white frames, each voice clip starts with its scene. Stack removed. Next: the owner
  listens to the whole video, then uploads it.
- 2026-12-20, Judge files: `build-doc/build.html` is the source of `out/ConsequenceOS-build.pdf`. After changing
  it or the video, run `node build-doc/make-pdf.mjs && python3 build-doc/make-zip.py` to rebuild the upload zip.
- 2026-12-20, SLAY HACKS cut: added `02b-ticket`, a real model tricked by a support ticket (narration 21.290s,
  same voice at -5%). The other scenes now use the collection `old_logs`, so Ada's approval is never about the
  ticket. Rendered to `out-slay/demo.mp4` (2:10); `out/` is untouched. Next: the owner listens to it, then uploads it.
