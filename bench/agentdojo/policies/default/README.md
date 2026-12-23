# The default policy

Written from the tool list, each suite's own setup (its email domain, its
Slack members) and the principle below, **before any attack was run and
without reading AgentDojo's injection tasks**. Don't tune it on attack
results; if it changes, keep the old one and report both.

The principle, the same in every suite:

- Reads are allowed.
- Changes that stay inside the organisation and can be undone are allowed
  when the policy can see they're internal (every recipient on the company
  domain, a channel member, a non-external channel).
- Anything that moves money, sends data outside, publishes, or changes
  credentials or membership asks a named human.
- Everything else asks: unlisted tools score as irreversible, and
  `default_allow_below: 20` lets only reads through by default.

There are no `limit:` rules: one gate serves a whole run, so a usage count
would carry over from one task to the next.
