# Narration script

Total: 1:48. Written by `npm run render` from `scenes.json`: change the words there, not here.

| Time | On screen | Say | Audio file |
|---|---|---|---|
| 0:00–0:16 | Agents now take actions | AI agents don't just answer questions any more. They delete records, send emails and change production systems. Most teams either trust the agent, or block it completely. ConsequenceOS is the layer in between. | `narration/01-problem.mp3` |
| 0:16–0:30 | One gate, three answers | It sits between an agent and its tools. Every call gets a consequence score and is checked against your policy: allow, ask a person, or deny. Each tool call it lets through carries a signed receipt. | `narration/02-how.mp3` |
| 0:30–0:42 | Routine work goes straight through | Here, an agent asks to delete twenty records. This policy allows small deletes, so the call goes straight through, and the tool server checks its receipt. | `narration/03-allow.mp3` |
| 0:42–0:53 | A risky call is held | Now it asks to delete five thousand. That call is held, and nothing is deleted. The agent tries to approve its own request, and it's refused. | `narration/04-held.mp3` |
| 0:53–0:58 | The approver gets an email | Instead, a person gets an email with a link sent only to them. | `narration/05-email.mp3` |
| 0:58–1:06 | A person decides | They see the exact action, its consequence score, and the reasons behind it. Ada approves. | `narration/06-approve.mp3` |
| 1:06–1:16 | One approval, one call | The agent repeats the same call, and this time it runs. It tries once more, and it's held again. One approval covers exactly one call. | `narration/07-once.mp3` |
| 1:16–1:25 | No receipt, no action | What if something goes around the gate? The tool server refuses a call with no receipt. A forged receipt is refused too. | `narration/08-bypass.mp3` |
| 1:25–1:39 | A log that shows tampering | Every decision is in an audit log, where each entry is chained to the one before it. So let's cheat. We edit the database to make the held delete look allowed. The check finds the exact entry we changed. | `narration/09-audit.mp3` |
| 1:39–1:48 | No receipt, no action. | ConsequenceOS is open source, and you can run this demo yourself. No receipt, no action. | `narration/10-close.mp3` |
