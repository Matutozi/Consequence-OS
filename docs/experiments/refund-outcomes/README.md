# What happens when a refund's reply is lost

[fail.txt](fail.txt) is the output of an experiment run on 27 December 2026, on `main` at `b296fef`, before outcomes were recorded. The orders are fictional and the shop is a mock.

- **Part 1:** six ways a call can end. All six left the same audit entry, `forwarded`, so a refund that was made and one that wasn't looked alike.
- **Part 2:** a retry after a timeout, with a new approval. Without a `refund_id` the shop refunded twice. With the same `refund_id` on the retry, it refunded once.

Since then each call gets a second entry saying what came of it (see [What came of a call](../../../README.md#what-came-of-a-call)), and the mock server's refund tool requires a `refund_id`, which must be one the shop already has in its records. The six endings are the first six rows of `TestOutcomeOfACall`, and part 2 is `TestRefundIDs`. `TestAgentStartsOverAndMakesUpAnID` covers an agent that lost the ID.
