# ADR 0035: Map proposals that scale with the model and place accepted groups

- Status: accepted (2026-12-20).

## Context

ADR 0034 sent map proposals in fixed parts sized for a 16K context. That suits a 9B model on a
laptop, but wastes a large model: a 27B model on a 32 GB card can take a 32K or 64K context and
would see more of the network in one request. Fixed sizes also broke the other way: with one
relationship per client, Qwen 3.5 9B wrote about 5,800 tokens for a 17-host part and ran past a
30-minute timeout on a CPU. Some OpenAI-compatible servers also reject `response_format`.

Accepting a proposed group only tagged its assets. The map did not change, so the analyst still
had to drag the members together and draw the group by hand.

## Decision

**Sizes come from the context window.** `ai_settings.context_window` (migration
`0027_ai_context_window`, 8,192 to 1,048,576, default 16,384) is set on the AI provider page
to what the model server really uses. `mapai.Budget.for_context` derives:

- the longest answer: three eighths of the window, between 2,048 and the relay's 16,384;
- the characters of facts per request: what is left after the answer and about 2,000 tokens for
  the system prompt and schema, at about 2.8 characters per token (measured on the test data);
- assets per request: the smaller of one per 2,000 characters of facts and one per 300 answer
  tokens, between 4 and 60; connection facts are five per asset.

That gives 4 assets per request at 8K, 11 at 16K, 25 at 32K and 54 at 64K and above. The
request route builds the parts with the budget; the worker sends `max_tokens` from it.

**Structured output is a switch.** `ai_settings.structured_output` (default on) decides whether
the schema goes as `response_format`. When off, the same schema is put in the request as
`answer_schema`, and answers are checked by the same code.

**Accepting a group places it.** `core/mapplace.arrange` runs after a group is accepted, for the
run's map. For each segment box holding two or more members of an accepted group, it lays the
box out again: assets in no accepted group first, in their reading order, then each group in
the order it was accepted, each starting on a new row with room for a label. Boxes grow to fit.
Each group gets a rectangle annotation on the "Groups" layer, labelled with its name. The
annotation ids are kept in the suggestion's `applied.frames`, so later accepts move the
existing rectangles instead of drawing new ones. A rectangle the analyst deleted is not drawn
again. Moves write one `map.layout_changed` audit event; rectangles write `annotation.created`
and `annotation.updated`, as when an analyst draws.

## Consequences

- Cartographer cannot read the model server's context size through the relay, so the setting
  can be wrong. A number larger than the server uses makes it truncate facts without saying so.
  The provider page and `docs/ai-setup.md` say this.
- Layout is by grid, inside segment boxes only. Members outside any box, and groups with only
  one member in a box, are tagged but not moved.
- Re-laying a box moves assets an analyst placed by hand inside it. The move is audited and the
  analyst can drag them back; a later accept will move them again.
