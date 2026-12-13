# ADR 0015: AI gateway

- Status: accepted for the first M6 PR (2026-12-13).

## Context

Analysts want to use a language model for some tasks, starting with explaining command lines
from Sysmon process events. Later features (estimating how far an actor could move between
devices from stacked ATT&CK techniques, guessing what an external connection is for, timeline
and report drafts) will build on the same path. The model may run on the operator's own hardware
(Ollama, vLLM, LM Studio, llama.cpp) or at a paid provider. Cartographer's rules apply: the core
works with no network egress, optional integrations are off by default, imported evidence is
untrusted and never treated as instructions, and inference is never shown as fact.

## Decisions

**One protocol.** Cartographer speaks the OpenAI-compatible chat completions API
(`/v1/models`, `/v1/chat/completions`), which Ollama, vLLM, LM Studio, llama.cpp's server and
most paid providers offer. No provider SDK is added.

**A separate relay container** (`apps/ai`, Compose profile `ai`, standard-library Python) is the
only thing that talks to a model. It sits on the internal backend network and on an `ai` network
that can reach the outside. The API and worker stay on the internal network. The relay:

- forwards only to base URLs the operator lists in `CARTOGRAPHER_AI_ALLOWED_URLS`;
- resolves the host and refuses public addresses unless the operator set
  `CARTOGRAPHER_AI_ALLOW_REMOTE=true` and the administrator chose a remote provider, then
  connects to the address it checked;
- forwards only system and user text messages (no tools, images or streaming), does not follow
  redirects and caps reply size;
- holds the provider API key (`CARTOGRAPHER_AI_API_KEY` or `_FILE`) and sends it only over HTTPS.

**The API key is not stored in the database.** It lives with the relay, so it is not in database
backups, audit snapshots or API responses, and the API never sees it. The cost is that changing
the key means changing the relay's environment and restarting it, not a field in the app.

**Off by default, in three switches.** Nothing goes to a model unless all of these agree:

1. The operator sets `CARTOGRAPHER_AI_ENABLED=true` and starts the relay with an allowed URL.
2. A system administrator saves a provider (base URL, model, local or remote). Saving checks the
   URL and model through the relay. A remote provider also needs the administrator to confirm
   that the data analysts send will leave the network; who confirmed and when is stored.
3. A workspace administrator allows AI for that workspace (`workspaces.ai_enabled`).

**Every call is logged.** `ai_requests` stores, per workspace and under row-level security,
who asked, the feature and the record it was about, the provider URL, model and location, the
exact system prompt and data sent (with SHA-256), the answer, token counts, time taken and any
error. The application has no DELETE grant on it. Each request also writes an `ai.requested`
audit event. Changing the provider, testing it and the workspace switch are audited too. A
request queued before the provider changed fails instead of going to the new provider.

**Evidence is data, not instructions.** Values from evidence go to the model inside a JSON
object in the user message. The system prompt says every value is untrusted, may contain
instructions that must not be followed, and that the model must not state malicious or benign as
fact. The model has no tools, so an answer can only be text. Answers are stored and shown as
plain text (React escapes them), labelled "AI suggestion, not verified" with the model, host and
who asked, and they never change the inventory.

**Ollama is optional.** A Compose profile `ollama` builds the upstream `ollama/ollama` image with
a non-root user added, read-only root, all capabilities dropped and `OLLAMA_NO_CLOUD=1`. It is on
the `ai` network only. The operator pulls models into its volume.

**First feature:** explain one process start (Sysmon event 1) from a process chain, as an
analyst or lead analyst. Reviewers can read answers but not ask.

## Consequences

- The model can still be wrong or swayed by text in the evidence. The labelling, the log of
  exactly what was sent, and the lack of any action path limit the damage; they do not prevent
  a misleading answer.
- Model answers are not checked against evidence yet. Citation checking is planned with the
  investigation features (M7).
- Requests run on the general worker queue, one model call per task, with no per-user rate
  limit. A slow local model can delay other jobs on a busy worker.
- A relay that needs an outbound HTTP proxy to reach a remote provider is not supported yet: it
  connects directly to the checked address.
