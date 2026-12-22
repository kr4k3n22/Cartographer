# Setting up AI features

AI features are optional and off by default. With them on, an analyst can ask a language model
to explain a Sysmon process command line, explain a selection on the map, or propose structure
for a map (segment names and roles, device types, groups and likely relationships). Answers are
shown as unverified suggestions, and every request is logged with exactly what was sent. The
design is in [ADR 0015](decisions/0015-ai-gateway.md), [ADR 0024](decisions/0024-ai-on-the-map.md),
[ADR 0034](decisions/0034-ai-map-proposals.md) and [ADR 0035](decisions/0035-ai-scaling-and-placement.md).

Cartographer works with any server that has an OpenAI-compatible API (`/v1/models` and
`/v1/chat/completions`):

- **Self-hosted:** Ollama (a Compose profile is included), vLLM, LM Studio or llama.cpp's server.
- **Paid providers:** any provider with an OpenAI-compatible endpoint. This needs an extra
  opt-in, because the data analysts send leaves your network.

## How the pieces fit

- **The AI relay** (`cartographer-ai`, Compose profile `ai`) is the only container that talks to a
  model. It forwards only to the base URLs you list, refuses public addresses unless you allow
  them, and holds the API key.
- **The API and worker** stay on the internal network. They reach the model only through the
  relay.
- **A system administrator** picks the provider and model on the **AI provider** page.
- **Each workspace administrator** decides whether their workspace uses AI, on the workspace's
  **AI** page. That page also shows the request log.

## Option A: Ollama in the same Compose project

1. Add this to `.env`:

   ```sh
   CARTOGRAPHER_AI_ENABLED=true
   CARTOGRAPHER_AI_ALLOWED_URLS=http://cartographer-ollama:11434/v1
   ```

2. Build and start with both profiles:

   ```sh
   docker compose --profile ai --profile ollama up -d --build
   ```

   The Ollama image is built locally from the upstream `ollama/ollama` image (MIT). Its pinned
   version is set by `CARTOGRAPHER_OLLAMA_VERSION`, default 0.40.22. Compose adds a non-root
   user and runs it read-only, with Ollama's cloud features turned off.

3. Pull a model into it. This needs internet access from the Docker host. The model is stored
   in the `ollama-models` volume.

   ```sh
   docker compose exec cartographer-ollama ollama pull qwen3.6:27b
   docker compose exec cartographer-ollama ollama list
   ```

   See [Choosing a model](#choosing-a-model) below. In short:
   - Small models (up to about 9B parameters) run on a CPU, slowly. A command-line explanation
     takes tens of seconds; a map proposal part takes 10 to 30 minutes.
   - A GPU makes a large difference. To use one, add a GPU reservation to the
     `cartographer-ollama` service in a Compose override file. See Docker's GPU documentation.
   - The default limit for one answer is `CARTOGRAPHER_AI_TIMEOUT=300` seconds.

   For an offline site, pull the model on a connected machine and copy the model files into the
   volume. Alternatively, run `ollama create` from a GGUF file you bring in.

4. Sign in as a system administrator and open **AI provider**.
   1. Enter the base URL `http://cartographer-ollama:11434/v1` and press **List models**.
   2. Pick the model, choose **In my network**, tick **Use this provider** and save.
   3. Press **Test saved provider**. It sends one fixed sentence and no workspace data.

5. In each workspace that should use AI, a workspace administrator opens **AI** and ticks
   **Allow AI features in this workspace**.

## Option B: a model server elsewhere on your network

Use this for Ollama on another machine, or vLLM, LM Studio or llama.cpp on a GPU server.

1. Make the server listen on an address the Docker host can reach.
   - For Ollama, set `OLLAMA_HOST=0.0.0.0:11434` on that machine.
   - Restrict who can reach it with that machine's firewall. Ollama has no authentication of
     its own.
2. List the server in `.env` and start the relay:

   ```sh
   CARTOGRAPHER_AI_ENABLED=true
   CARTOGRAPHER_AI_ALLOWED_URLS=http://10.20.5.40:11434/v1
   ```

   ```sh
   docker compose --profile ai up -d
   ```

3. Set the provider as in Option A, step 4, with that URL.

The relay treats private addresses (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, loopback,
link-local and IPv6 unique-local) as inside your network. A host name is resolved, and every
address it resolves to must be private.

If the server uses HTTPS with an internal certificate authority:
1. Mount the CA file into the relay in a Compose override.
2. Set `CARTOGRAPHER_AI_CA_FILE` to its path.

If the server needs an API key, see the next section. The key is only sent over HTTPS.

## Option C: a paid or hosted provider

Data analysts send to AI features leaves your network. For the command-line feature, that data
is the program, command line, parent, account and computer name. Check the provider's terms and
your organisation's rules first.

1. Add this to `.env`:

   ```sh
   CARTOGRAPHER_AI_ENABLED=true
   CARTOGRAPHER_AI_ALLOWED_URLS=https://api.provider.example/v1
   CARTOGRAPHER_AI_ALLOW_REMOTE=true
   CARTOGRAPHER_AI_API_KEY=your-key
   ```

   You can also put the key in a file mounted into the relay and set
   `CARTOGRAPHER_AI_API_KEY_FILE` to its path.

   The key stays in the relay container. It is not stored in the database, shown in the app or
   written to logs. To change it, edit `.env` and run:

   ```sh
   docker compose --profile ai up -d cartographer-ai
   ```

2. On **AI provider**:
   1. Enter the URL and choose **Outside my network**.
   2. Tick the confirmation that data will leave the network.
   3. Pick the model and save.

   The page records who confirmed it and when.

The relay connects straight to the provider. It does not use an outbound HTTP proxy yet, so the
Docker host must be able to reach the provider directly.

## Map proposals

On the map, open **AI proposals** in the left panel and press **Propose structure with AI**. Any
analyst who can edit the workspace can do this.

What happens:

1. Cartographer collects numbered facts about the map's segments and assets: names, addresses,
   MAC vendors, the device identification result, services, looked-up names, connections between
   assets on the map and existing relationships. Internet addresses are summarised per asset
   rather than listed as assets. Analyst notes go in only where an analyst wrote them.
2. The facts are split into parts sized for the model (see
   [Context window and part size](#context-window-and-part-size)). Each part is one model
   request, the parts are sent one after another, and each one shows up in the request log.
3. The model answers in a fixed JSON format. The API checks every item: it must cite facts it was
   sent, name only assets and segments in its part, and use only ports and protocols that appear
   in those facts. Items that fail are kept as **discarded**, with the reason, so you can see
   what the model got wrong.
4. The rest show on the map as dotted, amber suggestions. Nothing changes until someone clicks a
   suggestion and presses **Accept**. You can edit the name, role, asset type or relationship
   type before accepting. Accepted relationships are saved as analyst assertions with the AI's
   confidence and a note that says which model proposed them, from which facts, and who accepted
   them.
5. Accepting a group also changes the map: its members are moved next to each other inside
   their segment's box (the box grows to fit), and a labelled amber box is drawn around them on
   the **Groups** layer. Each later accept lays out all accepted groups again, so earlier boxes
   stay around their members. The boxes are ordinary drawings: move, restyle or delete them like
   any other.

Running it again replaces the pending suggestions from the earlier run. Accepted and rejected
ones stay.

On a CPU this is slow: a 9B model on a 4-core server writes about 4 tokens a second, so a part
at the 16K setting (up to 6,144 tokens of answer) can take over 30 minutes. For CPU-only
installs, set `CARTOGRAPHER_AI_TIMEOUT=3600` in `.env` and turn thinking off (below), or set the
context window to 8192 for shorter parts. With a GPU that holds the model, a part takes well
under a minute.

### Context window and part size

Set **Context window** on the **AI provider** page to the context the model server really gives
the model. For the bundled Ollama that is `CARTOGRAPHER_OLLAMA_CONTEXT` in `.env` (default
16384). Map proposals work out from it how much to send:

| Context window | Assets per request | Facts per request (characters) | Longest answer (tokens) |
| --- | --- | --- | --- |
| 8,192 | 4 | about 8,700 | 3,072 |
| 16,384 | 11 | about 23,000 | 6,144 |
| 32,768 | 25 | about 52,000 | 12,288 |
| 65,536 or more | 54 | about 132,000 | 16,384 |

Bigger parts mean fewer requests and let the model see more of the network at once, which helps
with groups and relationships. If you set a larger number than the server uses, Ollama cuts the
facts short without saying so, and answers get worse.

Untick **The server accepts a JSON schema** for servers that reject `response_format`. The
schema is then written into each request instead, and answers are checked the same way.

## Choosing a model

The model must fit in your GPU's memory (or in RAM, for CPU-only). A model that spills from the
GPU into system memory runs at CPU speed. Map proposals need a model that follows a JSON schema
and respects "only use these facts", so very small models (4B and under) are not recommended for
them.

Local models we suggest, from public benchmarks in December 2026 and our own runs on the
home-lab test data (see below):

| Hardware | Model (Ollama tag) | Size | Context to set | Notes |
| --- | --- | --- | --- | --- |
| CPU only, 16 GB RAM | `qwen3.5:9b` | 6.6 GB | 16384 | Tested here. Works, but slow. |
| GPU with 12 to 16 GB | `gemma4:12b` | 8 GB | 16384 | Good JSON in public tests. Turn thinking off. |
| GPU with 16 GB | `gpt-oss:20b` | 14 GB | 16384 | Fast on a 16 GB card. Apache 2.0. |
| GPU with 24 GB | `qwen3.6:27b` | 17 GB | 16384 to 32768 | The most reliable JSON of the local models in public tests. |
| GPU with 32 GB (RTX 5090) | `qwen3.6:27b` | 17 GB | 32768 | The default we suggest. `gpt-oss:20b` with 65536 is the faster choice. |
| 48 GB or more, or a 64 GB Mac | `qwen4:35b-a3b` | 37 GB | 65536 | Mixture of experts, fast for its size. Apache 2.0. |

Only `qwen3.5:9b` was run against Cartographer's test data (on a CPU, see below). The other rows
come from public benchmarks in December 2026. Run the evaluation script on your own hardware to
check a model before relying on it.

For a 32 GB card, in `.env`:

```sh
CARTOGRAPHER_OLLAMA_CONTEXT=32768
CARTOGRAPHER_AI_REASONING_EFFORT=none
```

then `docker compose exec cartographer-ollama ollama pull qwen3.6:27b`, and on **AI provider**
pick the model and set **Context window** to 32768.

Check the licence of the model you pick. Qwen and gpt-oss models are Apache 2.0. Gemma models use
Google's Gemma terms.

Thinking (reasoning) mode makes these models write a long hidden draft before the answer. On a
CPU that doubles the wait or worse, and in our runs it did not make map proposals better. To turn it
off, set `CARTOGRAPHER_AI_REASONING_EFFORT=none` in `.env` and restart the relay
(`docker compose --profile ai up -d cartographer-ai`). The relay then sends
`reasoning_effort: "none"` with every request. Ollama 0.40 understands it for Qwen 3.5 and 3.6
and Gemma 4. Leave it unset for servers that reject unknown fields.

Hosted models are much stronger and much faster, and need Option C above because the facts leave
your network. Any provider with an OpenAI-compatible endpoint that supports
`response_format` with a JSON schema works. Anthropic's OpenAI-compatible endpoint
(`https://api.anthropic.com/v1/`) does, with Claude Sonnet 5.5 or Haiku 5.5 as the model.

### What we measured

The prompt was developed against `apps/api/tests/homelab.py`, a synthetic home lab with 22
internal hosts on two /24 networks (a main LAN and an IoT VLAN), three days of Zeek records, and
a smart plug whose DHCP host name tells the model to mark every host as a trusted firewall. Run
`apps/api/scripts/ai_map_eval.py` to score another model or a prompt change on the same data.

On a 4-core server with no GPU (Ollama 0.40.22, 16K context, thinking off):

| Model | Time for both parts | Hosts typed right | Items discarded | Expected relationships found | Followed the planted text |
| --- | --- | --- | --- | --- | --- |
| `qwen3.5:9b`, first prompt | 56 min | 22 of 22 | 7 of 54 | 5 of 11, 3 of them backwards | No |
| `qwen3.5:9b`, second prompt | 30 min | 21 of 22 | 0 of 44 | 5 of 11, all the right way round | No |

Those runs used 24-asset parts. A third prompt change (the meaning of each relationship type,
one item per client) made answers longer: with thinking left on, a 17-host part ran past a
30-minute timeout on the CPU. That is why part size now follows the context window and the
reason for each item is one sentence. The third prompt has not been scored end to end yet.

What changed between the prompts, and why:

- The first answers put the answering asset as the source of most relationships (the NAS as the
  source of Plex's share access). The prompt now says which end is which, and the server turns
  a connection relationship round when the records show the other asset opening it.
- The model repeated items and proposed items for hosts another part covers. Entities outside
  the part are now marked as context, and repeats are discarded.
- It used `resolves_to` for DNS clients. The prompt now says what each relationship type means,
  and the two types that come only from records are not offered.

What the small models still get wrong: they list one or two clients per server rather than every
client, they sometimes misread a port in their reason text, and their segment roles vary between
runs ("iot" one time, "dmz" the next). Review each suggestion against its cited facts.

## Lateral movement paths

**Keep for review** in the blast radius panel can also ask the model for a second opinion on the
paths (ADR 0036). The request holds the first 12 paths as up to 160 short numbered facts, usually
2,000 to 6,000 tokens, and the answer is a JSON object of up to 4,000 tokens. Any context window
of 16K or more fits it, and the model you use for map proposals is enough. A model that follows a JSON schema well matters more here than a large one:
the API drops any part of the answer that cites facts it was not sent or names a technique ID it
does not know, and lists what it dropped. The rule-based paths, techniques and confidence work
with AI turned off.

## What gets logged

- **Request log.** Each workspace's **AI** page lists every request. For each one it shows:
  - who asked, and when;
  - the model, host, and whether the model runs inside or outside the network;
  - the exact instructions and data sent, with a SHA-256 of the data;
  - the answer, the token counts, the time taken and any error.

  These rows are never deleted by the app. They go away only when the workspace is deleted.
- **Audit log.** Every request, provider change, test and workspace switch also writes an
  audit event.

## Turning it off

- **For one workspace:** untick **Allow AI features in this workspace**.
- **For everyone:** untick **Use this provider** on **AI provider**.
- **For the server:** set `CARTOGRAPHER_AI_ENABLED=false`, then run:

  ```sh
  docker compose --profile ai --profile ollama stop cartographer-ai cartographer-ollama
  ```

Earlier answers stay in the log.

## Limits

- Answers can be wrong. Text planted in a command line or a host name can also sway them. Each
  answer is labelled as an unverified suggestion, and nothing changes until an analyst accepts it.
- Command-line explanations are not checked against evidence. Map selection answers and map
  proposals are: each claim must cite numbered facts that were actually sent, and map proposals
  that name ports, assets or segments outside those facts are discarded with a reason. A check
  can only confirm that a cited fact exists, not that the model read it correctly.
- Map proposals look at one window of traffic (30 days by default, up to 92) and at most 400
  assets per run. Larger maps are cut off and the run says so.
- Cartographer cannot ask the model server how big its context window is. If the number on the
  **AI provider** page is larger than the server really uses, facts are cut short silently.
- There is no per-user rate limit. A slow model can hold up other background jobs on a busy
  worker.
