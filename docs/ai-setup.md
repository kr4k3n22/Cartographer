# Setting up AI features

AI features are optional and off by default. With them on, an analyst can ask a language model
to explain a Sysmon process command line. The answer is shown as an unverified suggestion, and
every request is logged with exactly what was sent. The design is in
[ADR 0015](decisions/0015-ai-gateway.md).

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
   docker compose exec cartographer-ollama ollama pull qwen3:8b
   docker compose exec cartographer-ollama ollama list
   ```

   Choose a model your hardware can run:
   - Small models (3B to 8B parameters) run on a CPU, slowly. A typical answer takes tens of
     seconds.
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

## Lateral movement paths

**Keep for review** in the blast radius panel can also ask the model for a second opinion on the
paths (ADR 0035). The request holds the first 12 paths as up to 160 short numbered facts, usually
2,000 to 6,000 tokens, and the answer is a small JSON object, so the same model that handles map
proposals is enough. A model that follows a JSON schema well matters more here than a large one:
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

- Answers can be wrong. Text planted in a command line can also sway them. Each answer is
  labelled as an unverified suggestion, can only be text, and never changes the inventory.
- Answers are not yet checked against evidence. Citation checks come with the investigation
  features.
- There is no per-user rate limit. A slow model can hold up other background jobs on a busy
  worker.
