# ADR 0036: Lateral movement paths with ATT&CK techniques

- Status: accepted (2026-12-20).
- Builds on ADR 0024 (blast radius), ADR 0022 (ATT&CK sets), ADR 0026 (identity view) and
  ADR 0015 (AI gateway).

## Context

The blast radius lists the assets the records connect to a starting set, hop by hop. Analysts
asked for the next step: which routes an attacker on that host would most likely take, what each
step would look like in ATT&CK terms, which records back it, and how far to trust it. A language
model can add a useful second opinion, but its output has to stay a reviewable suggestion and
the feature has to work with AI turned off.

## Decisions

- **A fourth kind of reach: directory rights.** From BloodHound collector files already imported
  for the identity view, an account that has a collector-seen session on a reached host, or that
  Sysmon saw running processes there, carries its rights to other computers: local admin, remote
  desktop, PowerShell remoting and DCOM, directly or through nested groups (10 levels). The edge
  is basis "inferred" and names the account, the right and the group it comes through. It is a
  `kind=directory` filter on `GET /blast-radius` like the others.
- **Paths, not just hops.** `GET /workspaces/{id}/blast-radius/paths` (read) takes the blast
  radius and, for every reached asset, keeps the strongest chain of steps from a starting asset
  (highest weakest step, then highest total). Paths are ranked by target criticality, then
  confidence, then length. Up to 25 are returned.
- **A fixed playbook maps steps to techniques.** Each step's evidence is mapped to ATT&CK
  techniques in three roles: *needed first* (for example T1550.002 Pass the Hash before SMB,
  T1003.001 LSASS Memory before using a directory right), *the move* (T1021.001 to .006, T1047,
  T1078.002/.003) and *often follows* (T1570, T1569.002, T1053.005, T1563.002, T1059.001,
  T1080). Each technique carries one line on why it applies and one on the record that would
  confirm it. The playbook lives in `core/blast_paths.py`; it does not need a loaded ATT&CK
  bundle.
- **Corroboration from records already stored.**
  - Process starts on the target that fit a technique: a child of `wmiprvse.exe` (T1047), of
    `wsmprovhost.exe` (T1021.006), of `sshd` (T1021.004), `services.exe` starting a shell, a
    PsExec-style service binary or an executable straight from `C:\Windows\` (T1569.002),
    `mmc.exe` starting a shell (T1021.003), and `rdpclip.exe` (T1021.001). For steps that rest
    on timed connections, the process start must fall between two minutes before the first and
    thirty minutes after the last connection.
  - Unsuppressed detection matches (built-in and Sigma) on either end whose techniques fit the
    step, plus credential-access matches (T1003, T1550, T1552, T1555, T1558) on the source.
- **Rule confidence, with reasons.** A step starts at 2 when it rests on an observed connection
  or an observed or confirmed relationship, 1 for an analyst assertion, a shared account or a
  directory right. It gains 1 for each of: more than one kind of record, a fitting process start,
  a fitting detection match. 3 or more is high, 2 moderate, below that low. A path is as strong as
  its weakest step. Every step lists the reasons in words. Confidence describes how well the
  records support that a step is usable, not that it was used, and every view says so.
- **Kept assessments.** `POST /blast-assessments` (edit permission) stores a snapshot of the
  paths, the window and the reached assets in `blast_assessments` (migration 0027), so a review
  stays readable after new records arrive. `blast_path_reviews` holds one decision per path.
  Both tables use workspace row-level security, and triggers keep the AI request, the assessment
  and the saved adversary path in the same workspace.
- **AI second opinion (feature `assess_blast`).** The first 12 paths become up to 160 numbered
  facts (F1...), each listing the paths it belongs to; a fact shared by several paths is sent
  once. The model answers in a fixed JSON schema: per path a likelihood, a reason, techniques per
  step and up to three checks, plus a short summary. The API keeps only what holds up: the path
  must have been sent, every cited fact must exist and at least one must belong to that path,
  the step must exist, and a technique must be a well-formed ID in the playbook, the built-in
  list or the active enterprise ATT&CK set. Text is stripped of control and direction-override
  characters and cut to length. Everything dropped is listed with the reason. The answer is shown
  as "AI suggestion, not verified" beside the rule result, never instead of it.
- **Review.** Accepting a path saves it as an adversary path (ADR 0017) with status
  "hypothesis", the AI likelihood or rule confidence, a description that records the window,
  the rule reasons and, when used, the model and the facts cited, and one hop per step with
  verification "inferred", the chosen technique (the AI's for that step, else the playbook's
  first primary) and up to ten evidence IDs that still exist. Rejecting keeps an optional note.
  Each decision writes an audit event; accepting also writes the adversary path's own event.

## Consequences

- With no Sysmon or BloodHound data, paths rest on connections and relationships alone and stay
  at moderate or below. The reasons list what supports a step, not what is missing.
- The process-start signs are patterns, not proof. `services.exe` and `wmiprvse.exe` start
  legitimate programs too; the sign raises confidence by one step at most.
- Only the strongest path to each asset is shown. A second route to the same asset is visible in
  the blast radius edges but not as its own path.
- Shared-account and directory steps have no time, so their signs are taken from the whole
  window.
- The model sees host, account and program names from evidence. They are sent as JSON values and
  the system prompt treats them as untrusted, as for the other AI features.
