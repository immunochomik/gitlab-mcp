# gitlab-mcp — policy-controlled GitLab MCP server

A Go MCP server that exposes a **fixed, explicit set of GitLab actions** per project, while the GitLab token lives only in the server process — the agent can never read it. Actions like `merge_mr` / `approve_mr` simply do not exist in the catalog.

## Design intent

- **Token not visible to agents.** The token is read from an env var or a file at startup. The agent sees only MCP tool schemas; there is no generic "call the API" tool.
- **Per-project allow/deny via YAML.** Patterns use `*` as wildcard spanning `/`.
- **Explicit permissions.** Project policy controls which available tools can run.
- **Default-deny for unknown projects.**
- **Log retedaction.** `get_job_log` is redacted by builtin patterns + optional entropy + custom regexes, so the agent can read CI logs without seeing tokens.
- **Trivy report extraction.** A dedicated tool downloads the job artifact archive and extracts only files matching `trivy.file_pattern` from the zip.

## Built-in actions (catalog)

Projects, branches, files:
- `list_projects`, `get_project`, `list_branches`, `get_file`, `list_tree`

Activity:
- `list_events`, `list_project_events`

Merge requests:
- `search_mrs`, `get_mr`, `list_mr_notes`, `create_mr_note`, `create_mr_diff_note`, `list_mr_discussions`, `reply_to_mr_discussion`, `get_mr_changes`, `create_mr`, `update_mr` (never merges)

Writes (optional):
- `create_branch`, `commit_files`

Pipelines / jobs:
- `list_pipelines`, `create_pipeline` (optional write), `get_pipeline`, `list_pipeline_jobs`, `list_project_jobs`, `get_job`, `play_job` (optional write), `retry_job` (optional write), `cancel_job` (optional write), `get_job_log`, `download_job_artifacts` (optional raw download), `get_trivy_report`

Anything not listed (merge, approve, close, delete, etc.) **is not registered** — the policy layer doesn't need to be consulted; it can't be called.

## Configuration

Copy `config.example.yaml` to `~/.config/gitlab-mcp/config.yaml` and edit.

```yaml
gitlab:
  url: https://gitlab.example.com
  token_env: GITLAB_TOKEN      # or token_file: ... (0600)
  # For username/password auth instead (takes precedence over token auth):
  # user_env: GITLAB_USER
  # password_env: GITLAB_PASSWORD
server:
  transport: http               # or stdio
  listen: 127.0.0.1:8787
```

**HTTP transport** requires an interactive startup password and a loopback
listener. Your MCP client sends the startup password as a bearer token. Keep
the GitLab API token in the server's environment or in a file with mode
`0600` or stricter.

**Stdio**: useful if your harness only supports spawning the MCP process; be aware an agent with shell access may read whatever your user can read.

### HTTP smoke test

With the HTTP server running, test session initialization, tool discovery, and
an MR search after setting `GITLAB_MCP_PASSWORD` in the shell to the password
you entered at server startup:

```bash
./scripts/mcp-smoke-test.sh
```

Pass a different endpoint and project as optional arguments:

```bash
./scripts/mcp-smoke-test.sh http://127.0.0.1:8787/mcp my-group/my-project
```

### Policy resolution

For each requested (project, action):

1. Find all `project` patterns that match the project path.
2. If any matching `deny` contains the action → **deny**.
3. Else if any matching `allow` contains the action → **allow**.
4. Else fall back to `defaults.allow` / `defaults.deny`.
5. If no pattern matches the project → **deny** (default-deny).

`list_projects` is special: it enumerates only the configured patterns and expands `group/*` federated patterns by listing group projects. Actions are then still filtered by the glob match.

### File access denied

An error such as `action "get_file" is not permitted for project ...` comes
from this server's YAML policy. Permission to read MR diffs with `get_mr_changes`
does not grant permission to read full repository files.

For existing configs, add `get_file` and `list_tree` to `defaults.allow` to read
files and browse all configured projects, or to a matching project's `allow`
list for narrower access. Editing files requires the separate `commit_files`
permission (already included in the example config). Matching project denies
still take precedence, and projects must match a configured pattern.

Restart the server after editing its config; policy is loaded at startup.
Updating the binary or example config does not modify your existing config.
For CI changes, use `get_file` with `path: ".gitlab-ci.yml"` and `ref` set to
the MR's source branch to inspect the full file, including `workflow:rules`.

## Redaction

- **Builtin regexes**: `glpat-*`, `AKIA*`, `ghp_`, JWTs, private-key blocks, `Authorization: Bearer`, and key=value assignments for `password|token|secret|...`.
- **Custom regexes**: `redaction.patterns`.
- **Entropy detection** (optional): `redaction.entropy.enabled: true`. Shannon entropy over tokens ≥ `min_length`; anything ≥ `threshold` gets redacted. Tuned to avoid replacer IDs, but you should test.

All logs pass through the redactor before returned to the agent.

## Tools details

- `list_events` — reads the authenticated user's activity feed through
  `GET /events`, using the server's configured credentials. For example,
  `{"after":"2026-12-01","before":"2026-12-04","limit":100}`.
  Add `list_events` to `defaults.allow` or matching projects' `allow` lists.
  Each event's project ID is resolved to its current path and checked against
  that permission; denied, unconfigured, inaccessible, deleted, and projectless
  events are omitted. Project lookups are cached within each call.
  Optional `scope: "all"` includes all activity across the user's projects,
  still subject to the same policy checks.
- `list_project_events` — reads a project's visible activity through
  `GET /projects/:id/events`. Requires `project` and the separate
  `list_project_events` permission for that project.
  Both activity tools accept `action`, `target_type`, `after` and `before`
  (dates in `YYYY-MM-DD` format), `sort` (`asc` or `desc`, default `desc`),
  `page` (default 1), and `limit` (default 20, maximum 100).
  Responses contain `events`, `page`, `next_page`, and `scanned_events`.
  **Follow `next_page` until 0, even when `events` is empty**: the user feed
  filters each upstream page through project policy. Event fields include
  author, timestamp, action, target, and push or note details when supplied.
  [GitLab's Events API](https://docs.gitlab.com/api/events/) has retention and
  coverage limits: the user feed omits merge-request and epic events, some MR
  notes are unsupported, and bulk pushes contain limited commit details.
  The user feed requires a token with `read_user` or `api` scope.
  Restart the server after adding permissions to an existing configuration.
- `create_pipeline` — starts a pipeline using GitLab's
  [Pipelines API](https://docs.gitlab.com/api/pipelines/#create-a-new-pipeline)
  (`POST /projects/:id/pipeline`). Requires `project` and `ref` (a branch or tag).
  Optionally pass `variables_json`, for example
  `[{"key":"RUN_DEPLOY","value":"true"},{"key":"ENVIRONMENT","value":"staging"}]`.
  Each variable requires a string `key` and `value`; `variable_type` may be
  `env_var` (the default) or `file`. Returns the pipeline ID, project ID, status,
  ref, SHA, and URL. Jobs run according to the project's CI rules; this does not
  play an existing manual job. Add `create_pipeline` to a project's `allow` list
  or `defaults.allow` to enable it. Variable arguments are omitted from audit
  logs because they may contain secrets.
- `play_job` — starts an existing manual job using GitLab's
  [Jobs API](https://docs.gitlab.com/api/jobs/#run-a-job)
  (`POST /projects/:id/jobs/:job_id/play`). Requires `project` and a positive
  integer `job_id`. Optionally pass `variables_json` as an array of string
  key/value objects, e.g. `[{"key":"CVE_SCAN_NAME","value":"support-portal"}]`.
  Returns the job ID, exact name, stage, status, URL, ref, and pipeline metadata.
  Add `play_job` to a project's `allow` list or `defaults.allow` to enable it.
  Variable arguments are redacted in audit logs. GitLab enforces whether the job
  can be played and the caller's permissions.
- `retry_job` — retries an existing CI job using GitLab's
  [Jobs API](https://docs.gitlab.com/api/jobs/#retry-a-job)
  (`POST /projects/:id/jobs/:job_id/retry`). Requires `project` and a positive
  integer `job_id`, for example `{"project":"group/repo","job_id":987}`.
  Returns the new attempt's job ID, exact name, stage, status, URL, ref, and
  pipeline metadata. Use the returned job ID to monitor the new attempt.
  Add `retry_job` to a project's `allow` list or `defaults.allow` to enable it,
  then restart the server. GitLab enforces job retry eligibility and the caller's
  permissions.
- `list_pipelines` — accepts `page` (default 1), `limit` (default 20, maximum
  100), `status`, `ref`, and `created_after`, `created_before`, `updated_after`,
  `updated_before` as RFC3339 timestamps (e.g. `2026-09-01T00:00:00Z`). Increment
  `page` with the same filters to browse older results; an empty array marks the
  end. The response remains an array of pipeline summaries.
- `get_job` — accepts `project` and `job_id`, returning the exact name, stage,
  status, URL, ref, and pipeline ID/metadata without searching pipeline IDs.
  Also returns `duration` and `queued_duration` in seconds, `created_at`,
  `started_at`, `finished_at`, and `artifacts_file` (filename and size in bytes).
  Missing timestamps are `null`; duration values follow GitLab's response and
  should be compared on completed jobs.
  Existing configurations must add `get_job` to `defaults.allow` or a project's
  `allow` list to permit it.
- `list_project_jobs` — lists jobs across all project pipelines using
  [GitLab's project Jobs API](https://docs.gitlab.com/api/jobs/#list-all-jobs-for-a-project).
  Accepts `project`, `scope` (an array of statuses), `page` (default 1), and
  `limit` (jobs scanned per page, default 20, maximum 100). Optional `name`
  matches an exact job name, `search` matches a case-insensitive substring of
  its name, and `ref` matches an exact branch or tag. These three filters apply
  locally to each page; GitLab applies `scope`. Returns
  `{"jobs":[...],"page":1,"next_page":2,"scanned_jobs":20}`. Jobs include the
  same timing, ref, pipeline, and artifact metadata as `get_job`, newest first.
  **Follow `next_page` until it is 0, even when `jobs` is empty**, to search older
  runs. Project job listings include retried attempts; `include_retried` is a
  pipeline-listing option only. For master's normal lint time, use
  `{"project":"group/repo","name":"lint","ref":"master","scope":["success"],"limit":100}`,
  then compare returned `duration` values with a feature branch's completed job.
  Add `list_project_jobs` to your allow list to enable it.
- `cancel_job` — accepts `project` and a positive integer `job_id`, calling
  `POST /projects/:id/jobs/:job_id/cancel`. Returns the job's status, URL,
  timing, and pipeline metadata. Add `cancel_job` to a project's `allow` list
  or `defaults.allow` to enable cancellation. GitLab enforces eligibility and
  permissions; the returned status may reflect cancellation still in progress.
- `download_job_artifacts` — accepts `project` and a positive integer `job_id`.
  Downloads the job's artifact ZIP archive, or a single file when
  `artifact_path` is supplied, using the
  [Job Artifacts API](https://docs.gitlab.com/api/job_artifacts/).
  Returns `filename`, `content_type`, `encoding: "base64"`, `data_base64`,
  `offset`, `returned_bytes`, and `total_bytes`. Optional `offset` defaults to
  0; `limit` defaults to 262144 bytes and is capped there. Follow `next_offset`
  with the same project, job, and artifact path until absent. Decode each
  chunk separately and concatenate the decoded bytes in offset order to
  reconstruct the file; no files are written on the server. Each call streams
  the download again while retaining only the requested chunk, with a 100 MiB
  download cap. An offset beyond the file size returns an error. For one report,
  use `{"project":"group/repo","job_id":987,"artifact_path":"reports/lint.json"}`.
  **Artifact bytes are returned unmodified and are not redacted**; enable
  `download_job_artifacts` separately in your allow list. Use `get_trivy_report`
  for redacted Trivy report text. Expired or missing artifacts return GitLab's
  error. Restart the server after updating your configuration.
- `list_pipeline_jobs` — accepts `scope` (an array of job statuses),
  `include_retried`, `page`, and `limit`. Set `include_bridges` to include trigger
  jobs and downstream pipeline metadata. Set `follow_downstream` to recursively
  list child-pipeline jobs; traversal defaults to five levels and is capped at
  ten. Cross-project traversal is allowed only when `list_pipeline_jobs` is
  permitted for the downstream project too.
- `get_job_log` — accepts a raw-byte `offset` and `limit` and requests that range
  from GitLab. Each response includes `returned_bytes`, `total_bytes` when GitLab
  supplies it, and `next_offset` when more trace data remains. The maximum chunk
  is 256 KiB, and the returned `log` is redacted.
- `get_trivy_report` — downloads the artifacts zip for the given `job_id`, looks inside the archive for files matching `trivy.file_pattern` (default `(?i)trivy[^/]*\.(csv|json|txt|md)$`), extracts and redacts them.
- `commit_files` — sends `files_json` as a JSON array:
  ```json
  [
    {"path": "src/main.go", "content": "...", "action": "create"},
    {"path": "docs/readme.md", "action": "delete"}
  ]
  ```
  `action` defaults to `create` and may also be `update`, `delete`, or `patch`.
  Use `patch` to change specific text without supplying the whole file:
  ```json
  [
    {
      "path": ".gitlab-ci.yml",
      "action": "patch",
      "edits": [
        {"old_text": "    - if: $CI_PIPELINE_SOURCE == \"schedule\"", "new_text": "    - if: $CI_PIPELINE_SOURCE == \"schedule\" || $CVE_SCAN_ONLY == \"true\""}
      ]
    }
  ]
  ```
  Patches require both `commit_files` and `get_file` permission. The server reads
  the file at `branch`, then applies edits in order. Each non-empty `old_text`
  must match exactly once; include enough surrounding text to identify it.
  `new_text` is required and may be empty to delete text. Do not supply `content`
  with `patch`; edits are supported only with `action: "patch"`.
  All entries are submitted in one commit after every patch succeeds. Missing
  or ambiguous matches abort without committing. Duplicate paths are rejected;
  combine edits for a file into one entry. Untouched text and line endings are
  preserved. Patching requires valid UTF-8 text no larger than 512 KiB.
  Each patched file uses GitLab's
  [`last_commit_id`](https://docs.gitlab.com/api/commits/#create-a-commit-with-multiple-files-and-actions)
  guard against concurrent edits. If GitLab rejects a stale revision, read the
  latest file and review the edits before retrying.
- `create_branch` — if `ref` omitted, uses the project's default branch.
- `search_mrs` — accepts an exact `source_branch` with or without `project`.
  With only a branch, it returns matches from projects that allow `search_mrs`,
  including each match's `project` path and `iid` for follow-up calls.
- `create_mr` — requires `title` and `source_branch`; `target_branch` picks the project's default branch if absent. This only *creates* the MR; there is no way to merge (by design).
- `create_mr_note` — posts a general MR comment using `project`, `mr_iid`, and `body`. Add it to a project's `allow` list to enable it; it does not create a comment on a specific diff line.
- `create_mr_diff_note` — starts an inline discussion and returns its ID, notes,
  resolution status, and position. Pass `project`, `mr_iid`, `body`, and
  `new_path`. Use `new_line` for an added line, `old_line` for a removed line,
  or both line numbers for unchanged context. For a renamed file, pass the
  original path as `old_path`. Otherwise `old_path` defaults to `new_path`.
  The tool fetches GitLab's latest `diff_refs` automatically. `get_mr` also
  returns these refs (`base_sha`, `start_sha`, and `head_sha`) when available.
  Enable `create_mr_diff_note` in `defaults.allow` or a matching project's
  `allow` list, then restart the server.
- `list_mr_discussions` — accepts `project` and `mr_iid`, fetching all pages of
  discussions. Returns an array with each discussion's `id`, `resolvable`,
  `resolved`, and `notes` (each note's `id`, author username, and `body`). A thread
  is resolved when all its resolvable notes are resolved. Inline threads include
  `position` with `new_path`, `new_line`, and `old_line`; unavailable lines are
  `null`. Position comes from the first note with a position. General comments
  omit `position` and have both resolution flags set to false.
- `reply_to_mr_discussion` — accepts `project`, `mr_iid`, `discussion_id`, and
  `body`, posting a reply inside that existing thread. Returns the new note's
  `id`, author username, and `body`. Use an ID from `list_mr_discussions` to reply
  next to the original comment, including an inline code comment. Enable
  `list_mr_discussions` and `reply_to_mr_discussion` separately in `defaults.allow`
  or a matching project's `allow` list, then restart the server. Existing configs
  are not modified by updating the binary or example config.
- `update_mr` — changes an MR's `title` or `description` using `project` and `mr_iid`. At least one field is required; an empty `description` clears it. Add `update_mr` to `defaults.allow` or a project's `allow` list to enable it.

### Run a manual CVE scan

Enable `create_pipeline`, `list_pipeline_jobs`, and `play_job` for the project,
then call the tools in order (replace the example IDs with returned IDs):

1. `create_pipeline` with `{"project":"k8s/support-portal","ref":"your-feature-branch"}`.
2. `list_pipeline_jobs` with `{"project":"k8s/support-portal","pipeline_id":61,"scope":["manual"]}`.
   Find the job whose exact name is `cve:prebuild-scan`; paginate if needed.
3. `play_job` with `{"project":"k8s/support-portal","job_id":987}`.

The job must exist in that pipeline. With the example rules that include it
only for schedules or non-default branches, creating an API pipeline on the
default branch does not include the scan job. To run it automatically via API,
add an opt-in rule such as
`if: '$CI_PIPELINE_SOURCE == "schedule" || $CVE_SCAN_ONLY == "true"'`
before the manual fallback rule, then pass
`variables_json: '[{"key":"CVE_SCAN_ONLY","value":"true"}]'` to
`create_pipeline`. Other jobs still follow their own CI rules.

## Threat model

This server solves "the agent cannot retrieve the token through MCP tools" and "only explicitly allowed actions are exposed". It does **_not_** protect against:

- An agent with unrestricted shell/file access on the same machine where the token file is readable (then even a secret file is not safe — it's the agent's privilege level).
- A token that grants higher permissions than needed on GitLab itself (the token should have only `api` scope).

Both need OS-level containment to fully mitigate.

## Build & run

Requires Go 1.27.5 or newer.

```bash
go build -o gitlab-mcp .
./gitlab-mcp --config ~/.config/gitlab-mcp/config.yaml --version
./gitlab-mcp --config ...  # starts the server
```

By default, stderr logs show interval and lifetime MCP request and tool-call
counts once per minute. Pass `-stats-interval 30s` to set the period or
`-stats-interval 0` to disable periodic logging.

## Connecting agents

**Prerequisite:** the server must be running (`http` transport) or launchable (`stdio`).

### HTTP transport (recommended)

Start the server:
```bash
./gitlab-mcp --config ~/.config/gitlab-mcp/config.yaml
# logs: gitlab-mcp 0.16.0 listening on 127.0.0.1:8787 (streamable HTTP)
```

Choose a long password at the hidden terminal prompt. The server retains a salted
Argon2id verifier for the process lifetime. Clients connect to
`http://127.0.0.1:8787/mcp` and send `Authorization: Bearer <password>` on every
request. Restart the server to change the password. This transport requires an
interactive terminal.

### HTTP tool profiles

Configure the agent with one of these URLs to limit its available tools.

| URL | Tools |
| --- | --- |
| `http://127.0.0.1:8787/mcp?profile=mr-author` | Browse the repo, create branches, commit files, and create or update MRs |
| `http://127.0.0.1:8787/mcp?profile=code-review` | Read diffs, notes, discussions, and CI status, and post general comments, inline threads, or replies |
| `http://127.0.0.1:8787/mcp?profile=ci-debug` | Inspect pipelines, jobs, logs, and reports, and run CI actions or download raw artifacts |

All three share project lookup, file reads, and MR lookup. Project allow/deny
rules still apply, including to comments, CI actions, and raw artifacts.
Profiles select a tool catalog and use the same HTTP credential. The plain
`/mcp` URL and stdio expose the full catalog, including the activity feed tools.

### Pi setup

Add the profiles you need to `mcpServers` in `~/.config/mcp/mcp.json`. If you
previously configured `gitlab-local`, replace that entry with the profiles and
keep your other MCP entries.

```json
{
  "mcpServers": {
    "gitlab-mr-author": {
      "url": "http://127.0.0.1:8787/mcp?profile=mr-author",
      "auth": "bearer",
      "bearerTokenEnv": "GITLAB_MCP_PASSWORD",
      "lifecycle": "eager",
      "directTools": true
    },
    "gitlab-code-review": {
      "url": "http://127.0.0.1:8787/mcp?profile=code-review",
      "auth": "bearer",
      "bearerTokenEnv": "GITLAB_MCP_PASSWORD",
      "lifecycle": "eager",
      "directTools": true
    },
    "gitlab-ci-debug": {
      "url": "http://127.0.0.1:8787/mcp?profile=ci-debug",
      "auth": "bearer",
      "bearerTokenEnv": "GITLAB_MCP_PASSWORD",
      "lifecycle": "eager",
      "directTools": true
    }
  }
}
```

`directTools` exposes each tool directly in Pi. Leave `toolPrefix` unset to
use names such as `gitlab-code-review_get_mr`. Pi loads each configured profile
at startup with `lifecycle` set to `eager`.

Run this in a separate zsh terminal and enter the same password when prompted.

```zsh
(
  read -rs 'GITLAB_MCP_PASSWORD?GitLab MCP password: ' || exit 1
  printf '\n'
  export GITLAB_MCP_PASSWORD
  pi
)
```

### Stdio transport (fallback)

If your harness only supports stdio, set `server.transport: stdio` in the config.

**Claude Code** / **Cursor**:
```json
{
  "mcpServers": {
    "gitlab": {
      "command": "/path/to/gitlab-mcp",
      "args": ["--config", "/path/to/config.yaml", "--transport", "stdio"]
    }
  }
}
```

> ⚠ With stdio the agent spawns the process, so if the agent has shell access and runs as the same OS user, it could read your token file. See Threat model for details.

### Agent MCP connection FAQ

**How does an agent find and use tools?** The agent harness (Claude Code / Cursor / etc.) connects to the MCP server. The server responds with a `tools/list` that describes the tools available on that connection. When you ask the agent to "search MRs in project X," it calls `tools/call` with name `search_mrs` and arguments `{"project": "X"}`. The server executes if policy allows, and returns the result.

**How do I verify the connection works?** Run the [HTTP smoke test](#http-smoke-test).

**Do I need to restart the agent after starting the server?** Relaunch the agent
with the current password after restarting the HTTP server.

## Audit

Set `audit.file` in config to get a JSONL record of every tool call (`0600`).

## Tests

```bash
go test ./internal/... -v
```

## Tool catalog and descriptions

Available tools are listed independently of project policy. The server checks
project policy before executing a tool.

## License

This project is licensed under the [MIT License](LICENSE).
