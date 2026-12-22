# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.16.0] - 2026-12-22

### Added

- Exact source branch filtering in `search_mrs`. Searches that omit `project`
  return matches from permitted projects with the path needed for MR tools.

## [0.15.0] - 2026-12-22

### Added

- Policy-controlled `create_mr_diff_note` for starting inline discussions on
  added, removed, and unchanged lines in the code-review profile.
- GitLab diff refs in `get_mr` responses when available.

## [0.14.0] - 2026-12-22

### Added

- Optional HTTP tool profiles for MR authoring, code review, and CI debugging.

## [0.13.0] - 2026-12-21

### Added

- Periodic MCP request and tool-call totals via the `-stats-interval` flag.

### Security

- Require an interactive startup password for loopback HTTP and authenticate
  every MCP request with its bearer credential.
- Require GitLab token files to have mode `0600` or stricter.
- Update Go to 1.27.5, MCP Go to 1.10.0, and x/text to 0.45.0.

## [0.12.0] - 2026-12-04

### Added

- `list_events` for the authenticated user's GitLab activity feed, with
  per-event project policy filtering and cached project resolution per call.
- Policy-controlled `list_project_events` for a project's visible activity.
- Activity pagination, action and target filters, date ranges, sort order,
  and optional user-feed scope, using the server's configured credentials.

## [0.11.0] - 2026-12-04

### Added

- Policy-controlled `list_project_jobs` with pagination, status filters, and
  local filtering by exact name, name substring, and branch or tag.
- Job duration, queue duration, timestamps, and artifact archive metadata in
  project job listings and job detail responses, for comparing CI runs.
- Policy-controlled `cancel_job` to cancel an existing CI job by ID.
- Policy-controlled `download_job_artifacts` for complete archives or individual
  files, returned as base64 byte chunks with bounded memory and download size.

## [0.10.0] - 2026-12-03

### Added

- Policy-controlled `list_mr_discussions` with all discussion pages, notes,
  resolution status, and inline code positions.
- Policy-controlled `reply_to_mr_discussion` for replies within existing MR threads.

## [0.9.0] - 2026-12-03

### Added

- Policy-controlled `retry_job` action to retry an existing CI job by ID and
  return the new attempt's job and pipeline metadata.
- Retry permission example and usage documentation.
- Partial text edits in `commit_files` through `action: "patch"` and ordered
  `old_text`/`new_text` replacements, preserving all untouched file content.
- Exact single-match validation, read-policy checks, and GitLab file revision
  guards for patches; unsuccessful patches never submit a commit.

## [0.8.0] - 2026-10-21

### Added

- Policy-controlled `play_job` action to start existing manual CI jobs, with
  optional job variables and secret-safe audit arguments.
- Documented workflow for creating a pipeline and playing a manual CVE scan job.

### Fixed

- Added missing `get_file` and `list_tree` permissions to the example config so
  configured projects support reading full CI files and browsing repositories.
- Documented how to update existing configs and restart after policy changes.

## [0.7.0] - 2026-10-04

### Added

- Policy-controlled `create_pipeline` action to run CI pipelines on a branch or
  tag, with optional environment/file variables and secret-safe audit arguments.

## [0.6.0] - 2026-09-30

### Added

- Policy-controlled `update_mr` action for changing a merge request title or description.

## [0.5.0] - 2026-09-28

### Added

- Policy-controlled `create_mr_note` action for posting general merge request comments.

## [0.4.0] - 2026-09-16

### Added

- Pipeline pagination and RFC3339 creation/update date filters.
- Policy-controlled `get_job` lookup by job ID with exact name and pipeline metadata.

## [0.3.0] - 2026-09-07

### Added

- Pipeline job status filters, retried-job visibility, pagination, bridge
  metadata, and policy-checked downstream pipeline traversal.
- Byte-range job trace retrieval with explicit total size and next-offset
  metadata for long logs.

## [0.2.0] - 2026-09-01

### Added

- Configurable GitLab username/password authentication through the
  `GITLAB_USER` and `GITLAB_PASSWORD` environment variables and
  `gitlab.NewBasicAuthClient`.
- Startup connectivity validation against the current-user endpoint.
- MIT license.

### Changed

- The server now exits when the startup GitLab connectivity check fails instead
  of continuing in an unusable state.

## [0.1.0] - 2026-08-30

### Added

- Initial GitLab MCP server with project policy controls, secret redaction,
  audit logging, repository and merge-request tools, pipeline and job tools,
  and HTTP and stdio transports.

[0.15.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/immunochomik/gitlab-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/immunochomik/gitlab-mcp/releases/tag/v0.1.0
