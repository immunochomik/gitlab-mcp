// Package tools registers the fixed MCP tool catalog and enforces
// policy (action × project) on every invocation.
package tools

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"gitlab-mcp/internal/audit"
	"gitlab-mcp/internal/config"
	"gitlab-mcp/internal/policy"
	"gitlab-mcp/internal/redact"
)

const (
	defaultLimit     = 20
	maxLimit         = 100
	maxLogBytes      = 256 * 1024
	maxDiffBytes     = 100 * 1024
	maxArtifactBytes = 100 << 20
	maxArtifactFile  = 1 << 20
	maxTreeEntries   = 500
	maxRawFileBytes  = 512 * 1024
	maxPipelineDepth = 10
	defaultTrivyPat  = `(?i)trivy[^/]*\.(csv|json|txt|md)$`
)

type Tools struct {
	gl      *gitlab.Client
	pol     *policy.Policy
	red     *redact.Redactor
	audit   *audit.Logger
	cfg     *config.Config
	trivyRe *regexp.Regexp
}

func New(gl *gitlab.Client, pol *policy.Policy, red *redact.Redactor, au *audit.Logger, cfg *config.Config) (*Tools, error) {
	pat := cfg.Trivy.FilePattern
	if pat == "" {
		pat = defaultTrivyPat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, fmt.Errorf("trivy.file_pattern: %w", err)
	}
	return &Tools{gl: gl, pol: pol, red: red, audit: au, cfg: cfg, trivyRe: re}, nil
}

type handler struct {
	action       string
	fn           func(ctx context.Context, args map[string]any) (string, error)
	needsProject bool
}

func ptr[T any](v T) *T { return &v }

// RegisterAll registers every catalog action on srv; policy gates them at runtime.
func (t *Tools) RegisterAll(srv *server.MCPServer) {
	for _, s := range t.handlerSpecs() {
		spec := s
		srv.AddTool(t.toolSpec(spec.name), t.wrap(spec))
	}
}

func (t *Tools) wrap(h handlerSpec) func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := req.GetArguments()
		project, err := t.authorize(h.name, h.proj, args)
		var out string
		if err == nil {
			out, err = h.fn(ctx, args)
		}
		t.audit.Log(h.name, project, args, err)
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return mcp.NewToolResultText(out), nil
	}
}

func (t *Tools) authorize(action string, needsProject bool, args map[string]any) (string, error) {
	if !needsProject {
		return "", nil
	}
	if _, supplied := args["project"]; action == policy.SearchMRs && !supplied {
		// The branch-only search checks policy on each result's project.
		return "", nil
	}
	project := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	if project == "" {
		return "", errors.New("missing required argument: project")
	}
	if !t.pol.Allowed(action, project) {
		return project, fmt.Errorf("action %q is not permitted for project %q", action, project)
	}
	return project, nil
}

// --- argument helpers ---

func getString(args map[string]any, k string) string {
	v, _ := args[k].(string)
	return v
}

func getInt(args map[string]any, k string) int64 {
	switch v := args[k].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n
		}
	}
	return 0
}

func getBool(args map[string]any, k string) bool {
	v, _ := args[k].(bool)
	return v
}

func getStrings(args map[string]any, k string) []string {
	var out []string
	switch values := args[k].(type) {
	case []string:
		return values
	case []any:
		for _, value := range values {
			if s, ok := value.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func limitArg(args map[string]any) int64 {
	l := getInt(args, "limit")
	if l <= 0 {
		return defaultLimit
	}
	if l > maxLimit {
		return maxLimit
	}
	return l
}

func normalizeProject(baseURL, p string) string {
	p = strings.Trim(p, "/")
	if baseURL != "" && strings.HasPrefix(p, baseURL) {
		p = strings.TrimPrefix(p, baseURL)
		p = strings.Trim(p, "/")
	}
	if u := baseURL; u != "" && strings.HasPrefix(p, strings.TrimPrefix(u, "https://")) {
		p = strings.TrimPrefix(p, strings.TrimPrefix(u, "https://"))
		p = strings.Trim(p, "/")
	}
	p = strings.TrimSuffix(p, ".git")
	return p
}

func toJSON(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func strOpt(args map[string]any, k string) *string {
	if v := getString(args, k); v != "" {
		return ptr(v)
	}
	return nil
}

// --- handler registry ---

type handlerSpec struct {
	name string
	proj bool
	desc string
	opts []mcp.ToolOption
	fn   func(ctx context.Context, args map[string]any) (string, error)
}

func (t *Tools) handlerSpecs() []handlerSpec {
	return []handlerSpec{
		{name: policy.ListProjects, proj: false, desc: "List GitLab projects permitted by server config (glob patterns)", fn: t.listProjects},
		{name: policy.ListEvents, desc: "List the authenticated user's GitLab activity feed, filtered to projects permitting list_events. Follow next_page even when events is empty.", opts: eventToolOptions(false), fn: t.listEvents},
		{name: policy.ListProjectEvents, proj: true, desc: "List a project's visible GitLab activity events. Follow next_page to browse older activity.", opts: eventToolOptions(true), fn: t.listProjectEvents},
		{name: policy.GetProject, proj: true, desc: "Get project metadata", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required())}, fn: t.getProject},
		{name: policy.ListBranches, proj: true, desc: "List branches (optionally filtered)", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithString("search"), mcp.WithNumber("limit")}, fn: t.listBranches},
		{name: policy.GetFile, proj: true, desc: "Read a file from the repo at a ref", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithString("path", mcp.Required()), mcp.WithString("ref")}, fn: t.getFile},
		{name: policy.ListTree, proj: true, desc: "List repository tree entries", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithString("path"), mcp.WithString("ref"), mcp.WithBoolean("recursive")}, fn: t.listTree},
		{name: policy.SearchMRs, proj: true, desc: "Find merge requests by project or exact source branch (any author). Provide project, source_branch, or both.", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Description("GitLab project path. Omit to find the branch across permitted projects.")),
			mcp.WithString("source_branch", mcp.Description("Exact source branch name. Required when project is omitted.")),
			mcp.WithString("state"), mcp.WithString("author"), mcp.WithString("search"), mcp.WithNumber("limit"),
		}, fn: t.searchMRs},
		{name: policy.GetMR, proj: true, desc: "Get merge request details", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithNumber("mr_iid", mcp.Required())}, fn: t.getMR},
		{name: policy.ListMRNotes, proj: true, desc: "List comments/notes on a merge request", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithNumber("mr_iid", mcp.Required()), mcp.WithNumber("limit")}, fn: t.listMRNotes},
		{name: policy.CreateMRNote, proj: true, desc: "Post a general comment on a merge request", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithNumber("mr_iid", mcp.Required()), mcp.WithString("body", mcp.Required())}, fn: t.createMRNote},
		{name: policy.CreateMRDiffNote, proj: true, desc: "Start a discussion on a line in the latest merge request diff. Use new_line for an added line, old_line for a removed line, and both for unchanged context.", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithInteger("mr_iid", mcp.Required(), mcp.Min(1)), mcp.WithString("body", mcp.Required()),
			mcp.WithString("new_path", mcp.Required(), mcp.Description("File path on the new side of the diff")),
			mcp.WithInteger("new_line", mcp.Min(1), mcp.Description("Line number on the new side of the diff")),
			mcp.WithString("old_path", mcp.Description("File path on the old side of the diff. Defaults to new_path. Set both paths for a rename.")),
			mcp.WithInteger("old_line", mcp.Min(1), mcp.Description("Line number on the old side of the diff")),
		}, fn: t.createMRDiffNote},
		{name: policy.ListMRDiscussions, proj: true, desc: "List all merge request discussions with notes, resolution status, and inline code positions", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithNumber("mr_iid", mcp.Required())}, fn: t.listMRDiscussions},
		{name: policy.ReplyToMRDiscussion, proj: true, desc: "Reply within an existing merge request discussion, next to the original comment", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithNumber("mr_iid", mcp.Required()), mcp.WithString("discussion_id", mcp.Required()), mcp.WithString("body", mcp.Required())}, fn: t.replyToMRDiscussion},
		{name: policy.GetMRChanges, proj: true, desc: "Get merge request diff (can be large)", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithNumber("mr_iid", mcp.Required())}, fn: t.getMRChanges},
		{name: policy.CreateMR, proj: true, desc: "Create a merge request (never merges)", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithString("title", mcp.Required()), mcp.WithString("source_branch", mcp.Required()), mcp.WithString("target_branch"), mcp.WithString("description"),
		}, fn: t.createMR},
		{name: policy.UpdateMR, proj: true, desc: "Update a merge request title or description (never merges)", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithNumber("mr_iid", mcp.Required()), mcp.WithString("title"), mcp.WithString("description"),
		}, fn: t.updateMR},
		{name: policy.CreateBranch, proj: true, desc: "Create a branch from a ref (defaults to project default branch)", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithString("branch", mcp.Required()), mcp.WithString("ref")}, fn: t.createBranch},
		{name: policy.CommitFiles, proj: true, desc: `Commit files to a branch. files_json is a JSON array. Use {"path":"...","action":"patch","edits":[{"old_text":"exact existing text","new_text":"replacement"}]} for partial edits without rewriting files (requires get_file permission). Each old_text must match exactly once; edits apply in order. Full-file actions remain {"path":"...","content":"...","action":"create|update|delete"}.`, opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithString("branch", mcp.Required()), mcp.WithString("commit_message", mcp.Required()), mcp.WithString("files_json", mcp.Required()),
		}, fn: t.commitFiles},
		{name: policy.ListPipelines, proj: true, desc: "List a page of project pipelines, optionally filtered by creation or update time. Increment page to retrieve older results; an empty array means no more results.", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithString("status"), mcp.WithString("ref"),
			mcp.WithNumber("page", mcp.Description("Page number (default 1)")),
			mcp.WithNumber("limit", mcp.Description("Results per page (default 20, maximum 100)")),
			mcp.WithString("created_after", mcp.Description("RFC3339 timestamp, e.g. 2026-09-01T00:00:00Z")),
			mcp.WithString("created_before", mcp.Description("RFC3339 timestamp")),
			mcp.WithString("updated_after", mcp.Description("RFC3339 timestamp")),
			mcp.WithString("updated_before", mcp.Description("RFC3339 timestamp")),
		}, fn: t.listPipelines},
		{name: policy.CreatePipeline, proj: true, desc: "Create a pipeline on a branch or tag to run jobs selected by the project's CI rules", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()),
			mcp.WithString("ref", mcp.Required(), mcp.Description("Branch or tag to run the pipeline on")),
			mcp.WithString("variables_json", mcp.Description(`Optional JSON array of {"key":"NAME","value":"text","variable_type":"env_var|file"}; variable_type defaults to env_var`)),
		}, fn: t.createPipeline},
		{name: policy.GetPipeline, proj: true, desc: "Get pipeline status", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithNumber("pipeline_id", mcp.Required())}, fn: t.getPipeline},
		{name: policy.ListPipelineJobs, proj: true, desc: "List pipeline jobs, including retried attempts, status filtering, bridges, and downstream pipelines", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithNumber("pipeline_id", mcp.Required()),
			mcp.WithArray("scope", mcp.WithStringEnumItems([]string{"created", "waiting_for_resource", "preparing", "pending", "running", "success", "failed", "canceled", "skipped", "manual", "scheduled"})),
			mcp.WithBoolean("include_retried", mcp.Description("Include jobs hidden by a later retry")),
			mcp.WithBoolean("include_bridges", mcp.Description("Include trigger/bridge jobs and their downstream pipeline metadata")),
			mcp.WithBoolean("follow_downstream", mcp.Description("Recursively include jobs from downstream pipelines; implies include_bridges")),
			mcp.WithNumber("max_depth", mcp.Description("Maximum downstream traversal depth (default 5, maximum 10)")),
			mcp.WithNumber("page"), mcp.WithNumber("limit"),
		}, fn: t.listPipelineJobs},
		{name: policy.GetJob, proj: true, desc: "Get a job by ID, including exact name, stage, status, ref, pipeline metadata, duration in seconds, timestamps, and artifact archive metadata", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithNumber("job_id", mcp.Required()),
		}, fn: t.getJob},
		{name: policy.ListProjectJobs, proj: true, desc: "List/search project jobs, newest first, with duration and timestamps. Name, search, and ref filters apply locally to each GitLab page; follow next_page even when jobs is empty.", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()),
			mcp.WithString("name", mcp.Description("Exact job name")),
			mcp.WithString("search", mcp.Description("Case-insensitive substring of the job name")),
			mcp.WithString("ref", mcp.Description("Exact branch or tag name")),
			mcp.WithArray("scope", mcp.WithStringEnumItems([]string{"created", "waiting_for_resource", "preparing", "pending", "running", "success", "failed", "canceled", "skipped", "manual", "scheduled"})),
			mcp.WithNumber("page", mcp.Description("GitLab page number (default 1)")),
			mcp.WithNumber("limit", mcp.Description("Jobs scanned per page (default 20, maximum 100)")),
		}, fn: t.listProjectJobs},
		{name: policy.CancelJob, proj: true, desc: "Cancel a job by ID. GitLab enforces cancellation eligibility and permissions.", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithNumber("job_id", mcp.Required()),
		}, fn: t.cancelJob},
		{name: policy.DownloadJobArtifacts, proj: true, desc: "Download raw job artifacts as base64 chunks (unredacted). Omit artifact_path for the ZIP archive, or supply a file path within it. Decode each chunk and concatenate in offset order; follow next_offset. Maximum download 100 MiB.", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithNumber("job_id", mcp.Required()),
			mcp.WithString("artifact_path", mcp.Description("Optional relative path of a single file inside the artifact archive")),
			mcp.WithNumber("offset", mcp.Description("Byte offset (default 0)")),
			mcp.WithNumber("limit", mcp.Description("Bytes returned per chunk (default and maximum 262144)")),
		}, fn: t.downloadJobArtifacts},
		{name: policy.PlayJob, proj: true, desc: "Start an existing manual job selected by job ID. Use list_pipeline_jobs with scope manual to find it; CI rules must have included the job in the pipeline.", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithNumber("job_id", mcp.Required()),
			mcp.WithString("variables_json", mcp.Description(`Optional JSON array of {"key":"NAME","value":"text"} to supply to the manual job`)),
		}, fn: t.playJob},
		{name: policy.RetryJob, proj: true, desc: "Retry an existing CI job by ID. Returns the new job attempt; GitLab enforces whether the job can be retried.", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithNumber("job_id", mcp.Required()),
		}, fn: t.retryJob},
		{name: policy.GetJobLog, proj: true, desc: "Get a byte range of a job log (secrets redacted per server config)", opts: []mcp.ToolOption{
			mcp.WithString("project", mcp.Required()), mcp.WithNumber("job_id", mcp.Required()),
			mcp.WithNumber("offset", mcp.Description("Zero-based raw byte offset (default 0)")),
			mcp.WithNumber("limit", mcp.Description("Maximum raw bytes to return (default and maximum 262144)")),
		}, fn: t.getJobLog},
		{name: policy.GetTrivyReport, proj: true, desc: "Extract trivy scan report files from a job's artifacts", opts: []mcp.ToolOption{mcp.WithString("project", mcp.Required()), mcp.WithNumber("job_id", mcp.Required())}, fn: t.getTrivyReport},
	}
}

func (t *Tools) toolSpec(name string) mcp.Tool {
	for _, s := range t.handlerSpecs() {
		if s.name == name {
			return mcp.NewTool(name, append([]mcp.ToolOption{mcp.WithDescription(s.desc)}, s.opts...)...)
		}
	}
	return mcp.NewTool(name)
}

// --- implementations ---

type projectSummary struct {
	ID            int64  `json:"id"`
	Path          string `json:"path"`
	Name          string `json:"name"`
	WebURL        string `json:"web_url"`
	DefaultBranch string `json:"default_branch,omitempty"`
}

func (t *Tools) listProjects(ctx context.Context, args map[string]any) (string, error) {
	var out []projectSummary
	var notes []string
	for _, pat := range t.pol.Patterns() {
		if !strings.Contains(pat, "*") {
			p, resp, err := t.gl.Projects.GetProject(pat, nil, gitlab.WithContext(ctx))
			if err != nil {
				notes = append(notes, fmt.Sprintf("pattern %q: %v (HTTP %d)", pat, err, resp.StatusCode))
				continue
			}
			out = append(out, projectSummary{ID: p.ID, Path: p.PathWithNamespace, Name: p.Name, WebURL: p.WebURL, DefaultBranch: p.DefaultBranch})
			continue
		}
		prefix := strings.TrimSuffix(pat[:strings.Index(pat, "*")], "/")
		if prefix == "" {
			notes = append(notes, fmt.Sprintf("pattern %q skipped: needs a literal group prefix before '*'", pat))
			continue
		}
		g, _, err := t.gl.Groups.GetGroup(prefix, nil, gitlab.WithContext(ctx))
		if err != nil {
			notes = append(notes, fmt.Sprintf("pattern %q: group %q: %v", pat, prefix, err))
			continue
		}
		opts := &gitlab.ListGroupProjectsOptions{
			IncludeSubGroups: ptr(true),
			ListOptions:      gitlab.ListOptions{PerPage: 100},
		}
		for page := int64(1); page <= 20; page++ {
			opts.Page = page
			projects, resp, err := t.gl.Groups.ListGroupProjects(g.ID, opts, gitlab.WithContext(ctx))
			if err != nil {
				notes = append(notes, fmt.Sprintf("pattern %q: %v", pat, err))
				break
			}
			for _, p := range projects {
				if policy.GlobMatch(pat, p.PathWithNamespace) {
					out = append(out, projectSummary{ID: p.ID, Path: p.PathWithNamespace, Name: p.Name, WebURL: p.WebURL, DefaultBranch: p.DefaultBranch})
				}
			}
			if resp.NextPage == 0 {
				break
			}
		}
	}
	result := map[string]any{"projects": out}
	if len(notes) > 0 {
		result["notes"] = notes
	}
	return toJSON(result), nil
}

func (t *Tools) getProject(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	pr, _, err := t.gl.Projects.GetProject(p, nil, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	type detail struct {
		projectSummary
		Description string `json:"description,omitempty"`
	}
	return toJSON(detail{
		projectSummary: projectSummary{ID: pr.ID, Path: pr.PathWithNamespace, Name: pr.Name, WebURL: pr.WebURL, DefaultBranch: pr.DefaultBranch},
		Description:    pr.Description,
	}), nil
}

func (t *Tools) listBranches(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	opts := &gitlab.ListBranchesOptions{
		Search:      strOpt(args, "search"),
		ListOptions: gitlab.ListOptions{PerPage: limitArg(args)},
	}
	bs, _, err := t.gl.Branches.ListBranches(p, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	type b struct {
		Name   string `json:"name"`
		Commit string `json:"commit_id,omitempty"`
	}
	out := []b{}
	for _, br := range bs {
		out = append(out, b{Name: br.Name, Commit: br.Commit.ID})
	}
	return toJSON(out), nil
}

func (t *Tools) getFile(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	path := getString(args, "path")
	ref := strOpt(args, "ref")
	f, _, err := t.gl.RepositoryFiles.GetFile(p, path, &gitlab.GetFileOptions{Ref: ref}, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(f.Content)
	if err != nil {
		return "", fmt.Errorf("decode file content: %w", err)
	}
	trunc := false
	if len(raw) > maxRawFileBytes {
		raw = raw[:maxRawFileBytes]
		trunc = true
	}
	return toJSON(map[string]any{
		"path":      path,
		"ref":       f.Ref,
		"truncated": trunc,
		"content":   string(raw),
	}), nil
}

func (t *Tools) listTree(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	opts := &gitlab.ListTreeOptions{
		Path:        strOpt(args, "path"),
		Ref:         strOpt(args, "ref"),
		Recursive:   ptr(getBool(args, "recursive")),
		ListOptions: gitlab.ListOptions{PerPage: maxTreeEntries},
	}
	nodes, _, err := t.gl.Repositories.ListTree(p, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	type n struct {
		Path string `json:"path"`
		Type string `json:"type"`
	}
	out := []n{}
	trunc := false
	for _, tn := range nodes {
		if len(out) >= maxTreeEntries {
			trunc = true
			break
		}
		out = append(out, n{Path: tn.Path, Type: tn.Type})
	}
	return toJSON(map[string]any{"entries": out, "truncated": trunc}), nil
}

type mrSummary struct {
	IID          int64  `json:"iid"`
	ID           int64  `json:"id"`
	Project      string `json:"project,omitempty"`
	Title        string `json:"title"`
	State        string `json:"state"`
	Author       string `json:"author"`
	SourceBranch string `json:"source_branch"`
	TargetBranch string `json:"target_branch"`
	WebURL       string `json:"web_url"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

func mrSum(m *gitlab.BasicMergeRequest) mrSummary {
	sum := mrSummary{
		IID: m.IID, ID: m.ID, Title: m.Title, State: m.State,
		SourceBranch: m.SourceBranch, TargetBranch: m.TargetBranch,
		WebURL: m.WebURL,
	}
	if m.Author != nil {
		sum.Author = m.Author.Username
	}
	if m.UpdatedAt != nil {
		sum.UpdatedAt = m.UpdatedAt.Format("2006-01-02 15:04:05 MST")
	}
	return sum
}

func (t *Tools) searchMRs(ctx context.Context, args map[string]any) (string, error) {
	branch := strOpt(args, "source_branch")
	if _, supplied := args["source_branch"]; supplied && (branch == nil || strings.TrimSpace(*branch) == "") {
		return "", errors.New("source_branch must be a non-empty string")
	}
	if _, supplied := args["project"]; !supplied {
		if branch == nil {
			return "", errors.New("provide project or source_branch")
		}
		return t.searchMRsByBranch(ctx, args, *branch)
	}
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	opts := &gitlab.ListProjectMergeRequestsOptions{
		State:          strOpt(args, "state"),
		AuthorUsername: strOpt(args, "author"),
		Search:         strOpt(args, "search"),
		SourceBranch:   branch,
		ListOptions:    gitlab.ListOptions{PerPage: limitArg(args)},
	}
	mrs, _, err := t.gl.MergeRequests.ListProjectMergeRequests(p, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	out := []mrSummary{}
	for _, m := range mrs {
		out = append(out, mrSum(m))
	}
	return toJSON(out), nil
}

func (t *Tools) searchMRsByBranch(ctx context.Context, args map[string]any, branch string) (string, error) {
	limit := limitArg(args)
	opts := &gitlab.ListMergeRequestsOptions{
		State:          strOpt(args, "state"),
		AuthorUsername: strOpt(args, "author"),
		Search:         strOpt(args, "search"),
		SourceBranch:   &branch,
		Scope:          ptr("all"),
		ListOptions:    gitlab.ListOptions{Page: 1, PerPage: limit},
	}
	out := []mrSummary{}
	// Empty paths mark projects that were inaccessible or denied by policy.
	projects := map[int64]string{}
	for {
		mrs, response, err := t.gl.MergeRequests.ListMergeRequests(opts, gitlab.WithContext(ctx))
		if err != nil {
			return "", err
		}
		for _, mr := range mrs {
			if mr == nil || mr.ProjectID <= 0 || mr.SourceBranch != branch {
				continue
			}
			path, checked := projects[mr.ProjectID]
			if !checked {
				project, response, err := t.gl.Projects.GetProject(mr.ProjectID, nil, gitlab.WithContext(ctx))
				if err != nil {
					if response == nil || (response.StatusCode != http.StatusNotFound && response.StatusCode != http.StatusForbidden) {
						return "", fmt.Errorf("resolve merge request project for policy check: %w", err)
					}
				} else if project != nil && project.PathWithNamespace != "" && t.pol.Allowed(policy.SearchMRs, project.PathWithNamespace) {
					path = project.PathWithNamespace
				}
				projects[mr.ProjectID] = path
			}
			if path == "" {
				continue
			}
			summary := mrSum(mr)
			summary.Project = path
			out = append(out, summary)
			if int64(len(out)) == limit {
				return toJSON(out), nil
			}
		}
		if response == nil || response.NextPage <= opts.Page {
			return toJSON(out), nil
		}
		opts.Page = response.NextPage
	}
}

func (t *Tools) getMR(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid := getInt(args, "mr_iid")
	opt := &gitlab.GetMergeRequestsOptions{}
	m, _, err := t.gl.MergeRequests.GetMergeRequest(p, iid, opt, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	type detail struct {
		mrSummary
		Description string                      `json:"description,omitempty"`
		DiffRefs    gitlab.MergeRequestDiffRefs `json:"diff_refs,omitzero"`
	}
	return toJSON(detail{mrSummary: mrSum(&m.BasicMergeRequest), Description: m.Description, DiffRefs: m.DiffRefs}), nil
}

func (t *Tools) listMRNotes(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid := getInt(args, "mr_iid")
	opts := &gitlab.ListMergeRequestNotesOptions{ListOptions: gitlab.ListOptions{PerPage: limitArg(args)}}
	notes, _, err := t.gl.Notes.ListMergeRequestNotes(p, iid, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	type note struct {
		ID     int64  `json:"id"`
		Author string `json:"author"`
		Body   string `json:"body"`
	}
	out := []note{}
	for _, n := range notes {
		nt := note{ID: n.ID, Body: n.Body}
		if n.Author.Username != "" {
			nt.Author = n.Author.Username
		}
		out = append(out, nt)
	}
	return toJSON(out), nil
}

func (t *Tools) createMRNote(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid := getInt(args, "mr_iid")
	if iid <= 0 {
		return "", errors.New("mr_iid must be a positive integer")
	}
	body := getString(args, "body")
	if strings.TrimSpace(body) == "" {
		return "", errors.New("body must not be empty")
	}
	note, _, err := t.gl.Notes.CreateMergeRequestNote(p, iid, &gitlab.CreateMergeRequestNoteOptions{Body: ptr(body)}, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return toJSON(map[string]any{"id": note.ID, "body": note.Body}), nil
}

func (t *Tools) getMRChanges(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid := getInt(args, "mr_iid")
	diffs, _, err := t.gl.MergeRequests.ListMergeRequestDiffs(p, iid, &gitlab.ListMergeRequestDiffsOptions{ListOptions: gitlab.ListOptions{PerPage: 100}}, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	trunc := false
	for _, d := range diffs {
		header := fmt.Sprintf("diff --git a/%s b/%s\n", d.OldPath, d.NewPath)
		if b.Len()+len(header)+len(d.Diff) > maxDiffBytes {
			trunc = true
			break
		}
		b.WriteString(header)
		b.WriteString(d.Diff)
		b.WriteString("\n")
	}
	return toJSON(map[string]any{"diff": b.String(), "truncated": trunc}), nil
}

func (t *Tools) createMR(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	opts := &gitlab.CreateMergeRequestOptions{
		Title:        ptr(getString(args, "title")),
		SourceBranch: ptr(getString(args, "source_branch")),
		TargetBranch: strOpt(args, "target_branch"),
		Description:  strOpt(args, "description"),
	}
	m, _, err := t.gl.MergeRequests.CreateMergeRequest(p, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return toJSON(mrSum(&m.BasicMergeRequest)), nil
}

func (t *Tools) updateMR(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	iid := getInt(args, "mr_iid")
	if iid <= 0 {
		return "", errors.New("mr_iid must be a positive integer")
	}
	opts := &gitlab.UpdateMergeRequestOptions{}
	if value, exists := args["title"]; exists {
		title, ok := value.(string)
		if !ok || strings.TrimSpace(title) == "" {
			return "", errors.New("title must not be empty")
		}
		opts.Title = &title
	}
	if value, exists := args["description"]; exists {
		description, ok := value.(string)
		if !ok {
			return "", errors.New("description must be a string")
		}
		opts.Description = &description
	}
	if opts.Title == nil && opts.Description == nil {
		return "", errors.New("title or description is required")
	}
	m, _, err := t.gl.MergeRequests.UpdateMergeRequest(p, iid, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return toJSON(struct {
		mrSummary
		Description string `json:"description"`
	}{mrSummary: mrSum(&m.BasicMergeRequest), Description: m.Description}), nil
}

func (t *Tools) createBranch(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	name := getString(args, "branch")
	ref := getString(args, "ref")
	if ref == "" {
		pr, _, err := t.gl.Projects.GetProject(p, nil, gitlab.WithContext(ctx))
		if err != nil {
			return "", fmt.Errorf("resolve default branch: %w", err)
		}
		ref = pr.DefaultBranch
		if ref == "" {
			return "", fmt.Errorf("project has no default branch; pass 'ref'")
		}
	}
	br, _, err := t.gl.Branches.CreateBranch(p, &gitlab.CreateBranchOptions{
		Branch: ptr(name),
		Ref:    ptr(ref),
	}, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return toJSON(map[string]any{"branch": br.Name, "commit": br.Commit.ID}), nil
}

type fileAction struct {
	Path    string     `json:"path"`
	Content *string    `json:"content"`
	Action  string     `json:"action"` // create | update | delete | patch (default: create)
	Edits   []fileEdit `json:"edits"`
}

type fileEdit struct {
	OldText *string `json:"old_text"`
	NewText *string `json:"new_text"`
}

func (t *Tools) commitFiles(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	branch := getString(args, "branch")
	msg := getString(args, "commit_message")
	if strings.TrimSpace(branch) == "" || strings.TrimSpace(msg) == "" {
		return "", errors.New("branch and commit_message must be non-empty strings")
	}
	var files []fileAction
	if err := json.Unmarshal([]byte(getString(args, "files_json")), &files); err != nil {
		return "", fmt.Errorf("files_json must be a JSON array of file actions (create, update, delete, or patch): %w", err)
	}
	if len(files) == 0 {
		return "", errors.New("files_json contained no files")
	}
	// Validate every entry before reading files or sending the atomic commit.
	seen := map[string]bool{}
	for _, f := range files {
		if f.Path == "" {
			return "", errors.New("file entry missing path")
		}
		if seen[f.Path] {
			return "", fmt.Errorf("duplicate file path %q; combine changes into one entry", f.Path)
		}
		seen[f.Path] = true
		if f.Action == "patch" {
			if !t.pol.Allowed(policy.GetFile, p) {
				return "", fmt.Errorf("patch requires action %q for project %q", policy.GetFile, p)
			}
			if f.Content != nil || len(f.Edits) == 0 {
				return "", fmt.Errorf("patch for %q requires non-empty edits and no content", f.Path)
			}
			for i, edit := range f.Edits {
				if edit.OldText == nil || *edit.OldText == "" || edit.NewText == nil {
					return "", fmt.Errorf("patch for %q edit %d requires non-empty old_text and a string new_text", f.Path, i)
				}
			}
		} else {
			if f.Edits != nil {
				return "", fmt.Errorf("edits for %q require action patch", f.Path)
			}
			switch f.Action {
			case "", "create", "update", "delete":
			default:
				return "", fmt.Errorf("unknown file action %q", f.Action)
			}
		}
	}
	var actions []*gitlab.CommitActionOptions
	for _, f := range files {
		ca := &gitlab.CommitActionOptions{FilePath: ptr(f.Path)}
		content := ""
		if f.Content != nil {
			content = *f.Content
		}
		switch f.Action {
		case "", "create":
			ca.Action = ptr(gitlab.FileCreate)
			ca.Content = ptr(content)
		case "update":
			ca.Action = ptr(gitlab.FileUpdate)
			ca.Content = ptr(content)
		case "delete":
			ca.Action = ptr(gitlab.FileDelete)
		case "patch":
			file, _, err := t.gl.RepositoryFiles.GetFile(p, f.Path, &gitlab.GetFileOptions{Ref: ptr(branch)}, gitlab.WithContext(ctx))
			if err != nil {
				return "", fmt.Errorf("read patch file %q: %w", f.Path, err)
			}
			if file.LastCommitID == "" {
				return "", fmt.Errorf("patch file %q has no last_commit_id; cannot guard against concurrent changes", f.Path)
			}
			raw, err := base64.StdEncoding.DecodeString(file.Content)
			if err != nil {
				return "", fmt.Errorf("decode patch file %q: %w", f.Path, err)
			}
			if len(raw) > maxRawFileBytes {
				return "", fmt.Errorf("patch file %q exceeds %d bytes", f.Path, maxRawFileBytes)
			}
			if !utf8.Valid(raw) {
				return "", fmt.Errorf("patch file %q must contain valid UTF-8 text", f.Path)
			}
			content = string(raw)
			for i, edit := range f.Edits {
				if first := strings.Index(content, *edit.OldText); first < 0 || first != strings.LastIndex(content, *edit.OldText) {
					return "", fmt.Errorf("patch for %q edit %d: old_text must match exactly once (missing or ambiguous)", f.Path, i)
				}
				content = strings.Replace(content, *edit.OldText, *edit.NewText, 1)
			}
			ca.Action = ptr(gitlab.FileUpdate)
			ca.Content = ptr(content)
			ca.LastCommitID = ptr(file.LastCommitID)
		}
		actions = append(actions, ca)
	}
	c, _, err := t.gl.Commits.CreateCommit(p, &gitlab.CreateCommitOptions{
		Branch:        ptr(branch),
		CommitMessage: ptr(msg),
		Actions:       actions,
	}, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return toJSON(map[string]any{"commit_id": c.ID, "branch": branch, "message": c.Message}), nil
}

type pipelineSummary struct {
	ID        int64  `json:"id"`
	ProjectID int64  `json:"project_id,omitempty"`
	Project   string `json:"project,omitempty"`
	Status    string `json:"status"`
	Ref       string `json:"ref"`
	SHA       string `json:"sha"`
	WebURL    string `json:"web_url"`
}

func (t *Tools) listPipelines(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	opts := &gitlab.ListProjectPipelinesOptions{
		Ref:         strOpt(args, "ref"),
		ListOptions: gitlab.ListOptions{PerPage: limitArg(args)},
	}
	if page := getInt(args, "page"); page > 0 {
		opts.Page = page
	}
	for _, filter := range []struct {
		name string
		dest **time.Time
	}{
		{"created_after", &opts.CreatedAfter}, {"created_before", &opts.CreatedBefore},
		{"updated_after", &opts.UpdatedAfter}, {"updated_before", &opts.UpdatedBefore},
	} {
		if raw, ok := args[filter.name]; ok {
			value, ok := raw.(string)
			if !ok {
				return "", fmt.Errorf("%s must be an RFC3339 timestamp", filter.name)
			}
			parsed, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return "", fmt.Errorf("%s must be an RFC3339 timestamp: %w", filter.name, err)
			}
			*filter.dest = &parsed
		}
	}
	if s := getString(args, "status"); s != "" {
		v := gitlab.BuildStateValue(s)
		opts.Status = &v
	}
	pls, _, err := t.gl.Pipelines.ListProjectPipelines(p, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	out := []pipelineSummary{}
	for _, pl := range pls {
		out = append(out, pipelineSummary{ID: pl.ID, Status: pl.Status, Ref: pl.Ref, SHA: pl.SHA, WebURL: pl.WebURL})
	}
	return toJSON(out), nil
}

func (t *Tools) createPipeline(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	ref := getString(args, "ref")
	if strings.TrimSpace(ref) == "" {
		return "", errors.New("ref must be a non-empty branch or tag")
	}
	opts := &gitlab.CreatePipelineOptions{Ref: ptr(ref)}
	if raw, present := args["variables_json"]; present {
		value, ok := raw.(string)
		if !ok {
			return "", errors.New("variables_json must be a JSON array")
		}
		var variables []*gitlab.PipelineVariableOptions
		if err := json.Unmarshal([]byte(value), &variables); err != nil || variables == nil {
			return "", errors.New("variables_json must be a JSON array of variable objects")
		}
		for i, variable := range variables {
			if variable == nil || variable.Key == nil || strings.TrimSpace(*variable.Key) == "" || variable.Value == nil {
				return "", fmt.Errorf("variables_json[%d] must have a non-empty key and a string value", i)
			}
			if variable.VariableType != nil && *variable.VariableType != "env_var" && *variable.VariableType != "file" {
				return "", fmt.Errorf("variables_json[%d].variable_type must be env_var or file", i)
			}
		}
		opts.Variables = &variables
	}
	pl, _, err := t.gl.Pipelines.CreatePipeline(p, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return toJSON(pipelineSummary{ID: pl.ID, ProjectID: pl.ProjectID, Status: pl.Status, Ref: pl.Ref, SHA: pl.SHA, WebURL: pl.WebURL}), nil
}

func (t *Tools) getPipeline(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	pid := getInt(args, "pipeline_id")
	pl, _, err := t.gl.Pipelines.GetPipeline(p, pid, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return toJSON(pipelineSummary{ID: pl.ID, Status: pl.Status, Ref: pl.Ref, SHA: pl.SHA, WebURL: pl.WebURL}), nil
}

type jobSummary struct {
	ID                 int64            `json:"id"`
	Name               string           `json:"name"`
	Stage              string           `json:"stage"`
	Status             string           `json:"status"`
	WebURL             string           `json:"web_url"`
	Kind               string           `json:"kind,omitempty"`
	Project            string           `json:"project,omitempty"`
	PipelineID         int64            `json:"pipeline_id,omitempty"`
	DownstreamPipeline *pipelineSummary `json:"downstream_pipeline,omitempty"`
}

func (t *Tools) getJob(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	id := getInt(args, "job_id")
	if id <= 0 {
		return "", errors.New("job_id must be a positive integer")
	}
	job, _, err := t.gl.Jobs.GetJob(p, id, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return jobJSON(p, job), nil
}

func (t *Tools) playJob(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	id := getInt(args, "job_id")
	if id <= 0 {
		return "", errors.New("job_id must be a positive integer")
	}
	if value, ok := args["job_id"].(float64); ok && value != float64(id) {
		return "", errors.New("job_id must be a positive integer")
	}
	opts := &gitlab.PlayJobOptions{}
	if raw, present := args["variables_json"]; present {
		value, ok := raw.(string)
		if !ok {
			return "", errors.New("variables_json must be a JSON array")
		}
		var variables []*gitlab.JobVariableOptions
		if err := json.Unmarshal([]byte(value), &variables); err != nil || variables == nil {
			return "", errors.New("variables_json must be a JSON array of variable objects")
		}
		for i, variable := range variables {
			if variable == nil || variable.Key == nil || strings.TrimSpace(*variable.Key) == "" || variable.Value == nil {
				return "", fmt.Errorf("variables_json[%d] must have a non-empty key and a string value", i)
			}
			if variable.VariableType != nil {
				return "", fmt.Errorf("variables_json[%d] supports only key and value; set file variables when creating the pipeline", i)
			}
		}
		opts.JobVariablesAttributes = &variables
	}
	job, _, err := t.gl.Jobs.PlayJob(p, id, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return jobJSON(p, job), nil
}

func (t *Tools) retryJob(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	id := getInt(args, "job_id")
	if id <= 0 {
		return "", errors.New("job_id must be a positive integer")
	}
	if value, ok := args["job_id"].(float64); ok && value != float64(id) {
		return "", errors.New("job_id must be a positive integer")
	}
	job, _, err := t.gl.Jobs.RetryJob(p, id, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return jobJSON(p, job), nil
}

func jobJSON(project string, job *gitlab.Job) string {
	return toJSON(jobDetail(project, job))
}

func (t *Tools) listPipelineJobs(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	pid := getInt(args, "pipeline_id")
	opts, err := listJobsOptions(args)
	if err != nil {
		return "", err
	}
	includeBridges := getBool(args, "include_bridges") || getBool(args, "follow_downstream")
	maxDepth := getInt(args, "max_depth")
	if maxDepth <= 0 {
		maxDepth = 5
	}
	if maxDepth > maxPipelineDepth {
		maxDepth = maxPipelineDepth
	}
	out := []jobSummary{}
	seen := map[string]bool{}
	if err := t.appendPipelineJobs(ctx, p, pid, opts, includeBridges, getBool(args, "follow_downstream"), int(maxDepth), 0, seen, &out); err != nil {
		return "", err
	}
	return toJSON(out), nil
}

func listJobsOptions(args map[string]any) (*gitlab.ListJobsOptions, error) {
	opts := &gitlab.ListJobsOptions{ListOptions: gitlab.ListOptions{PerPage: limitArg(args)}}
	if page := getInt(args, "page"); page > 0 {
		opts.Page = page
	}
	if _, ok := args["include_retried"]; ok {
		opts.IncludeRetried = ptr(getBool(args, "include_retried"))
	}
	if scopes := getStrings(args, "scope"); len(scopes) > 0 {
		allowed := map[string]bool{
			"created": true, "waiting_for_resource": true, "preparing": true,
			"pending": true, "running": true, "success": true, "failed": true,
			"canceled": true, "skipped": true, "manual": true, "scheduled": true,
		}
		values := make([]gitlab.BuildStateValue, 0, len(scopes))
		for _, scope := range scopes {
			if !allowed[scope] {
				return nil, fmt.Errorf("invalid job scope %q", scope)
			}
			values = append(values, gitlab.BuildStateValue(scope))
		}
		opts.Scope = &values
	}
	return opts, nil
}

func (t *Tools) appendPipelineJobs(ctx context.Context, project string, pipelineID int64, opts *gitlab.ListJobsOptions, includeBridges, follow bool, maxDepth, depth int, seen map[string]bool, out *[]jobSummary) error {
	key := fmt.Sprintf("%s:%d", project, pipelineID)
	if seen[key] {
		return nil
	}
	seen[key] = true

	jobs, _, err := t.gl.Jobs.ListPipelineJobs(project, pipelineID, opts, gitlab.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("list jobs for %s pipeline %d: %w", project, pipelineID, err)
	}
	annotate := includeBridges || follow || depth > 0
	for _, j := range jobs {
		summary := jobSummary{ID: j.ID, Name: j.Name, Stage: j.Stage, Status: j.Status, WebURL: j.WebURL}
		if annotate {
			summary.Kind = "job"
			summary.Project = project
			summary.PipelineID = pipelineID
		}
		*out = append(*out, summary)
	}
	if !includeBridges {
		return nil
	}

	bridges, _, err := t.gl.Jobs.ListPipelineBridges(project, pipelineID, opts, gitlab.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("list bridges for %s pipeline %d: %w", project, pipelineID, err)
	}
	for _, bridge := range bridges {
		summary := jobSummary{
			ID: bridge.ID, Name: bridge.Name, Stage: bridge.Stage, Status: bridge.Status,
			WebURL: bridge.WebURL, Kind: "bridge", Project: project, PipelineID: pipelineID,
		}
		if downstream := bridge.DownstreamPipeline; downstream != nil {
			summary.DownstreamPipeline = &pipelineSummary{
				ID: downstream.ID, ProjectID: downstream.ProjectID, Status: downstream.Status, Ref: downstream.Ref,
				SHA: downstream.SHA, WebURL: downstream.WebURL,
			}
			if downstreamProject, err := t.downstreamProject(downstream); err == nil {
				summary.DownstreamPipeline.Project = downstreamProject
			}
		}
		*out = append(*out, summary)
		if !follow || bridge.DownstreamPipeline == nil || depth >= maxDepth {
			continue
		}
		downstreamProject, err := t.downstreamProject(bridge.DownstreamPipeline)
		if err != nil {
			return fmt.Errorf("follow bridge %d: %w", bridge.ID, err)
		}
		if !t.pol.Allowed(policy.ListPipelineJobs, downstreamProject) {
			return fmt.Errorf("follow bridge %d: action %q is not permitted for downstream project %q", bridge.ID, policy.ListPipelineJobs, downstreamProject)
		}
		if err := t.appendPipelineJobs(ctx, downstreamProject, bridge.DownstreamPipeline.ID, opts, true, true, maxDepth, depth+1, seen, out); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tools) downstreamProject(pipeline *gitlab.PipelineInfo) (string, error) {
	base, err := url.Parse(t.cfg.GitLab.URL)
	if err != nil {
		return "", fmt.Errorf("invalid configured GitLab URL: %w", err)
	}
	u, err := url.Parse(pipeline.WebURL)
	if err != nil || u.Host != base.Host {
		return "", fmt.Errorf("cannot resolve downstream project from %q", pipeline.WebURL)
	}
	marker := "/-/pipelines/"
	i := strings.LastIndex(u.Path, marker)
	if i <= 0 {
		return "", fmt.Errorf("cannot resolve downstream project from %q", pipeline.WebURL)
	}
	projectPath := u.Path[:i]
	basePath := strings.TrimSuffix(base.Path, "/")
	if basePath != "" {
		if !strings.HasPrefix(projectPath, basePath+"/") {
			return "", fmt.Errorf("cannot resolve downstream project from %q", pipeline.WebURL)
		}
		projectPath = strings.TrimPrefix(projectPath, basePath)
	}
	project, err := url.PathUnescape(strings.Trim(projectPath, "/"))
	if err != nil || project == "" {
		return "", fmt.Errorf("cannot resolve downstream project from %q", pipeline.WebURL)
	}
	return project, nil
}

func (t *Tools) getJobLog(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	jobID := getInt(args, "job_id")
	offset := getInt(args, "offset")
	if offset < 0 {
		return "", errors.New("offset must be zero or greater")
	}
	limit := getInt(args, "limit")
	if limit <= 0 || limit > maxLogBytes {
		limit = maxLogBytes
	}
	end := offset + limit - 1
	if end < offset {
		return "", errors.New("requested log range overflows")
	}
	r, resp, err := t.gl.Jobs.GetTraceFile(p, jobID,
		gitlab.WithContext(ctx), gitlab.WithHeader("Range", fmt.Sprintf("bytes=%d-%d", offset, end)))
	if err != nil {
		// client-go does not currently classify HTTP 206 as successful. It puts
		// the partial trace in ErrorResponse.Body, so recover that valid payload.
		var responseErr *gitlab.ErrorResponse
		if resp == nil || resp.StatusCode != http.StatusPartialContent || !errors.As(err, &responseErr) {
			return "", err
		}
		r = bytes.NewReader(responseErr.Body)
	}

	responseOffset := offset
	totalBytes := int64(-1)
	if resp != nil && resp.StatusCode == http.StatusPartialContent {
		if start, total, ok := parseContentRange(resp.Header.Get("Content-Range")); ok {
			responseOffset, totalBytes = start, total
		}
	} else {
		totalBytes = r.Size()
		responseOffset = offset
		if offset > totalBytes {
			offset = totalBytes
			responseOffset = offset
		}
		if _, err := r.Seek(offset, io.SeekStart); err != nil {
			return "", err
		}
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > limit {
		data = data[:limit]
	}
	nextOffset := responseOffset + int64(len(data))
	hasMore := totalBytes < 0 && int64(len(data)) == limit || totalBytes >= 0 && nextOffset < totalBytes
	out := t.red.Redact(string(data))
	result := map[string]any{
		"job_id": jobID, "offset": responseOffset, "returned_bytes": len(data),
		"truncated": hasMore, "log": out,
	}
	if totalBytes >= 0 {
		result["total_bytes"] = totalBytes
	}
	if hasMore {
		result["next_offset"] = nextOffset
	}
	return toJSON(result), nil
}

func parseContentRange(value string) (start, total int64, ok bool) {
	if !strings.HasPrefix(value, "bytes ") {
		return 0, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(value, "bytes "), "/")
	if len(parts) != 2 || parts[1] == "*" {
		return 0, 0, false
	}
	bounds := strings.Split(parts[0], "-")
	if len(bounds) != 2 {
		return 0, 0, false
	}
	start, err := strconv.ParseInt(bounds[0], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	total, err = strconv.ParseInt(parts[1], 10, 64)
	return start, total, err == nil
}

func (t *Tools) getTrivyReport(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	jobID := getInt(args, "job_id")
	r, _, err := t.gl.Jobs.GetJobArtifacts(p, jobID, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(r, maxArtifactBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxArtifactBytes {
		return "", fmt.Errorf("artifact archive exceeds %d bytes", maxArtifactBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("artifact archive is not a zip: %w", err)
	}
	var names []string
	type hit struct{ name, content string }
	var hits []hit
	for _, f := range zr.File {
		names = append(names, f.Name)
		if !t.trivyRe.MatchString(f.Name) {
			continue
		}
		if f.UncompressedSize64 > maxArtifactFile {
			hits = append(hits, hit{name: f.Name, content: "(skipped: file too large)"})
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxArtifactFile))
		_ = rc.Close()
		if err != nil {
			return "", err
		}
		hits = append(hits, hit{name: f.Name, content: t.red.Redact(string(b))})
	}
	if len(hits) == 0 {
		return "", fmt.Errorf("no artifact matching %q found; archive contains: %s", t.trivyRe.String(), strings.Join(names, ", "))
	}
	result := []map[string]any{}
	for _, h := range hits {
		result = append(result, map[string]any{"file": h.name, "content": h.content})
	}
	return toJSON(result), nil
}
