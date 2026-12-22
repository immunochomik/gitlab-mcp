package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"gitlab-mcp/internal/audit"
	"gitlab-mcp/internal/config"
	"gitlab-mcp/internal/policy"
	"gitlab-mcp/internal/redact"
)

func testTools(t *testing.T, serverURL string) *Tools {
	t.Helper()
	client, err := gitlab.NewClient("test-token", gitlab.WithBaseURL(serverURL))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		GitLab:   config.GitLabConfig{URL: serverURL},
		Defaults: config.PolicyRules{Allow: []string{policy.ListPipelineJobs, policy.GetJobLog}},
		Projects: []config.ProjectRule{{Group: "group/*"}},
	}
	redactor, err := redact.New(config.RedactionConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tools, err := New(client, policy.New(cfg), redactor, nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return tools
}

func TestToolSchemasExposeNewArguments(t *testing.T) {
	tools := testTools(t, "https://gitlab.example.com")
	for _, tc := range []struct {
		name string
		want []string
	}{
		{policy.ListEvents, []string{"page", "limit", "action", "target_type", "after", "before", "sort", "scope"}},
		{policy.ListProjectEvents, []string{"project", "page", "limit", "action", "target_type", "after", "before", "sort"}},
		{policy.ListPipelines, []string{"page", "limit", "created_after", "created_before", "updated_after", "updated_before"}},
		{policy.CreatePipeline, []string{"project", "ref", "variables_json"}},
		{policy.GetJob, []string{"project", "job_id"}},
		{policy.PlayJob, []string{"project", "job_id", "variables_json"}},
		{policy.RetryJob, []string{"project", "job_id"}},
		{policy.CancelJob, []string{"project", "job_id"}},
		{policy.ListProjectJobs, []string{"project", "name", "search", "ref", "scope", "page", "limit"}},
		{policy.DownloadJobArtifacts, []string{"project", "job_id", "artifact_path", "offset", "limit"}},
		{policy.ListPipelineJobs, []string{"scope", "include_retried", "include_bridges", "follow_downstream", "max_depth", "page", "limit"}},
		{policy.GetJobLog, []string{"offset", "limit"}},
		{policy.SearchMRs, []string{"project", "source_branch", "state", "author", "search", "limit"}},
		{policy.CreateMRNote, []string{"project", "mr_iid", "body"}},
		{policy.CreateMRDiffNote, []string{"project", "mr_iid", "body", "new_path", "new_line", "old_path", "old_line"}},
		{policy.ListMRDiscussions, []string{"project", "mr_iid"}},
		{policy.ReplyToMRDiscussion, []string{"project", "mr_iid", "discussion_id", "body"}},
		{policy.UpdateMR, []string{"project", "mr_iid", "title", "description"}},
	} {
		spec := tools.toolSpec(tc.name)
		for _, property := range tc.want {
			if _, ok := spec.InputSchema.Properties[property]; !ok {
				t.Errorf("%s schema is missing %q", tc.name, property)
			}
		}
	}
}

func TestSearchMRsBySourceBranch(t *testing.T) {
	const branch = "DEL-38531-handshake-error-retry"
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/api/v4/merge_requests":
			query := r.URL.Query()
			if query.Get("source_branch") != branch || query.Get("scope") != "all" {
				t.Errorf("global MR query = %v", query)
			}
			switch query.Get("page") {
			case "1":
				w.Header().Set("X-Next-Page", "2")
				fmt.Fprintf(w, `[{"iid":1,"project_id":10,"source_branch":%q}]`, branch)
			case "2":
				fmt.Fprintf(w, `[{"iid":2,"project_id":11,"source_branch":%q}]`, branch)
			default:
				t.Errorf("unexpected page: %v", query)
			}
		case "/api/v4/projects/10":
			fmt.Fprint(w, `{"id":10,"path_with_namespace":"group/private"}`)
		case "/api/v4/projects/11":
			fmt.Fprint(w, `{"id":11,"path_with_namespace":"group/root"}`)
		case "/api/v4/projects/group/root/merge_requests":
			if r.URL.Query().Get("source_branch") != branch {
				t.Errorf("project MR query = %v", r.URL.Query())
			}
			fmt.Fprintf(w, `[{"iid":2,"project_id":11,"source_branch":%q}]`, branch)
		default:
			t.Errorf("unexpected request: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	logger, err := audit.New("")
	if err != nil {
		t.Fatal(err)
	}
	tools.audit = logger
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.SearchMRs)
	tools.cfg.Projects = append(tools.cfg.Projects, config.ProjectRule{Group: "group/private", Deny: []string{policy.SearchMRs}})
	specs := tools.handlerSpecs()
	spec := specs[slices.IndexFunc(specs, func(s handlerSpec) bool { return s.name == policy.SearchMRs })]
	for _, name := range tools.toolSpec(spec.name).InputSchema.Required {
		if name == "project" || name == "source_branch" {
			t.Fatalf("schema requires %s for all searches", name)
		}
	}
	call := func(args map[string]any, wantError bool) string {
		t.Helper()
		var req mcp.CallToolRequest
		req.Params.Arguments = args
		result, err := tools.wrap(spec)(t.Context(), req)
		if err != nil || result == nil || result.IsError != wantError {
			t.Fatalf("search_mrs(%v) = %v, %v", args, result, err)
		}
		content, ok := mcp.AsTextContent(result.Content[0])
		if !ok {
			t.Fatalf("expected text content, got %v", result.Content)
		}
		return content.Text
	}
	call(map[string]any{}, true)
	call(map[string]any{"source_branch": " "}, true)
	call(map[string]any{"project": "group/private", "source_branch": branch}, true)
	if count := requests.Load(); count != 0 {
		t.Fatalf("invalid or denied calls sent %d requests", count)
	}
	var result []mrSummary
	output := call(map[string]any{"source_branch": branch}, false)
	if err := json.Unmarshal([]byte(output), &result); err != nil || len(result) != 1 ||
		result[0].IID != 2 || result[0].Project != "group/root" {
		t.Fatalf("branch search = %s, decode error = %v", output, err)
	}
	output = call(map[string]any{"project": "group/root", "source_branch": branch}, false)
	if err := json.Unmarshal([]byte(output), &result); err != nil || len(result) != 1 || result[0].IID != 2 {
		t.Fatalf("project search = %s, decode error = %v", output, err)
	}
}

func TestUpdateMR(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPut || r.URL.Path != "/api/v4/projects/group/root/merge_requests/42" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if requests == 1 {
			if len(payload) != 1 || payload["description"] != "" {
				t.Errorf("description payload = %#v", payload)
			}
			fmt.Fprint(w, `{"iid":42,"title":"Existing title","description":"","web_url":"https://gitlab.example.com/group/root/-/merge_requests/42"}`)
		} else {
			if len(payload) != 1 || payload["title"] != "New title" {
				t.Errorf("title payload = %#v", payload)
			}
			fmt.Fprint(w, `{"iid":42,"title":"New title","description":""}`)
		}
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	args := map[string]any{"project": "group/root", "mr_iid": 42, "description": ""}
	if _, err := tools.authorize(policy.UpdateMR, true, args); err == nil {
		t.Fatal("update_mr should require explicit permission")
	}
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.UpdateMR)
	if _, err := tools.authorize(policy.UpdateMR, true, args); err != nil {
		t.Fatal(err)
	}
	if _, err := tools.authorize(policy.UpdateMR, true, map[string]any{"project": "other/root"}); err == nil {
		t.Fatal("update_mr allowed an unconfigured project")
	}
	for _, invalid := range []map[string]any{
		{"project": "group/root", "mr_iid": 0, "description": "text"},
		{"project": "group/root", "mr_iid": 42},
		{"project": "group/root", "mr_iid": 42, "title": "  "},
		{"project": "group/root", "mr_iid": 42, "description": 123},
	} {
		if _, err := tools.updateMR(context.Background(), invalid); err == nil {
			t.Errorf("expected validation error for %#v", invalid)
		}
	}
	if requests != 0 {
		t.Fatalf("invalid input sent %d requests", requests)
	}
	out, err := tools.updateMR(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		IID         int64  `json:"iid"`
		Title       string `json:"title"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || result.IID != 42 || result.Title != "Existing title" || result.Description != "" {
		t.Fatalf("requests = %d, result = %#v", requests, result)
	}
	if _, err := tools.updateMR(context.Background(), map[string]any{"project": "group/root", "mr_iid": 42, "title": "New title"}); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Fatalf("title update sent %d total requests", requests)
	}
}

func TestCreateMRNote(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost || r.URL.Path != "/api/v4/projects/group/root/merge_requests/42/notes" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		var payload struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload.Body != "Please check the migration." {
			t.Errorf("body = %q", payload.Body)
		}
		fmt.Fprint(w, `{"id":123,"body":"Please check the migration."}`)
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	args := map[string]any{"project": "group/root", "mr_iid": 42, "body": "Please check the migration."}
	if _, err := tools.authorize(policy.CreateMRNote, true, args); err == nil {
		t.Fatal("create_mr_note should require explicit permission")
	}
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.CreateMRNote)
	if _, err := tools.authorize(policy.CreateMRNote, true, args); err != nil {
		t.Fatal(err)
	}
	if _, err := tools.authorize(policy.CreateMRNote, true, map[string]any{"project": "other/root"}); err == nil {
		t.Fatal("create_mr_note allowed an unconfigured project")
	}
	for _, invalid := range []map[string]any{
		{"project": "group/root", "mr_iid": 0, "body": "hello"},
		{"project": "group/root", "mr_iid": 42, "body": "  "},
	} {
		if _, err := tools.createMRNote(context.Background(), invalid); err == nil {
			t.Errorf("expected validation error for %#v", invalid)
		}
	}
	if requests != 0 {
		t.Fatalf("invalid input sent %d requests", requests)
	}
	out, err := tools.createMRNote(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	var note struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &note); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || note.ID != 123 || note.Body != "Please check the migration." {
		t.Fatalf("requests = %d, note = %#v", requests, note)
	}
}

func TestCreatePipeline(t *testing.T) {
	for _, tc := range []struct {
		name, ref, variables string
	}{
		{"branch", "main", ""},
		{"tag", "v1.0.0", `[{"key":"RUN_DEPLOY","value":"true"},{"key":"CONFIG","value":"","variable_type":"file"}]`},
		{"empty variables", "main", `[]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.Method != http.MethodPost || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/pipeline" {
					t.Errorf("request = %s %s", r.Method, r.URL.EscapedPath())
				}
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Error(err)
					return
				}
				want := map[string]any{"ref": tc.ref}
				if tc.variables != "" {
					var variables []any
					if err := json.Unmarshal([]byte(tc.variables), &variables); err != nil {
						t.Error(err)
					}
					want["variables"] = variables
				}
				if !reflect.DeepEqual(payload, want) {
					t.Errorf("payload = %#v, want %#v", payload, want)
				}
				w.WriteHeader(http.StatusCreated)
				fmt.Fprintf(w, `{"id":61,"project_id":8,"status":"pending","ref":%q,"sha":"abc","web_url":"https://gitlab.example.com/group/root/-/pipelines/61"}`, tc.ref)
			}))
			defer server.Close()
			tools := testTools(t, server.URL)
			args := map[string]any{"project": server.URL + "/group/root.git", "ref": tc.ref}
			if tc.variables != "" {
				args["variables_json"] = tc.variables
			}
			out, err := tools.createPipeline(context.Background(), args)
			if err != nil {
				t.Fatal(err)
			}
			var result pipelineSummary
			if err := json.Unmarshal([]byte(out), &result); err != nil {
				t.Fatal(err)
			}
			if requests != 1 || result.ID != 61 || result.ProjectID != 8 || result.Status != "pending" || result.Ref != tc.ref || result.SHA != "abc" || result.WebURL == "" {
				t.Fatalf("unexpected result: %s (requests: %d)", out, requests)
			}
		})
	}
}

func TestCreatePipelineRejectsInvalidArguments(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	for _, ref := range []any{nil, "", "  ", 123} {
		if _, err := tools.createPipeline(context.Background(), map[string]any{"project": "group/root", "ref": ref}); err == nil {
			t.Errorf("expected error for ref %v", ref)
		}
	}
	for _, variables := range []any{123, "", "null", "{}", "[null]", `[{"key":"X"}]`, `[{"key":" ","value":"x"}]`, `[{"key":"X","value":123}]`, `[{"key":"X","value":"x","variable_type":"invalid"}]`} {
		if _, err := tools.createPipeline(context.Background(), map[string]any{"project": "group/root", "ref": "main", "variables_json": variables}); err == nil {
			t.Errorf("expected error for variables %v", variables)
		}
	}
	if requests != 0 {
		t.Fatalf("invalid arguments sent %d requests", requests)
	}
}

func TestCreatePipelinePolicyAndUpstreamErrors(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, `{"message":"ref not found"}`, http.StatusBadRequest)
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	tools.audit, _ = audit.New("")
	var spec handlerSpec
	for _, candidate := range tools.handlerSpecs() {
		if candidate.name == policy.CreatePipeline {
			spec = candidate
		}
	}
	if spec.fn == nil {
		t.Fatal("create_pipeline is not registered")
	}
	call := func(project string) *mcp.CallToolResult {
		t.Helper()
		req := mcp.CallToolRequest{}
		req.Params.Arguments = map[string]any{"project": project, "ref": "main"}
		result, err := tools.wrap(spec)(context.Background(), req)
		if err != nil || !result.IsError {
			t.Fatalf("expected tool error, got %#v, %v", result, err)
		}
		return result
	}
	call("group/root") // No explicit permission.
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.CreatePipeline)
	call("other/root") // Unknown project.
	tools.cfg.Projects[0].Deny = []string{policy.CreatePipeline}
	call("group/root") // Explicit deny wins.
	if requests != 0 {
		t.Fatalf("denied calls sent %d requests", requests)
	}
	tools.cfg.Projects[0].Deny = nil
	result := call("group/root")
	if requests != 1 || !strings.Contains(result.Content[0].(mcp.TextContent).Text, "400") {
		t.Fatalf("upstream error not returned: %#v, requests: %d", result, requests)
	}
}

func TestPlayJob(t *testing.T) {
	for _, variables := range []string{"", `[]`, `[{"key":"CVE_SCAN_NAME","value":"support-portal"},{"key":"EMPTY","value":""}]`} {
		t.Run(variables, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.Method != http.MethodPost || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/jobs/987/play" {
					t.Errorf("request = %s %s", r.Method, r.URL.EscapedPath())
				}
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Error(err)
					return
				}
				want := map[string]any{}
				if variables != "" {
					var values []any
					if err := json.Unmarshal([]byte(variables), &values); err != nil {
						t.Error(err)
					}
					want["job_variables_attributes"] = values
				}
				if !reflect.DeepEqual(payload, want) {
					t.Errorf("payload = %#v, want %#v", payload, want)
				}
				fmt.Fprint(w, `{"id":987,"name":"cve:prebuild-scan","stage":"scan","status":"pending","ref":"feature","web_url":"https://gitlab.example.com/group/root/-/jobs/987","pipeline":{"id":321,"project_id":8,"ref":"feature","sha":"abc","status":"running"}}`)
			}))
			defer server.Close()
			args := map[string]any{"project": server.URL + "/group/root.git", "job_id": float64(987)}
			if variables != "" {
				args["variables_json"] = variables
			}
			out, err := testTools(t, server.URL).playJob(context.Background(), args)
			if err != nil {
				t.Fatal(err)
			}
			var result struct {
				jobSummary
				Ref      string          `json:"ref"`
				Pipeline pipelineSummary `json:"pipeline"`
			}
			if err := json.Unmarshal([]byte(out), &result); err != nil {
				t.Fatal(err)
			}
			if requests != 1 || result.ID != 987 || result.Name != "cve:prebuild-scan" || result.Stage != "scan" || result.Status != "pending" || result.Project != "group/root" || result.PipelineID != 321 || result.Ref != "feature" || result.Pipeline.ProjectID != 8 || result.Pipeline.SHA != "abc" || result.WebURL == "" {
				t.Fatalf("unexpected result: %s (requests: %d)", out, requests)
			}
		})
	}
}

func TestPlayJobRejectsInvalidArguments(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	for _, id := range []any{nil, 0, -1, 1.5, "987", json.Number("1.5")} {
		if _, err := tools.playJob(context.Background(), map[string]any{"project": "group/root", "job_id": id}); err == nil {
			t.Errorf("expected error for job_id %v", id)
		}
	}
	for _, variables := range []any{123, "", "null", "{}", "[null]", `[{"key":"X"}]`, `[{"key":" ","value":"x"}]`, `[{"key":"X","value":123}]`, `[{"key":"X","value":"x","variable_type":"file"}]`} {
		if _, err := tools.playJob(context.Background(), map[string]any{"project": "group/root", "job_id": 987, "variables_json": variables}); err == nil {
			t.Errorf("expected error for variables %v", variables)
		}
	}
	if requests != 0 {
		t.Fatalf("invalid arguments sent %d requests", requests)
	}
}

func TestPlayJobPolicyAndUpstreamErrors(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, `{"message":"Job is not playable"}`, http.StatusBadRequest)
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	tools.audit, _ = audit.New("")
	var spec handlerSpec
	for _, candidate := range tools.handlerSpecs() {
		if candidate.name == policy.PlayJob {
			spec = candidate
		}
	}
	if spec.fn == nil {
		t.Fatal("play_job is not registered")
	}
	call := func(project string) *mcp.CallToolResult {
		t.Helper()
		req := mcp.CallToolRequest{}
		req.Params.Arguments = map[string]any{"project": project, "job_id": 987}
		result, err := tools.wrap(spec)(context.Background(), req)
		if err != nil || !result.IsError {
			t.Fatalf("expected tool error, got %#v, %v", result, err)
		}
		return result
	}
	call("group/root")
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.PlayJob)
	call("other/root")
	tools.cfg.Projects[0].Deny = []string{policy.PlayJob}
	call("group/root")
	if requests != 0 {
		t.Fatalf("denied calls sent %d requests", requests)
	}
	tools.cfg.Projects[0].Deny = nil
	result := call("group/root")
	if requests != 1 || !strings.Contains(result.Content[0].(mcp.TextContent).Text, "400") {
		t.Fatalf("upstream error not returned: %#v, requests: %d", result, requests)
	}
}

func TestListPipelinesPaginationAndDateFilters(t *testing.T) {
	filters := map[string]string{
		"created_after": "2026-09-01T00:00:00Z", "created_before": "2026-09-14T00:00:00Z",
		"updated_after": "2026-09-02T00:00:00Z", "updated_before": "2026-09-15T00:00:00Z",
		"status": "failed", "ref": "main",
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v4/projects/group/root/pipelines" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		for key, want := range filters {
			if got := r.URL.Query().Get(key); got != want {
				t.Errorf("%s = %q, want %q", key, got, want)
			}
		}
		if got := r.URL.Query().Get("per_page"); got != "100" {
			t.Errorf("per_page = %q, want 100", got)
		}
		switch r.URL.Query().Get("page") {
		case "2":
			fmt.Fprint(w, `[{"id":7,"ref":"main","status":"failed"}]`)
		case "3":
			fmt.Fprint(w, `[]`)
		default:
			t.Errorf("unexpected page: %s", r.URL.RawQuery)
		}
	}))
	defer server.Close()
	args := map[string]any{"project": "group/root", "page": 2, "limit": 200}
	for key, value := range filters {
		args[key] = value
	}
	tools := testTools(t, server.URL)
	out, err := tools.listPipelines(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	var pipelines []pipelineSummary
	if err := json.Unmarshal([]byte(out), &pipelines); err != nil || len(pipelines) != 1 || pipelines[0].ID != 7 {
		t.Fatalf("unexpected pipelines: %s, error: %v", out, err)
	}
	args["page"] = 3
	if out, err := tools.listPipelines(context.Background(), args); err != nil || out != "[]" {
		t.Fatalf("last page = %q, error: %v", out, err)
	}
}

func TestListPipelinesRejectsInvalidDates(t *testing.T) {
	tools := testTools(t, "https://gitlab.example.com")
	for _, field := range []string{"created_after", "created_before", "updated_after", "updated_before"} {
		for _, value := range []any{"yesterday", "2026-09-01", "", 123} {
			_, err := tools.listPipelines(context.Background(), map[string]any{"project": "group/root", field: value})
			if err == nil || !strings.Contains(err.Error(), field+" must be an RFC3339 timestamp") {
				t.Errorf("%s=%v: error = %v", field, value, err)
			}
		}
	}
}

func TestGetJobReturnsExactNameAndPipeline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v4/projects/group/root/jobs/987" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"id":987,"name":"deploy: [saas, prod]","stage":"deploy","status":"failed","ref":"main","web_url":"https://gitlab.example.com/group/root/-/jobs/987","pipeline":{"id":321,"project_id":8,"ref":"main","sha":"abc","status":"failed"}}`)
	}))
	defer server.Close()
	out, err := testTools(t, server.URL).getJob(context.Background(), map[string]any{"project": "group/root", "job_id": 987})
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		jobSummary
		Ref      string          `json:"ref"`
		Pipeline pipelineSummary `json:"pipeline"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result.ID != 987 || result.Name != "deploy: [saas, prod]" || result.Stage != "deploy" || result.Status != "failed" || result.PipelineID != 321 || result.Pipeline.ID != 321 || result.Pipeline.ProjectID != 8 || result.Pipeline.SHA != "abc" || result.Ref != "main" {
		t.Fatalf("unexpected job: %s", out)
	}
}

func TestGetJobPolicyAndErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"404 Job Not Found"}`, http.StatusNotFound)
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	args := map[string]any{"project": "group/root", "job_id": 987}
	if _, err := tools.authorize(policy.GetJob, true, args); err == nil {
		t.Fatal("get_job should require explicit permission")
	}
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.GetJob)
	if _, err := tools.authorize(policy.GetJob, true, args); err != nil {
		t.Fatal(err)
	}
	if _, err := tools.authorize(policy.GetJob, true, map[string]any{"project": "other/root"}); err == nil {
		t.Fatal("get_job allowed an unconfigured project")
	}
	if _, err := tools.getJob(context.Background(), args); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected upstream 404, got %v", err)
	}
	args["job_id"] = 0
	if _, err := tools.getJob(context.Background(), args); err == nil || err.Error() != "job_id must be a positive integer" {
		t.Fatalf("expected invalid ID error, got %v", err)
	}
}

func TestListPipelineJobsPassesScopeAndIncludeRetried(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.URL.Path, "/api/v4/projects/group/root/pipelines/42/jobs"; got != want {
			t.Errorf("path = %q, want %q", got, want)
		}
		query := r.URL.Query()
		if got, want := query["scope[]"], []string{"failed", "success"}; !reflect.DeepEqual(got, want) {
			t.Errorf("scope = %#v, want %#v", got, want)
		}
		if got := query.Get("include_retried"); got != "true" {
			t.Errorf("include_retried = %q, want true", got)
		}
		if got := query.Get("page"); got != "2" {
			t.Errorf("page = %q, want 2", got)
		}
		if got := query.Get("per_page"); got != "75" {
			t.Errorf("per_page = %q, want 75", got)
		}
		fmt.Fprint(w, `[{"id":9,"name":"test","stage":"test","status":"failed"}]`)
	}))
	defer server.Close()

	out, err := testTools(t, server.URL).listPipelineJobs(context.Background(), map[string]any{
		"project": "group/root", "pipeline_id": int64(42),
		"scope": []any{"failed", "success"}, "include_retried": true,
		"page": int64(2), "limit": int64(75),
	})
	if err != nil {
		t.Fatal(err)
	}
	var jobs []jobSummary
	if err := json.Unmarshal([]byte(out), &jobs); err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].ID != 9 || jobs[0].Status != "failed" {
		t.Fatalf("jobs = %#v", jobs)
	}
}

func TestListPipelineJobsFollowsDownstreamBridge(t *testing.T) {
	var serverURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v4/projects/group/root/pipelines/10/jobs":
			fmt.Fprint(w, `[{"id":1,"name":"parent","status":"success"}]`)
		case "/api/v4/projects/group/root/pipelines/10/bridges":
			fmt.Fprintf(w, `[{"id":2,"name":"child","status":"success","downstream_pipeline":{"id":20,"project_id":8,"status":"failed","web_url":%q}}]`, serverURL+"/group/child/-/pipelines/20")
		case "/api/v4/projects/group/child/pipelines/20/jobs":
			fmt.Fprint(w, `[{"id":3,"name":"child-test","stage":"test","status":"failed"}]`)
		case "/api/v4/projects/group/child/pipelines/20/bridges":
			fmt.Fprint(w, `[]`)
		default:
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
		}
	}))
	serverURL = server.URL
	defer server.Close()

	out, err := testTools(t, server.URL).listPipelineJobs(context.Background(), map[string]any{
		"project": "group/root", "pipeline_id": int64(10), "follow_downstream": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var jobs []jobSummary
	if err := json.Unmarshal([]byte(out), &jobs); err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 3 {
		t.Fatalf("got %d entries, want parent job, bridge, and child job: %s", len(jobs), out)
	}
	if jobs[1].Kind != "bridge" || jobs[1].DownstreamPipeline == nil || jobs[1].DownstreamPipeline.Project != "group/child" {
		t.Fatalf("bridge metadata = %#v", jobs[1])
	}
	if jobs[2].Kind != "job" || jobs[2].Project != "group/child" || jobs[2].PipelineID != 20 {
		t.Fatalf("child job = %#v", jobs[2])
	}
}

func TestGetJobLogUsesRangeAndReturnsNextOffset(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, want := r.URL.Path, "/api/v4/projects/group/root/jobs/7/trace"; got != want {
			t.Errorf("path = %q, want %q", got, want)
		}
		if got, want := r.Header.Get("Range"), "bytes=5-8"; got != want {
			t.Errorf("Range = %q, want %q", got, want)
		}
		w.Header().Set("Content-Range", "bytes 5-8/12")
		w.WriteHeader(http.StatusPartialContent)
		fmt.Fprint(w, "fghi")
	}))
	defer server.Close()

	out, err := testTools(t, server.URL).getJobLog(context.Background(), map[string]any{
		"project": "group/root", "job_id": int64(7), "offset": int64(5), "limit": int64(4),
	})
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Offset        int64  `json:"offset"`
		ReturnedBytes int64  `json:"returned_bytes"`
		NextOffset    int64  `json:"next_offset"`
		TotalBytes    int64  `json:"total_bytes"`
		Truncated     bool   `json:"truncated"`
		Log           string `json:"log"`
	}
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result.Offset != 5 || result.ReturnedBytes != 4 || result.NextOffset != 9 || result.TotalBytes != 12 || !result.Truncated || result.Log != "fghi" {
		t.Fatalf("result = %#v", result)
	}
}

func TestGetJobLogSlicesLocallyWhenServerIgnoresRange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "abcdefghijkl")
	}))
	defer server.Close()

	out, err := testTools(t, server.URL).getJobLog(context.Background(), map[string]any{
		"project": "group/root", "job_id": int64(7), "offset": int64(8), "limit": int64(4),
	})
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatal(err)
	}
	if result["log"] != "ijkl" || result["truncated"] != false || result["total_bytes"] != float64(12) {
		t.Fatalf("result = %#v", result)
	}
}
