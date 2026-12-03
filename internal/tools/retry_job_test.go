package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"

	"gitlab-mcp/internal/audit"
	"gitlab-mcp/internal/policy"
)

func TestRetryJob(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/jobs/987/retry" {
			t.Errorf("request = %s %s", r.Method, r.URL.EscapedPath())
		}
		fmt.Fprint(w, `{"id":988,"name":"test","stage":"test","status":"pending","ref":"feature","web_url":"https://gitlab.example.com/group/root/-/jobs/988","pipeline":{"id":321,"project_id":8,"ref":"feature","sha":"abc","status":"running"}}`)
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	tools.audit, _ = audit.New("")
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.RetryJob)
	var spec handlerSpec
	for _, candidate := range tools.handlerSpecs() {
		if candidate.name == policy.RetryJob {
			spec = candidate
		}
	}
	if spec.fn == nil {
		t.Fatal("retry_job is not registered")
	}
	req := mcp.CallToolRequest{}
	req.Params.Arguments = map[string]any{"project": server.URL + "/group/root.git", "job_id": float64(987)}
	result, err := tools.wrap(spec)(context.Background(), req)
	if err != nil || result.IsError {
		t.Fatalf("retry failed: %#v, %v", result, err)
	}
	out := result.Content[0].(mcp.TextContent).Text
	var job struct {
		jobSummary
		Ref      string          `json:"ref"`
		Pipeline pipelineSummary `json:"pipeline"`
	}
	if err := json.Unmarshal([]byte(out), &job); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || job.ID != 988 || job.Name != "test" || job.Stage != "test" || job.Status != "pending" || job.Project != "group/root" || job.PipelineID != 321 || job.Ref != "feature" || job.Pipeline.ProjectID != 8 || job.Pipeline.SHA != "abc" || job.WebURL == "" {
		t.Fatalf("unexpected new attempt: %s (requests: %d)", out, requests)
	}
}

func TestRetryJobRejectsInvalidArguments(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	for _, id := range []any{nil, 0, -1, 1.5, "987", json.Number("1.5")} {
		if _, err := tools.retryJob(context.Background(), map[string]any{"project": "group/root", "job_id": id}); err == nil {
			t.Errorf("expected error for job_id %v", id)
		}
	}
	if requests != 0 {
		t.Fatalf("invalid arguments sent %d requests", requests)
	}
}

func TestRetryJobPolicyAndUpstreamErrors(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, `{"message":"Job cannot be retried"}`, http.StatusBadRequest)
	}))
	defer server.Close()
	tools := testTools(t, server.URL)
	tools.audit, _ = audit.New("")
	var spec handlerSpec
	for _, candidate := range tools.handlerSpecs() {
		if candidate.name == policy.RetryJob {
			spec = candidate
		}
	}
	if spec.fn == nil {
		t.Fatal("retry_job is not registered")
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
	call("")
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.RetryJob)
	call("other/root")
	tools.cfg.Projects[0].Deny = []string{policy.RetryJob}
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
