package tools

import (
	"bytes"
	"context"
	"encoding/base64"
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

const completedLintJob = `{"id":987,"name":"lint","stage":"test","status":"success","ref":"master","duration":12.5,"queued_duration":1.25,"created_at":"2026-12-04T10:00:00Z","started_at":"2026-12-04T10:00:02Z","finished_at":"2026-12-04T10:00:14.5Z","web_url":"https://gitlab.example.com/group/root/-/jobs/987","pipeline":{"id":61,"project_id":8,"ref":"master","sha":"abc","status":"success"},"artifacts_file":{"filename":"artifacts.zip","size":1234}}`

func TestListProjectJobsSearchAndPagination(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != "GET" || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/jobs" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		q := r.URL.Query()
		if q.Get("per_page") != "100" || q.Get("scope[]") != "success" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		for _, key := range []string{"name", "search", "ref", "include_retried"} {
			if q.Has(key) {
				t.Errorf("local/unsupported parameter sent to GitLab: %s", key)
			}
		}
		if q.Get("page") == "1" {
			w.Header().Set("X-Next-Page", "2")
			fmt.Fprint(w, `[{"id":990,"name":"build","ref":"master"},{"id":989,"name":"lint","ref":"feature"},{"id":988,"name":"lint:extra","ref":"master"}]`)
		} else if q.Get("page") == "2" {
			fmt.Fprintf(w, "[%s]", completedLintJob)
		} else {
			t.Errorf("unexpected page: %s", r.URL)
		}
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	args := map[string]any{"project": srv.URL + "/group/root.git", "name": "lint", "search": "IN", "ref": "master", "scope": []any{"success"}, "page": 1, "limit": 1000}
	var page struct {
		Jobs        []jobDetails `json:"jobs"`
		Page        int          `json:"page"`
		NextPage    int          `json:"next_page"`
		ScannedJobs int          `json:"scanned_jobs"`
	}
	out, err := tools.listProjectJobs(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &page); err != nil {
		t.Fatal(err)
	}
	if page.Jobs == nil || len(page.Jobs) != 0 || page.Page != 1 || page.NextPage != 2 || page.ScannedJobs != 3 {
		t.Fatalf("empty page lost continuation: %s", out)
	}
	args["page"] = page.NextPage
	out, err = tools.listProjectJobs(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out), &page); err != nil {
		t.Fatal(err)
	}
	if requests != 2 || len(page.Jobs) != 1 || page.Page != 2 || page.NextPage != 0 || page.ScannedJobs != 1 {
		t.Fatalf("unexpected final page: %s", out)
	}
	job := page.Jobs[0]
	if job.ID != 987 || job.Ref != "master" || job.Project != "group/root" || job.Duration != 12.5 || job.QueuedDuration != 1.25 || job.PipelineID != 61 || job.Pipeline.SHA != "abc" || job.CreatedAt == nil || job.StartedAt == nil || job.FinishedAt == nil || job.ArtifactsFile.Size != 1234 {
		t.Fatalf("missing comparison metadata: %s", out)
	}
}

func TestJobDetailTimingAndCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.EscapedPath() == "/api/v4/projects/group%2Froot/jobs/987" {
			fmt.Fprint(w, completedLintJob)
			return
		}
		if r.Method == "POST" && r.URL.EscapedPath() == "/api/v4/projects/group%2Froot/jobs/987/cancel" {
			fmt.Fprint(w, strings.Replace(completedLintJob, `"status":"success"`, `"status":"canceled"`, 1))
			return
		}
		t.Errorf("unexpected request: %s %s", r.Method, r.URL)
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	for _, name := range []string{policy.GetJob, policy.CancelJob} {
		t.Run(name, func(t *testing.T) {
			var got jobDetails
			var out string
			var err error
			args := map[string]any{"project": srv.URL + "/group/root.git", "job_id": 987}
			if name == policy.GetJob {
				out, err = tools.getJob(context.Background(), args)
			} else {
				out, err = tools.cancelJob(context.Background(), args)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatal(err)
			}
			wantStatus := "success"
			if name == policy.CancelJob {
				wantStatus = "canceled"
			}
			if got.Status != wantStatus || got.ID != 987 || got.Duration != 12.5 || got.QueuedDuration != 1.25 || got.FinishedAt == nil || got.PipelineID != 61 || got.ArtifactsFile.Filename != "artifacts.zip" {
				t.Fatalf("unexpected detail: %s", out)
			}
		})
	}
}

func TestDownloadJobArtifactsChunks(t *testing.T) {
	payload := []byte{'P', 'K', 0, 255, 1, 128, 10, 42, 99}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/jobs/987/artifacts" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	args := map[string]any{"project": "group/root", "job_id": 987, "limit": 4}
	var reconstructed []byte
	for offset := 0; ; {
		args["offset"] = offset
		out, err := tools.downloadJobArtifacts(context.Background(), args)
		if err != nil {
			t.Fatal(err)
		}
		var chunk struct {
			Data        string `json:"data_base64"`
			Encoding    string `json:"encoding"`
			Filename    string `json:"filename"`
			ContentType string `json:"content_type"`
			Offset      int    `json:"offset"`
			Returned    int    `json:"returned_bytes"`
			Total       int    `json:"total_bytes"`
			Next        *int   `json:"next_offset"`
		}
		if err := json.Unmarshal([]byte(out), &chunk); err != nil {
			t.Fatal(err)
		}
		decoded, err := base64.StdEncoding.DecodeString(chunk.Data)
		if err != nil {
			t.Fatal(err)
		}
		if chunk.Encoding != "base64" || chunk.Filename != "artifacts.zip" || chunk.ContentType != "application/zip" || chunk.Offset != offset || chunk.Returned != len(decoded) || len(decoded) > 4 || chunk.Total != len(payload) {
			t.Fatalf("unexpected chunk: %s", out)
		}
		reconstructed = append(reconstructed, decoded...)
		if chunk.Next == nil {
			break
		}
		if *chunk.Next <= offset {
			t.Fatal("no progress")
		}
		offset = *chunk.Next
	}
	if !bytes.Equal(reconstructed, payload) {
		t.Fatalf("corrupted artifact: %v", reconstructed)
	}
	args["offset"] = len(payload) + 1
	if _, err := tools.downloadJobArtifacts(context.Background(), args); err == nil {
		t.Fatal("accepted offset beyond EOF")
	}
	args["offset"] = len(payload)
	if out, err := tools.downloadJobArtifacts(context.Background(), args); err != nil || strings.Contains(out, `"next_offset"`) {
		t.Fatalf("EOF: %s, %v", out, err)
	}
}

func TestDownloadSingleArtifactPathAndRawContent(t *testing.T) {
	const body = "secret=leave-this-intact"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/jobs/987/artifacts/reports/lint%20%23%3F%25.json" || r.URL.RawQuery != "" {
			t.Errorf("unescaped artifact path: %s", r.URL)
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	out, err := testTools(t, srv.URL).downloadJobArtifacts(context.Background(), map[string]any{"project": "group/root", "job_id": 987, "artifact_path": "reports/lint #?%.json"})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Data     string `json:"data_base64"`
		Filename string `json:"filename"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(got.Data)
	if err != nil || string(decoded) != body || got.Filename != "lint #?%.json" {
		t.Fatalf("unexpected raw artifact: %s, %v", out, err)
	}
}

func TestArtifactChunkBounds(t *testing.T) {
	canceled := false
	chunk := artifactChunk{offset: 2, limit: 3, max: 7, cancel: func() { canceled = true }}
	if _, err := chunk.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if _, err := chunk.Write([]byte("efg")); err != nil {
		t.Fatal(err)
	}
	if string(chunk.data) != "cde" || chunk.total != 7 || canceled {
		t.Fatalf("unexpected chunk: %#v", chunk)
	}
	if _, err := chunk.Write([]byte("h")); err == nil || !canceled {
		t.Fatal("download cap not enforced")
	}
}

func TestNewJobToolsPolicyValidationAndUpstreamErrors(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Error(w, `{"message":"Not found"}`, 404)
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	tools.audit, _ = audit.New("")
	for _, spec := range tools.handlerSpecs() {
		if spec.name != policy.ListProjectJobs && spec.name != policy.CancelJob && spec.name != policy.DownloadJobArtifacts {
			continue
		}
		t.Run(spec.name, func(t *testing.T) {
			before := requests
			args := map[string]any{"project": "group/root", "job_id": 987}
			if spec.name != policy.ListProjectJobs {
				for _, id := range []any{nil, 0, -1, 1.5, "987", json.Number("1.5")} {
					args["job_id"] = id
					if _, err := spec.fn(context.Background(), args); err == nil {
						t.Errorf("accepted invalid ID: %v", id)
					}
				}
				args["job_id"] = 987
			} else {
				args["scope"] = []string{"invalid"}
				if _, err := spec.fn(context.Background(), args); err == nil {
					t.Error("accepted invalid scope")
				}
				delete(args, "scope")
			}
			if spec.name == policy.DownloadJobArtifacts {
				for _, artifactPath := range []string{"", "/etc/passwd", "../trace", "reports/../../trace", "a//b", "a/./b", "a/", "a\\b", "a\x00b"} {
					args["artifact_path"] = artifactPath
					if _, err := spec.fn(context.Background(), args); err == nil {
						t.Errorf("accepted invalid artifact path: %q", artifactPath)
					}
				}
				delete(args, "artifact_path")
				for _, offset := range []int{-1, maxArtifactBytes + 1} {
					args["offset"] = offset
					if _, err := spec.fn(context.Background(), args); err == nil {
						t.Errorf("accepted invalid offset: %d", offset)
					}
				}
				delete(args, "offset")
			}
			call := func(project string) string {
				req := mcp.CallToolRequest{}
				args["project"] = project
				req.Params.Arguments = args
				result, err := tools.wrap(spec)(context.Background(), req)
				if err != nil || !result.IsError {
					t.Fatalf("expected tool error: %#v, %v", result, err)
				}
				return result.Content[0].(mcp.TextContent).Text
			}
			call("group/root")
			tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, spec.name)
			call("")
			call("other/root")
			tools.cfg.Projects[0].Deny = []string{spec.name}
			call("group/root")
			if requests != before {
				t.Fatal("invalid/denied calls reached GitLab")
			}
			tools.cfg.Projects[0].Deny = nil
			if out := call("group/root"); !strings.Contains(out, "404") || requests != before+1 {
				t.Fatalf("missing upstream error: %s", out)
			}
		})
	}
}
