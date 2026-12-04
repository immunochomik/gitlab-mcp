package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gitlab-mcp/internal/config"
	"gitlab-mcp/internal/policy"
)

func TestListEventsPolicyFilteringAndPagination(t *testing.T) {
	lookups := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("PRIVATE-TOKEN") != "test-token" {
			t.Errorf("unexpected method or auth")
		}
		switch r.URL.Path {
		case "/api/v4/events":
			q := r.URL.Query()
			for key, want := range map[string]string{"page": "2", "per_page": "100", "action": "pushed", "target_type": "project", "after": "2026-12-01", "before": "2026-12-04", "sort": "asc", "scope": "all"} {
				if q.Get(key) != want {
					t.Errorf("%s = %q, want %q", key, q.Get(key), want)
				}
			}
			w.Header().Set("X-Next-Page", "3")
			fmt.Fprint(w, `[{"id":1,"project_id":10,"push_data":{"ref":"main","commit_to":null}}, {"id":2,"project_id":10,"note":{"body":"comment"}}, {"id":3,"project_id":20,"target_title":"unconfigured"}, {"id":4,"project_id":30,"target_title":"denied"}, {"id":5,"project_id":40}, {"id":6,"project_id":null}]`)
		case "/api/v4/projects/10":
			lookups["10"]++
			fmt.Fprint(w, `{"id":10,"path_with_namespace":"group/root"}`)
		case "/api/v4/projects/20":
			fmt.Fprint(w, `{"id":20,"path_with_namespace":"other/root"}`)
		case "/api/v4/projects/30":
			fmt.Fprint(w, `{"id":30,"path_with_namespace":"group/denied"}`)
		case "/api/v4/projects/40":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected URL %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.ListEvents)
	tools.cfg.Projects = append(tools.cfg.Projects, config.ProjectRule{Group: "group/denied", Deny: []string{policy.ListEvents}})
	args := map[string]any{"page": 2, "limit": 500, "action": "pushed", "target_type": "project", "after": "2026-12-01", "before": "2026-12-04", "sort": "asc", "scope": "all"}
	out, err := tools.listEvents(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Events []struct {
			ID int `json:"id"`
		} `json:"events"`
		Page    int `json:"page"`
		Next    int `json:"next_page"`
		Scanned int `json:"scanned_events"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Events) != 2 || got.Events[0].ID != 1 || got.Events[1].ID != 2 || got.Page != 2 || got.Next != 3 || got.Scanned != 6 || lookups["10"] != 1 || !strings.Contains(out, `"commit_to": null`) || !strings.Contains(out, `"body": "comment"`) {
		t.Fatalf("unexpected result: %s, lookups %v", out, lookups)
	}
	// Without list_events permission, even known projects are filtered out.
	tools.cfg.Defaults.Allow = nil
	out, err = tools.listEvents(context.Background(), args)
	if err != nil || !strings.Contains(out, `"events": []`) || !strings.Contains(out, `"next_page": 3`) {
		t.Fatalf("empty filtered page lost pagination: %s, %v", out, err)
	}
}

func TestListProjectEventsAuthorizationAndDefaults(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.EscapedPath() != "/api/v4/projects/group%2Froot/events" || r.URL.Query().Get("page") != "1" || r.URL.Query().Get("per_page") != "20" || r.URL.Query().Get("sort") != "desc" {
			t.Errorf("unexpected URL: %s", r.URL)
		}
		fmt.Fprint(w, `[]`)
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	args := map[string]any{"project": "group/root"}
	if _, err := tools.listProjectEvents(context.Background(), args); err == nil || requests != 0 {
		t.Fatal("denied project reached GitLab")
	}
	tools.cfg.Defaults.Allow = append(tools.cfg.Defaults.Allow, policy.ListProjectEvents)
	for _, project := range []string{"", "other/root"} {
		if _, err := tools.listProjectEvents(context.Background(), map[string]any{"project": project}); err == nil || requests != 0 {
			t.Fatal("missing or unconfigured project reached GitLab")
		}
	}
	args["project"] = srv.URL + "/group/root.git"
	out, err := tools.listProjectEvents(context.Background(), args)
	if err != nil || requests != 1 || !strings.Contains(out, `"events": []`) || !strings.Contains(out, `"next_page": 0`) {
		t.Fatalf("unexpected result: %s, %v", out, err)
	}
	args["scope"] = "all"
	if _, err := tools.listProjectEvents(context.Background(), args); err == nil || requests != 1 {
		t.Fatal("project scope should be rejected before GitLab request")
	}
}

func TestEventValidationAndErrors(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"message":"unauthorized"}`)
	}))
	defer srv.Close()
	tools := testTools(t, srv.URL)
	for _, args := range []map[string]any{
		{"page": -1}, {"page": 1.5}, {"page": "2"},
		{"after": "yesterday"}, {"before": "2026-02-30"}, {"after": 123},
		{"after": "2026-12-04", "before": "2026-12-01"},
		{"scope": "private"}, {"sort": "newest"}, {"action": ""},
	} {
		if _, err := tools.listEvents(context.Background(), args); err == nil {
			t.Errorf("expected validation error for %v", args)
		}
	}
	if requests != 0 {
		t.Fatal("invalid arguments reached GitLab")
	}
	if _, err := tools.listEvents(context.Background(), nil); err == nil || requests != 1 {
		t.Fatal("GitLab error was not propagated")
	}
}
