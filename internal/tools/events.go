package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"gitlab-mcp/internal/policy"
)

func eventToolOptions(project bool) []mcp.ToolOption {
	opts := []mcp.ToolOption{
		mcp.WithNumber("page", mcp.Description("Page number (default 1)")),
		mcp.WithNumber("limit", mcp.Description("Events scanned per page (default 20, maximum 100)")),
		mcp.WithString("action", mcp.Description("GitLab action filter, e.g. pushed, created, commented")),
		mcp.WithString("target_type", mcp.Description("GitLab target type, e.g. issue, merge_request, note, project")),
		mcp.WithString("after", mcp.Description("Events after this date, YYYY-MM-DD")),
		mcp.WithString("before", mcp.Description("Events before this date, YYYY-MM-DD")),
		mcp.WithString("sort", mcp.Enum("asc", "desc"), mcp.Description("Creation date order (default desc)")),
	}
	if project {
		return append(opts, mcp.WithString("project", mcp.Required()))
	}
	return append(opts, mcp.WithString("scope", mcp.Enum("all"), mcp.Description("Set all to include all activity across the user's projects")))
}

func eventOptions(args map[string]any) (*gitlab.ListContributionEventsOptions, error) {
	page := getInt(args, "page")
	if _, supplied := args["page"]; supplied {
		if page <= 0 {
			return nil, fmt.Errorf("page must be a positive integer")
		}
		if v, ok := args["page"].(float64); ok && v != float64(page) {
			return nil, fmt.Errorf("page must be a positive integer")
		}
	} else {
		page = 1
	}
	opts := &gitlab.ListContributionEventsOptions{
		ListOptions: gitlab.ListOptions{Page: page, PerPage: limitArg(args)},
		Sort:        ptr("desc"),
	}
	for _, key := range []string{"action", "target_type", "after", "before", "sort", "scope"} {
		value, supplied := args[key]
		if !supplied {
			continue
		}
		s, ok := value.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("%s must be a non-empty string", key)
		}
		switch key {
		case "action":
			opts.Action = ptr(gitlab.EventTypeValue(s))
		case "target_type":
			opts.TargetType = ptr(gitlab.EventTargetTypeValue(s))
		case "sort":
			if s != "asc" && s != "desc" {
				return nil, fmt.Errorf("sort must be asc or desc")
			}
			opts.Sort = ptr(s)
		case "scope":
			if s != "all" {
				return nil, fmt.Errorf("scope must be all")
			}
			opts.Scope = ptr(s)
		case "after", "before":
			d, err := time.Parse(time.DateOnly, s)
			if err != nil {
				return nil, fmt.Errorf("%s must be a date in YYYY-MM-DD format", key)
			}
			if key == "after" {
				opts.After = ptr(gitlab.ISOTime(d))
			} else {
				opts.Before = ptr(gitlab.ISOTime(d))
			}
		}
	}
	if opts.After != nil && opts.Before != nil && !time.Time(*opts.After).Before(time.Time(*opts.Before)) {
		return nil, fmt.Errorf("after must be earlier than before")
	}
	return opts, nil
}

func (t *Tools) listEvents(ctx context.Context, args map[string]any) (string, error) {
	return t.activityEvents(ctx, args, "")
}

func (t *Tools) listProjectEvents(ctx context.Context, args map[string]any) (string, error) {
	project, err := t.authorize(policy.ListProjectEvents, true, args)
	if err != nil {
		return "", err
	}
	return t.activityEvents(ctx, args, project)
}

func (t *Tools) activityEvents(ctx context.Context, args map[string]any, project string) (string, error) {
	opts, err := eventOptions(args)
	if err != nil {
		return "", err
	}
	endpoint := "events"
	if project != "" {
		if opts.Scope != nil {
			return "", fmt.Errorf("scope is only supported by list_events")
		}
		endpoint = "projects/" + url.PathEscape(project) + "/events"
	}
	req, err := t.gl.NewRequest(http.MethodGet, endpoint, opts, []gitlab.RequestOptionFunc{gitlab.WithContext(ctx)})
	if err != nil {
		return "", err
	}
	// Preserve event-specific fields (including nullable push data and notes)
	// that differ between the SDK's project and contribution event models.
	var events []json.RawMessage
	resp, err := t.gl.Do(req, &events)
	if err != nil {
		return "", err
	}
	out := []json.RawMessage{}
	allowed := map[int64]bool{}
	for _, event := range events {
		if project == "" {
			var identity struct {
				ProjectID int64 `json:"project_id"`
			}
			if err := json.Unmarshal(event, &identity); err != nil {
				return "", fmt.Errorf("decode event project: %w", err)
			}
			if identity.ProjectID <= 0 {
				continue
			}
			permitted, checked := allowed[identity.ProjectID]
			if !checked {
				p, response, err := t.gl.Projects.GetProject(identity.ProjectID, nil, gitlab.WithContext(ctx))
				if err != nil {
					// Deleted or inaccessible projects cannot pass policy checks.
					if response == nil || (response.StatusCode != http.StatusNotFound && response.StatusCode != http.StatusForbidden) {
						return "", fmt.Errorf("resolve event project for policy check: %w", err)
					}
				} else if p != nil && p.PathWithNamespace != "" {
					permitted = t.pol.Allowed(policy.ListEvents, p.PathWithNamespace)
				}
				allowed[identity.ProjectID] = permitted
			}
			if !permitted {
				continue
			}
		}
		out = append(out, event)
	}
	var next int64
	if resp != nil {
		next = resp.NextPage
	}
	return toJSON(map[string]any{"events": out, "page": opts.Page, "next_page": next, "scanned_events": len(events)}), nil
}
