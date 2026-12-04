package tools

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

type jobDetails struct {
	jobSummary
	Ref            string                  `json:"ref"`
	Pipeline       pipelineSummary         `json:"pipeline"`
	Duration       float64                 `json:"duration"`
	QueuedDuration float64                 `json:"queued_duration"`
	CreatedAt      *time.Time              `json:"created_at"`
	StartedAt      *time.Time              `json:"started_at"`
	FinishedAt     *time.Time              `json:"finished_at"`
	ArtifactsFile  gitlab.JobArtifactsFile `json:"artifacts_file"`
}

func jobDetail(project string, job *gitlab.Job) jobDetails {
	return jobDetails{
		jobSummary: jobSummary{ID: job.ID, Name: job.Name, Stage: job.Stage, Status: job.Status,
			WebURL: job.WebURL, Project: project, PipelineID: job.Pipeline.ID},
		Ref: job.Ref,
		Pipeline: pipelineSummary{ID: job.Pipeline.ID, ProjectID: job.Pipeline.ProjectID,
			Status: job.Pipeline.Status, Ref: job.Pipeline.Ref, SHA: job.Pipeline.Sha},
		Duration: job.Duration, QueuedDuration: job.QueuedDuration,
		CreatedAt: job.CreatedAt, StartedAt: job.StartedAt, FinishedAt: job.FinishedAt,
		ArtifactsFile: job.ArtifactsFile,
	}
}

func (t *Tools) listProjectJobs(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	opts, err := listJobsOptions(args)
	if err != nil {
		return "", err
	}
	// include_retried applies only to pipeline jobs, not project jobs.
	opts.IncludeRetried = nil
	if opts.Page == 0 {
		opts.Page = 1
	}
	jobs, resp, err := t.gl.Jobs.ListProjectJobs(p, opts, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	out := []jobDetails{}
	name, search, ref := getString(args, "name"), strings.ToLower(getString(args, "search")), getString(args, "ref")
	for _, job := range jobs {
		if name != "" && job.Name != name || search != "" && !strings.Contains(strings.ToLower(job.Name), search) || ref != "" && job.Ref != ref {
			continue
		}
		out = append(out, jobDetail(p, job))
	}
	next := int64(0)
	if resp != nil {
		next = resp.NextPage
	}
	return toJSON(map[string]any{"jobs": out, "page": opts.Page, "next_page": next, "scanned_jobs": len(jobs)}), nil
}

func positiveJobID(args map[string]any) (int64, error) {
	id := getInt(args, "job_id")
	if id <= 0 {
		return 0, errors.New("job_id must be a positive integer")
	}
	if v, ok := args["job_id"].(float64); ok && v != float64(id) {
		return 0, errors.New("job_id must be a positive integer")
	}
	return id, nil
}

func (t *Tools) cancelJob(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	id, err := positiveJobID(args)
	if err != nil {
		return "", err
	}
	job, _, err := t.gl.Jobs.CancelJob(p, id, gitlab.WithContext(ctx))
	if err != nil {
		return "", err
	}
	return jobJSON(p, job), nil
}

// artifactChunk streams the whole response while retaining only the requested
// byte range, without buffering the full archive in memory.
type artifactChunk struct {
	offset, limit, total, max int64
	data                      []byte
	cancel                    context.CancelFunc
}

func (w *artifactChunk) Write(p []byte) (int, error) {
	n := int64(len(p))
	if n > w.max-w.total {
		w.cancel()
		return 0, fmt.Errorf("artifact download exceeds %d bytes", w.max)
	}
	start := max(w.offset-w.total, 0)
	end := min(w.offset+w.limit-w.total, n)
	if start < end {
		w.data = append(w.data, p[start:end]...)
	}
	w.total += n
	return len(p), nil
}

func (t *Tools) downloadJobArtifacts(ctx context.Context, args map[string]any) (string, error) {
	p := normalizeProject(t.cfg.GitLab.URL, getString(args, "project"))
	id, err := positiveJobID(args)
	if err != nil {
		return "", err
	}
	offset := getInt(args, "offset")
	if offset < 0 || offset > maxArtifactBytes {
		return "", fmt.Errorf("offset must be between 0 and %d", maxArtifactBytes)
	}
	limit := getInt(args, "limit")
	if limit <= 0 || limit > maxLogBytes {
		limit = maxLogBytes
	}
	endpoint := fmt.Sprintf("projects/%s/jobs/%d/artifacts", url.PathEscape(p), id)
	filename := "artifacts.zip"
	artifactPath := getString(args, "artifact_path")
	if _, supplied := args["artifact_path"]; supplied {
		if artifactPath == "" || strings.ContainsAny(artifactPath, "\\\x00") {
			return "", errors.New("artifact_path must be a relative file path")
		}
		for _, segment := range strings.Split(artifactPath, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return "", errors.New("artifact_path must not contain empty, '.' or '..' segments")
			}
			endpoint += "/" + url.PathEscape(segment)
		}
		filename = path.Base(artifactPath)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := t.gl.NewRequest(http.MethodGet, endpoint, nil, []gitlab.RequestOptionFunc{gitlab.WithContext(ctx)})
	if err != nil {
		return "", err
	}
	chunk := &artifactChunk{offset: offset, limit: limit, max: maxArtifactBytes, cancel: cancel}
	resp, err := t.gl.Do(req, chunk)
	if err != nil {
		return "", err
	}
	if offset > chunk.total {
		return "", errors.New("offset exceeds artifact size")
	}
	result := map[string]any{
		"job_id": id, "filename": filename, "encoding": "base64", "data_base64": base64.StdEncoding.EncodeToString(chunk.data),
		"offset": offset, "returned_bytes": len(chunk.data), "total_bytes": chunk.total,
	}
	if resp != nil {
		result["content_type"] = resp.Header.Get("Content-Type")
	}
	if next := offset + int64(len(chunk.data)); next < chunk.total {
		result["next_offset"] = next
	}
	return toJSON(result), nil
}
