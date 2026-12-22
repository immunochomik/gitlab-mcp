package main

import (
	"context"
	"slices"

	"github.com/mark3labs/mcp-go/mcp"

	"gitlab-mcp/internal/policy"
)

type toolProfileKey struct{}

var toolProfiles = map[string][]string{
	"mr-author": {
		policy.ListProjects, policy.GetProject, policy.GetFile, policy.ListTree, policy.ListBranches,
		policy.SearchMRs, policy.GetMR, policy.GetMRChanges,
		policy.CreateBranch, policy.CommitFiles, policy.CreateMR, policy.UpdateMR,
	},
	"code-review": {
		policy.ListProjects, policy.GetProject, policy.GetFile, policy.ListTree,
		policy.SearchMRs, policy.GetMR, policy.GetMRChanges,
		policy.ListMRNotes, policy.ListMRDiscussions, policy.CreateMRNote, policy.CreateMRDiffNote, policy.ReplyToMRDiscussion,
		policy.ListPipelines, policy.GetPipeline, policy.ListPipelineJobs,
	},
	"ci-debug": {
		policy.ListProjects, policy.GetProject, policy.GetFile, policy.ListTree,
		policy.SearchMRs, policy.GetMR,
		policy.ListPipelines, policy.GetPipeline, policy.ListPipelineJobs, policy.ListProjectJobs,
		policy.GetJob, policy.GetJobLog, policy.GetTrivyReport, policy.DownloadJobArtifacts,
		policy.CreatePipeline, policy.PlayJob, policy.RetryJob, policy.CancelJob,
	},
}

func filterProfileTools(ctx context.Context, catalog []mcp.Tool) []mcp.Tool {
	profile, ok := ctx.Value(toolProfileKey{}).(string)
	if !ok {
		return catalog
	}
	allowed := toolProfiles[profile]
	tools := make([]mcp.Tool, 0, len(allowed))
	for _, tool := range catalog {
		if slices.Contains(allowed, tool.Name) {
			tools = append(tools, tool)
		}
	}
	return tools
}
