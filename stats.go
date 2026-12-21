package main

import (
	"context"
	"log"
	"sync/atomic"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
)

type requestCounters struct {
	toolCalls atomic.Uint64
	other     atomic.Uint64
}

func (c *requestCounters) record(_ context.Context, id any, method mcp.MCPMethod, _ any) {
	if id == nil {
		return
	}
	if method == mcp.MethodToolsCall {
		c.toolCalls.Add(1)
	} else {
		c.other.Add(1)
	}
}

func (c *requestCounters) startLogging(interval time.Duration) func() {
	if interval == 0 {
		return func() {}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		var previousRequests, previousTools uint64
		for {
			select {
			case <-ticker.C:
				tools := c.toolCalls.Load()
				requests := tools + c.other.Load()
				log.Printf("gitlab-mcp requests interval=%s requests=%d tool_calls=%d requests_total=%d tool_calls_total=%d",
					interval, requests-previousRequests, tools-previousTools, requests, tools)
				previousRequests, previousTools = requests, tools
			case <-stop:
				return
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}
