package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/server"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"gitlab-mcp/internal/audit"
	"gitlab-mcp/internal/config"
	"gitlab-mcp/internal/policy"
	"gitlab-mcp/internal/redact"
	"gitlab-mcp/internal/tools"
)

//go:embed VERSION
var versionFile string

var version = strings.TrimSpace(versionFile)

func main() {
	cfgPath := flag.String("config", "~/.config/gitlab-mcp/config.yaml", "path to config YAML")
	transport := flag.String("transport", "", "override config server.transport (stdio|http)")
	statsInterval := flag.Duration("stats-interval", time.Minute, "interval between request counter logs (0 disables logging)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("gitlab-mcp " + version)
		return
	}

	if *statsInterval < 0 {
		log.Fatal("stats-interval must be zero or positive")
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *transport != "" {
		cfg.Server.Transport = *transport
	}

	gl, err := newGitLabClient(cfg)
	if err != nil {
		log.Fatalf("gitlab client: %v", err)
	}

	// startup check: verify GitLab connectivity
	if err := checkGitLab(gl, cfg); err != nil {
		log.Fatalf("GitLab connectivity check failed: %v", err)
	}
	log.Println("GitLab connection OK")

	red, err := redact.New(cfg.Redaction)
	if err != nil {
		log.Fatalf("redaction config: %v", err)
	}

	au, err := audit.New(cfg.Audit.File)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	defer au.Close()

	pol := policy.New(cfg)

	t, err := tools.New(gl, pol, red, au, cfg)
	if err != nil {
		log.Fatalf("tools: %v", err)
	}

	var counters requestCounters
	hooks := &server.Hooks{}
	hooks.AddBeforeAny(counters.record)
	srv := server.NewMCPServer("gitlab-mcp", version,
		server.WithToolCapabilities(true), server.WithHooks(hooks), server.WithToolFilter(filterProfileTools))
	t.RegisterAll(srv)

	switch cfg.Server.Transport {
	case "stdio":
		log.Printf("gitlab-mcp %s starting on stdio", version)
		stop := counters.startLogging(*statsInterval)
		defer stop()
		if err := server.ServeStdio(srv); err != nil {
			log.Fatalf("serve stdio: %v", err)
		}
	case "http":
		if err := serveHTTP(srv, cfg.Server.Listen, &counters, *statsInterval); err != nil {
			log.Fatalf("serve http: %v", err)
		}
	default:
		log.Fatalf("unknown transport %q", cfg.Server.Transport)
	}
}

func serveHTTP(srv *server.MCPServer, listen string, counters *requestCounters, statsInterval time.Duration) error {
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() {
		return fmt.Errorf("server.listen must be a numeric loopback address with a port")
	}
	auth, err := promptHTTPPassword()
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Addr:              listen,
		Handler:           mcpHTTPHandler(srv, auth),
		ReadHeaderTimeout: 5 * time.Second,
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	log.Printf("gitlab-mcp %s listening on %s (streamable HTTP)", version, listener.Addr())
	stop := counters.startLogging(statsInterval)
	defer stop()
	return httpSrv.Serve(listener)
}

func mcpHTTPHandler(srv *server.MCPServer, auth *httpPassword) http.Handler {
	mcpHandler := server.NewStreamableHTTPServer(srv,
		server.WithStreamableHTTPLogger(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		}))),
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		ip, ipErr := netip.ParseAddr(host)
		if err != nil || ipErr != nil || !ip.IsLoopback() || r.Header.Get("Origin") != "" {
			http.Error(w, "MCP HTTP endpoint is for local clients", http.StatusForbidden)
			return
		}
		if !auth.allows(w, r) {
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			http.Error(w, "invalid MCP URL query", http.StatusBadRequest)
			return
		}
		if profiles, ok := query["profile"]; ok {
			if len(profiles) != 1 || toolProfiles[profiles[0]] == nil {
				http.Error(w, "profile must be one of mr-author, code-review, or ci-debug", http.StatusBadRequest)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), toolProfileKey{}, profiles[0]))
		}
		lrw := &loggingResponseWriter{ResponseWriter: w, status: http.StatusOK}
		mcpHandler.ServeHTTP(lrw, r)
		if lrw.status >= 400 {
			log.Printf("HTTP %d: %s /mcp (remote %s)", lrw.status, r.Method, r.RemoteAddr)
		}
	})
	return mux
}

func newGitLabClient(cfg *config.Config, options ...gitlab.ClientOptionFunc) (*gitlab.Client, error) {
	options = append(options, gitlab.WithBaseURL(cfg.GitLab.URL))
	basic, user, password, err := cfg.BasicAuth()
	if err != nil {
		return nil, fmt.Errorf("basic auth: %w", err)
	}
	if basic {
		return gitlab.NewBasicAuthClient(user, password, options...)
	}
	token, err := cfg.Token()
	if err != nil {
		return nil, fmt.Errorf("token: %w", err)
	}
	return gitlab.NewClient(token, options...)
}

// checkGitLab verifies the token works by fetching the current user.
func checkGitLab(gl *gitlab.Client, cfg *config.Config) error {
	user, _, err := gl.Users.CurrentUser()
	if err != nil {
		return fmt.Errorf("current user: %w", err)
	}
	log.Printf("  gitlab user: %s (%s)", user.Username, user.Name)
	return nil
}

type loggingResponseWriter struct {
	http.ResponseWriter
	status int
}

func (l *loggingResponseWriter) WriteHeader(code int) {
	l.status = code
	l.ResponseWriter.WriteHeader(code)
}

func (l *loggingResponseWriter) Unwrap() http.ResponseWriter {
	return l.ResponseWriter
}

func (l *loggingResponseWriter) Flush() {
	_ = http.NewResponseController(l.ResponseWriter).Flush()
}
