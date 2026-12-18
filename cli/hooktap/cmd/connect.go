package cmd

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hooktap/hooktap/cli/hooktap/internal/client"
	"github.com/hooktap/hooktap/cli/hooktap/internal/config"
	"github.com/hooktap/hooktap/cli/hooktap/internal/forwarder"
)

var (
	flagEndpointSlug string
	flagForwardTO    time.Duration
	flagMaxBodyBytes int64
)

var connectCmd = &cobra.Command{
	Use:   "connect <port|url>",
	Short: "Tunnel live webhooks from a HookTap endpoint to a local server",
	Example: `  hooktap connect 3000 --endpoint my-stripe
  hooktap connect http://localhost:4000/webhooks --endpoint my-stripe
  hooktap connect 3000`,
	Args: cobra.ExactArgs(1),
	RunE: runConnect,
}

func init() {
	connectCmd.Flags().StringVarP(&flagEndpointSlug, "endpoint", "e", "", "Endpoint slug to tunnel (auto-selected if you have exactly one endpoint)")
	connectCmd.Flags().DurationVar(&flagForwardTO, "timeout", forwarder.DefaultTimeout, "Local target HTTP request timeout")
	connectCmd.Flags().Int64Var(&flagMaxBodyBytes, "max-body-bytes", forwarder.DefaultMaxBodyBytes, "Maximum local response body size in bytes")
	rootCmd.AddCommand(connectCmd)
}

func runConnect(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	errOut := cmd.ErrOrStderr()

	targetURL, err := forwarder.ParseTarget(args[0])
	if err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		if errors.Is(err, config.ErrNotLoggedIn) {
			return errors.New("not logged in — run 'hooktap login' first")
		}
		return err
	}

	serverURL := resolveServerURL(cfg.ServerURL)
	rest := client.NewRESTClient(serverURL, cfg.Token)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	slug := strings.TrimSpace(flagEndpointSlug)
	ingressURL := fmt.Sprintf("%s/in/%s", serverURL, slug)

	if slug == "" {
		endpoints, err := rest.ListEndpoints(ctx)
		if err != nil {
			if errors.Is(err, client.ErrUnauthorized) {
				return errors.New("CLI token is invalid or revoked — run 'hooktap login'")
			}
			return fmt.Errorf("fetch endpoints: %w", err)
		}
		switch len(endpoints) {
		case 0:
			fmt.Fprintln(out, "No endpoints found. Create an endpoint in the HookTap dashboard, then run:")
			fmt.Fprintf(out, "  hooktap connect %s --endpoint <slug>\n", args[0])
			return nil
		case 1:
			slug = endpoints[0].Slug
			ingressURL = endpoints[0].IngressURL
			fmt.Fprintf(out, "Auto-selected endpoint: %s\n", slug)
		default:
			fmt.Fprintln(out, "Multiple endpoints found. Specify one with --endpoint <slug>:")
			for _, ep := range endpoints {
				state := "OFFLINE"
				if ep.TunnelOnline {
					state = "ONLINE"
				}
				fmt.Fprintf(out, "  %-24s (%s)  [%s]\n", ep.Slug, ep.Name, state)
			}
			fmt.Fprintf(out, "\nExample: hooktap connect %s --endpoint %s\n", args[0], endpoints[0].Slug)
			return nil
		}
	} else {
		// Best-effort lookup to show canonical ingress URL if available.
		if eps, err := rest.ListEndpoints(ctx); err == nil {
			for _, ep := range eps {
				if ep.Slug == slug {
					ingressURL = ep.IngressURL
					break
				}
			}
		}
	}

	fwd := forwarder.New(targetURL, flagForwardTO, flagMaxBodyBytes)
	defer fwd.Close()

	useColor := supportsColor(os.Stdout)
	var logMu sync.Mutex

	fmt.Fprintf(out, "HookTap tunnel starting\n")
	fmt.Fprintf(out, "  Ingress: %s\n", ingressURL)
	fmt.Fprintf(out, "  Forward: %s\n", fwd.TargetURL())
	fmt.Fprintf(out, "  Workers: %d\n\n", client.MaxConcurrentForwards)

	tc := client.NewTunnelClient(client.TunnelOptions{
		ServerURL:    serverURL,
		Token:        cfg.Token,
		EndpointSlug: slug,
		Workers:      client.MaxConcurrentForwards,
		MaxBodyBytes: flagMaxBodyBytes,
		ForwardFunc: func(workCtx context.Context, req client.RequestFrame) client.ResponseFrame {
			var rawBody []byte
			if req.BodyB64 != "" {
				decoded, decErr := base64.StdEncoding.DecodeString(req.BodyB64)
				if decErr != nil {
					return client.ResponseFrame{
						Type:      client.FrameTypeHTTPResponse,
						RequestID: req.RequestID,
						Error:     "invalid base64 request body from server",
					}
				}
				rawBody = decoded
			}

			res := fwd.Forward(workCtx, forwarder.Request{
				Method:      req.Method,
				Subpath:     req.Subpath,
				QueryString: req.QueryString,
				Headers:     req.Headers,
				RawBody:     rawBody,
			})

			return client.ResponseFrame{
				Type:       client.FrameTypeHTTPResponse,
				RequestID:  req.RequestID,
				StatusCode: res.StatusCode,
				Headers:    res.Headers,
				BodyB64:    base64.StdEncoding.EncodeToString(res.RawBody),
				DurationMS: res.DurationMS,
				Error:      res.Error,
			}
		},
		OnConnected: func() {
			logMu.Lock()
			defer logMu.Unlock()
			fmt.Fprintf(out, "%s Tunnel connected (%s -> %s)\n", colorize(useColor, ansiGreen, "ONLINE"), slug, fwd.TargetURL())
		},
		OnDisconnected: func(discErr error, retryIn time.Duration) {
			logMu.Lock()
			defer logMu.Unlock()
			fmt.Fprintf(errOut, "%s Tunnel disconnected (%v) — reconnecting in %s...\n", colorize(useColor, ansiYellow, "RETRY "), discErr, retryIn.Round(100*time.Millisecond))
		},
		OnForward: func(req client.RequestFrame, resp client.ResponseFrame) {
			logMu.Lock()
			defer logMu.Unlock()
			ts := time.Now().Format("15:04:05")
			path := req.Subpath
			if path == "" {
				path = "/"
			}
			if req.QueryString != "" {
				path += "?" + req.QueryString
			}
			if resp.Error != "" {
				fmt.Fprintf(out, "%s  %-6s  %-28s  ->  %s  (%dms)\n",
					ts, sanitizeTerminal(req.Method), sanitizeTerminal(path), colorize(useColor, ansiRed, "ERR: "+sanitizeTerminal(resp.Error)), resp.DurationMS)
				return
			}
			statusLabel := fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
			fmt.Fprintf(out, "%s  %-6s  %-28s  ->  %s  (%dms)\n",
				ts, sanitizeTerminal(req.Method), sanitizeTerminal(path), colorize(useColor, statusColor(resp.StatusCode), statusLabel), resp.DurationMS)
		},
	})

	if err := tc.Run(ctx); err != nil {
		return err
	}

	fmt.Fprintln(out, "\nTunnel closed cleanly.")
	return nil
}

const (
	ansiReset  = "\033[0m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
)

func supportsColor(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func statusColor(code int) string {
	switch {
	case code >= 200 && code < 300:
		return ansiGreen
	case code >= 300 && code < 400:
		return ansiCyan
	case code >= 400 && code < 500:
		return ansiYellow
	default:
		return ansiRed
	}
}

func colorize(enabled bool, code, s string) string {
	if !enabled {
		return s
	}
	return code + s + ansiReset
}

// sanitizeTerminal replaces C0/DEL/C1 control characters (including ESC \x1b and CSI \x9b)
// so untrusted webhook paths, methods, or errors cannot inject ANSI/OSC terminal escapes.
func sanitizeTerminal(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			fmt.Fprintf(&b, "\\x%02x", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
