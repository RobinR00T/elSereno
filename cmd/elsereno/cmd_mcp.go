package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"local/elsereno/internal/core"
	"local/elsereno/internal/mcpserver"
	"local/elsereno/internal/review"
)

// newMCPCmd is the verb tree for the MCP server.
//
//	elsereno mcp serve --findings scan.ndjson
//	DATABASE_URL=... elsereno mcp serve
func newMCPCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Expose recorded findings to an AI assistant over MCP (read-only; proposals only)",
	}
	cmd.AddCommand(newMCPServeCmd())
	return cmd
}

func newMCPServeCmd() *cobra.Command {
	var findings string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the MCP server on stdio",
		Long: `Runs a Model Context Protocol server on stdin/stdout for an AI
assistant (Claude, Copilot, any MCP client). Seven tools: list_findings,
get_finding, explain_score, triage, standards_for, posture and
propose_finding_status.

Every tool reads what ElSereno already recorded. None contacts a device,
runs a scan or reaches the offensive build. propose_finding_status
writes a proposal (fixed, accepted, false_positive, open) that a person
accepts or rejects in the dashboard (elsereno serve); the assistant can
never close a finding, and the database refuses it too (migration 00023).

Text the server did not write (a vantage label from the file, another
assistant's reason) is returned under an "untrusted" key with flags when
it looks like an instruction, and the server tells the assistant to treat
it as data.

Sources:
  --findings <file>   an ndjson:v1 file from 'scan'; read-only, no proposals
  DATABASE_URL        the Postgres findings and review store

Example MCP client entry:

  {"command": "elsereno", "args": ["mcp", "serve", "--findings", "scan.ndjson"]}`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMCPServe(cmd, findings)
		},
	}
	cmd.Flags().StringVar(&findings, "findings", "", "ndjson:v1 file to serve read-only (instead of DATABASE_URL)")
	return cmd
}

func runMCPServe(cmd *cobra.Command, findings string) error {
	cfg := mcpserver.Config{Version: version}
	switch {
	case findings != "":
		f, err := os.Open(findings) // #nosec G304 -- operator-chosen input file
		if err != nil {
			return fail(core.ExitNoInput, err)
		}
		src, err := mcpserver.LoadNDJSON(f)
		_ = f.Close()
		if err != nil {
			return fail(core.ExitDataErr, err)
		}
		// stdout is the MCP channel: diagnostics go to stderr only.
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "elsereno mcp: serving %s read-only (%d lines rejected)\n", findings, src.Rejected)
		cfg.Source = src
	case os.Getenv("DATABASE_URL") != "":
		c, _, err := loadConfig()
		if err != nil {
			return fail(core.ExitConfig, err)
		}
		pool, err := openPool(cmd, c)
		if err != nil {
			return err
		}
		defer pool.Close()
		cfg.Source = mcpserver.PGSource{Q: pool}
		cfg.Reviews = review.PGStore{Q: pool}
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "elsereno mcp: serving Postgres findings; proposals go to the dashboard review queue")
	default:
		return fail(core.ExitUsage, errors.New("give --findings <file.ndjson> or set DATABASE_URL"))
	}
	srv, err := mcpserver.New(cfg)
	if err != nil {
		return fail(core.ExitSoftware, err)
	}
	if err := srv.Run(cmd.Context(), &mcp.StdioTransport{}); err != nil && !errors.Is(err, cmd.Context().Err()) {
		return fail(core.ExitIOErr, err)
	}
	return nil
}
