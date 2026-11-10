//go:build !mini

package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"local/elsereno/internal/core"
	"local/elsereno/internal/scanner"
)

// tuiPaceHelp closes the tui long help.
var tuiPaceHelp = `An --input scan runs at the pace scan would: the config caps,
--profile, --inter-probe-delay and --max-conns-per-host. Those
flags are refused without --input.

` + profilesHelp()

// resolveTUIPacing resolves the pace of a `tui --input` scan with the
// resolver scan uses (config caps, --profile, --inter-probe-delay,
// --max-conns-per-host). The pacing flags only mean something with
// --input; given without it they are refused rather than ignored.
func resolveTUIPacing(cmd *cobra.Command, a *pickFeedArgs) error {
	if a.inputKind == "" {
		for _, f := range []string{"profile", "inter-probe-delay", "max-conns-per-host"} {
			if cmd.Flags().Changed(f) {
				return fail(core.ExitUsage, fmt.Errorf("tui: --%s paces an --input scan; it has no effect without --input", f))
			}
		}
		return nil
	}
	cfg, _, err := loadConfig()
	if err != nil {
		return fail(core.ExitConfig, err)
	}
	a.pace, err = resolvePacing(cmd, a.pacingFlags, cfg.Scanner, pacingOverrides{})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(os.Stderr, "elsereno tui: %s\n", a.pace)
	return nil
}

// tuiScanOptions turns the resolved pace into the scanner options of
// the interactive feed. A zero pace (pickFeed called without the
// command, as tests do) is the default profile with no config caps.
// Before 2026-11-10 the feed ran with empty options: 100 in flight, 1
// per host, no retries, whatever the config or a profile said.
func tuiScanOptions(p pacing) scanner.Options {
	e := p.effective()
	if p.profile == "" {
		var err error
		if e, err = scanner.ResolvePace(scanner.PaceRequest{}, scanner.PaceDefaults{}); err != nil {
			return scanner.Options{}
		}
	}
	return e.Options(e.NewPacer(), e.NewLimiter(), 0)
}
