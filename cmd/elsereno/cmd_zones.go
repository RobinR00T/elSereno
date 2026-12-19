package main

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/spf13/cobra"

	"local/elsereno/internal/core"
	"local/elsereno/internal/zones"
)

const zonesLongHelp = `Groups NDJSON findings by OT zone and ranks, per zone, what to fix
first. You declare the zones in a YAML file: their CIDRs, how bad a
compromise of each would be (consequence, 1-5), the security level the
zone aims for (sl_target, 0-4, printed only), an optional tolerable risk,
and the conduits that join zones. ElSereno reads the likelihood (1-5)
from each finding's exposure score, in bands of 20.

Risk = likelihood x consequence, compared with the zone's tolerable risk
(the file's "tolerable", default 8, or the zone's own). For every finding
over it, the fix line says how far the likelihood has to drop, or that
the consequence alone exceeds tolerable and the answer is a compensating
control on the conduits. Findings in no zone are rated with consequence 5
until someone places them. It is a triage aid, not a risk assessment.

Zones file:

  version: 1
  tolerable: 8
  zones:
    - {name: dmz,    cidrs: [10.0.0.0/24], consequence: 2, sl_target: 2}
    - {name: cell-1, cidrs: [10.0.1.0/24], consequence: 5, sl_target: 3, tolerable: 5}
  conduits:
    - {name: dmz-cell-1, from: dmz, to: cell-1}

Example:

  elsereno scan --input list:targets.txt > findings.ndjson
  elsereno zones rate --zones ./zones.yaml --from-file findings.ndjson`

func newZonesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "zones",
		Short: "Rate findings by OT zone against a tolerable risk and rank the fixes",
		Long:  zonesLongHelp,
	}
	cmd.AddCommand(newZonesRateCmd())
	return cmd
}

func newZonesRateCmd() *cobra.Command {
	var zonesPath, path string
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "rate",
		Short: "Group NDJSON findings by zone and rank them by likelihood x consequence",
		Long:  zonesLongHelp,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if zonesPath == "" {
				return fail(core.ExitUsage, errors.New("--zones is required"))
			}
			cfg, err := zones.Load(zonesPath)
			if err != nil {
				return fail(core.ExitConfig, err)
			}
			r := os.Stdin
			if path != "" {
				// #nosec G304 -- caller-supplied path
				f, err := os.Open(path)
				if err != nil {
					return fail(core.ExitIOErr, err)
				}
				defer func() { _ = f.Close() }()
				r = f
			}
			raw, err := readAll(r)
			if err != nil {
				return fail(core.ExitIOErr, err)
			}
			findings, err := parseZoneFindings(raw)
			if err != nil {
				return fail(core.ExitDataErr, err)
			}
			reports := cfg.Rate(findings)
			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(reports)
			}
			return zones.WriteMarkdown(cmd.OutOrStdout(), reports)
		},
	}
	cmd.Flags().StringVar(&zonesPath, "zones", "", "zones YAML file (required)")
	cmd.Flags().StringVar(&path, "from-file", "", "read NDJSON findings from this file (default: stdin)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit the zone reports as JSON")
	return cmd
}

// parseZoneFindings reads the NDJSON v1 fields the zone rating needs.
func parseZoneFindings(raw []byte) ([]zones.Finding, error) {
	var out []zones.Finding
	for _, line := range splitLines(raw) {
		if len(line) == 0 {
			continue
		}
		var rec struct {
			Address  string `json:"address"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Severity string `json:"severity"`
			Score    int    `json:"score"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, err
		}
		out = append(out, zones.Finding{Address: rec.Address, Port: rec.Port, Protocol: rec.Protocol,
			Severity: rec.Severity, Score: rec.Score})
	}
	return out, nil
}
