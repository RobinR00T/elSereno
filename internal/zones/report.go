package zones

import (
	"fmt"
	"io"
	"strings"

	"local/elsereno/internal/render"
)

// WriteMarkdown renders the zone reports: per zone its consequence,
// target security level, tolerable risk and conduits, then the ranked
// fix list. Device-derived text (protocol names come from plugins, the
// address from the input) goes through render.SafeBytes.
func WriteMarkdown(w io.Writer, reports []ZoneReport) error {
	var b strings.Builder
	b.WriteString("# Risk by zone\n\nRisk = likelihood (1-5, from the exposure score) x consequence (1-5, from the zones file), " +
		"compared with each zone's tolerable risk. A triage aid, not a risk assessment.\n")
	for _, z := range reports {
		_, _ = fmt.Fprintf(&b, "\n## Zone %s\n\nConsequence %d, SL-T %d, tolerable %d. %d of %d findings over tolerable.\n",
			safe(z.Name), z.Consequence, z.SLTarget, z.Tolerable, z.Over, len(z.Items))
		if z.Name == Unzoned {
			b.WriteString("These addresses fall in no declared zone; they are rated with the worst consequence until someone places them.\n")
		}
		if len(z.Conduits) > 0 {
			b.WriteString("Conduits: " + safe(strings.Join(z.Conduits, ", ")) + ".\n")
		}
		if len(z.Items) == 0 {
			b.WriteString("\nNo findings.\n")
			continue
		}
		b.WriteString("\n| # | Risk | L | Endpoint | Protocol | Score | Fix |\n|---:|---:|---:|---|---|---:|---|\n")
		for i, it := range z.Items {
			_, _ = fmt.Fprintf(&b, "| %d | %d | %d | %s | %s | %d | %s |\n", i+1, it.Risk, it.Likelihood,
				safe(endpoint(it.Address, it.Port)), safe(it.Protocol), it.Score, it.Fix())
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func endpoint(addr string, port int) string {
	if strings.Contains(addr, ":") {
		return fmt.Sprintf("[%s]:%d", addr, port)
	}
	return fmt.Sprintf("%s:%d", addr, port)
}

// safe neutralises control bytes and the characters that would break a
// Markdown table row.
func safe(s string) string {
	s = render.SafeBytes([]byte(s))
	return strings.NewReplacer("|", "\\|", "<", "&lt;", ">", "&gt;", "`", "\\`").Replace(s)
}
