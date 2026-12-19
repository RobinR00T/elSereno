//go:build offensive

package main

import (
	"fmt"
	"strings"

	"local/elsereno/internal/core"
)

// requireScope refuses a large move with no --scope (exit 64). In the
// offensive build a credential use (creds-check http and reuse), an
// exploit, a Modbus write and a write-forwarding proxy are never run
// open-ended: the target is checked against a declared scope in code
// before any connection, and a target outside it is refused (77). The
// human gate (--confirm-authorized, or --accept-writes with the confirm
// token) stays on top of this.
func requireScope(scopePath, verb string) error {
	if strings.TrimSpace(scopePath) == "" {
		return fail(core.ExitUsage, fmt.Errorf(
			"%s needs --scope: credential use, exploits and writes run only against a declared scope", verb))
	}
	return nil
}

// scopedLargeMove is requireScope plus scopedLiteral.
func scopedLargeMove(scopePath, target, plugin, verb string) error {
	if err := requireScope(scopePath, verb); err != nil {
		return err
	}
	return scopedLiteral(scopePath, target, plugin)
}
