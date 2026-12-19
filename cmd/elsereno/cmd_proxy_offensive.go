//go:build offensive

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"local/elsereno/internal/core"
	iaxwire "local/elsereno/internal/protocols/iax2/wire"
	mbwire "local/elsereno/internal/protocols/modbus/wire"
	s7wire "local/elsereno/internal/protocols/s7/wire"
	"local/elsereno/internal/proxy"
	"local/elsereno/offensive/confirm"
	"local/elsereno/offensive/replay"
	bacwrite "local/elsereno/offensive/write/bacnet"
	cswrite "local/elsereno/offensive/write/codesys"
	cwmpwrite "local/elsereno/offensive/write/cwmp"
	dnpwrite "local/elsereno/offensive/write/dnp3"
	enipwrite "local/elsereno/offensive/write/enip"
	finswrite "local/elsereno/offensive/write/finsudp"
	gewrite "local/elsereno/offensive/write/gesrtp"
	iaxwrite "local/elsereno/offensive/write/iax2"
	mmswrite "local/elsereno/offensive/write/mms"
	modwrite "local/elsereno/offensive/write/modbus"
	opwrite "local/elsereno/offensive/write/opcua"
	uahttpswrite "local/elsereno/offensive/write/opcuahttps"
	pbxwrite "local/elsereno/offensive/write/pbxhttp"
	pcworxwrite "local/elsereno/offensive/write/pcworx"
	rlwrite "local/elsereno/offensive/write/redlion"
	s7write "local/elsereno/offensive/write/s7"
	sipwrite "local/elsereno/offensive/write/sip"
	slmpwrite "local/elsereno/offensive/write/slmp"
)

// newProxyListenCmd runs a gated proxy against a supported
// protocol. The command sits under `elsereno proxy listen` and
// requires both the offensive build tag AND the ADR-039 triple-
// confirm fences for the operator to get past the handler's
// Authorise().
func newProxyListenCmd() *cobra.Command {
	var opts proxyListenOpts
	cmd := &cobra.Command{
		Use:   "listen",
		Short: "Run a protocol-aware gated proxy (offensive build)",
		Long: `Binds to --listen and forwards to --target with a
protocol-aware gate. Supported plugins (--plugin):

  sip      method allowlist     (--method INVITE [--method REGISTER...])
  iax2     subclass allowlist   (--subclass NEW [--subclass REGREQ...])
  pbxhttp  (method, path) list  (--allow POST:/path [...])
  modbus   function-code list   (--function 6 [--function 16 ...])
  opcua    service-TypeID list  (--service 673 [--service 704 ...])
  bacnet   service-choice list  (--service-choice 15 [--service-choice 20 ...])
  finsudp  FINS command list    (--fins-command 0x01:0x02 [...])   UDP/9600
  slmp     SLMP command list    (--slmp-command 0x1401 [...])      TCP/5007
  opcuahttps same allowlist as opcua (--service 673 [--node-id ...]) TCP/4843
  cwmp     SOAP RPC list        (--rpc SetParameterValues [--param-prefix ...])
  pcworx   session intent       (--intent "<free text>" [...])     TCP/1962
  mms      session intent       (--intent "<free text>" [...])     TCP/102
  enip     CIP command list     (--cip-command 0x0070 [--cip-attr class=N;instance=N;attr=N])
  s7       S7 function codes    (--s7-fc 0x05 [...])                TCP/102
  gesrtp   SRTP service codes   (--gesrtp-service 0x07 [...])       TCP/18245
  codesys  L7 SERVICE:CMD list  (--codesys-command 0x02:0x10 [...]) TCP/1217
  redlion  Crimson v3 opcodes   (--redlion-type 0x1300 [...])       TCP/789
  dnp3     app-layer FC list    (--dnp3-app-fc 0x05 [--dnp3-control/-analog/-link ...]) TCP/20000

Triple-confirm fences are required (the handler's Authorise()
rejects otherwise):

  --accept-writes
  --confirm-target  (must equal --target byte-for-byte)
  --confirm-token   (derived via ` + "`elsereno write <plugin> dry-run --vault-passphrase-file ...`" + `)
  --vault-passphrase-file <0600 path>  (for audit + key derivation)

The proxy runs until SIGINT / SIGTERM (clean shutdown, exit 0)
or SIGHUP (reload-style exit 75 / EX_TEMPFAIL). The SIGHUP path
is for operators wrapping the proxy in a supervisor (systemd
` + "`Restart=always`" + `, runit, s6, etc.): edit the allow-file, mint
a fresh confirm-token, then ` + "`kill -HUP`" + `: the supervisor
restarts the proxy and the new instance picks up the updated
config.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runProxyListen(cmd, opts)
		},
	}
	registerProxyListenFlags(cmd, &opts)
	return cmd
}

// registerProxyListenFlags registers every CLI flag onto cmd.
// Extracted from newProxyListenCmd so the parent function stays
// under funlen as we keep adding per-service dimensions.
func registerProxyListenFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().StringVar(&opts.plugin, "plugin", "", "protocol plugin: sip|iax2|pbxhttp|modbus|opcua|opcuahttps|bacnet|cwmp|pcworx|mms|enip|s7|finsudp|slmp|gesrtp|codesys|redlion|dnp3")
	cmd.Flags().StringVar(&opts.target, "target", "", "upstream host:port")
	cmd.Flags().StringVar(&opts.listen, "listen", "", "local bind address (e.g. 127.0.0.1:25060)")
	registerProxyListenSIPFlags(cmd, opts)
	registerProxyListenIAX2PBXFlags(cmd, opts)
	registerProxyListenModbusFlags(cmd, opts)
	registerProxyListenOPCUAFlags(cmd, opts)
	registerProxyListenBACnetFlags(cmd, opts)
	registerProxyListenCWMPFlags(cmd, opts)
	registerProxyListenLegacyICSFlags(cmd, opts)
	registerProxyListenSessionFlags(cmd, opts)
	addPassphraseFileFlag(cmd, &opts.ppFile)
	addScopeFlag(cmd, &opts.scopePath)
}

// prepareProxyListenOpts loads the allow-file, validates and
// canonicalises the flags, and checks --target against --scope.
func prepareProxyListenOpts(opts *proxyListenOpts) error {
	if opts.allowFile != "" {
		if err := loadAllowFile(opts.allowFile, opts); err != nil {
			return fail(core.ExitUsage, err)
		}
	}
	if err := resolveAndValidateProxyOpts(opts); err != nil {
		return fail(core.ExitUsage, err)
	}
	// Canonicalise the IP-literal forms in target / listen /
	// confirmTarget so an operator who wrote
	// `[0:0:0:0:0:0:0:1]:7547` in dry-run + `[::1]:7547` in
	// proxy listen sees both normalise to the same value (token
	// matches, byte-for-byte compare succeeds). v1.14 chunk 2.
	opts.target = canonicaliseTarget(opts.target)
	opts.listen = canonicaliseTarget(opts.listen)
	opts.confirmTarget = canonicaliseTarget(opts.confirmTarget)
	// Every connection goes to --target, so it is the one checked
	// (PITF-095).
	return scopedLargeMove(opts.scopePath, opts.target, opts.plugin, "proxy listen")
}

// registerProxyListenLegacyICSFlags adds the v1.35+ flags for
// the four legacy-ICS plugins (pcworx + mms + enip + s7) that
// joined `proxy listen` in v1.35.
func registerProxyListenLegacyICSFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().StringSliceVar(&opts.intents, "intent", nil,
		"pcworx + mms (session-level): operator-supplied free-text "+
			"description tagging the authorised session (repeatable). "+
			"Each entry rolls into the SHA-256 of the session mutation, "+
			"so a fresh dry-run is needed when the list changes. v1.35+.")
	cmd.Flags().UintSliceVar(&opts.cipCommands, "cip-command", nil,
		"enip: CIP encapsulation commands to allow (uint16; e.g. 0x0070 "+
			"SendUnitData, 0x006F SendRRData). Wire-aware allowlist; the "+
			"recorder captures every chunk that crosses the gate. v1.35+.")
	cmd.Flags().StringSliceVar(&opts.cipAttrs, "cip-attr", nil,
		"enip: tighten the gate to specific CIP objects. Format "+
			"class=N;instance=N;attr=N (numbers decimal or 0x..). class is "+
			"required; with attr it matches exact, with instance only the "+
			"whole instance, with class only every instance. Repeatable. "+
			"Applies to SendRRData/SendUnitData MR requests; without it the "+
			"gate is command-level only (a SendRRData allow admits any "+
			"CIP service, including Reset).")
	cmd.Flags().UintSliceVar(&opts.s7Functions, "s7-fc", nil,
		"s7: S7 function codes to allow (uint8; e.g. 0x05 WriteVar). "+
			"Wire-aware allowlist parsed from TPKT/COTP. v1.35+.")
	cmd.Flags().StringSliceVar(&opts.finsCommands, "fins-command", nil,
		"finsudp: FINS commands to allow as MRC:SRC byte pairs "+
			"(decimal or 0x..; e.g. 0x01:0x02 Memory Area Write, "+
			"0x04:0x01 RUN). Reads always pass; a mutating command is "+
			"admitted only when listed. Repeatable.")
	cmd.Flags().StringSliceVar(&opts.finsAreas, "fins-area", nil,
		"finsudp: optionally narrow an allowed Memory Area Write to "+
			"specific memory area codes (byte, decimal or 0x..; e.g. "+
			"0x82 DM, 0xB0 CIO). Empty = any area. Repeatable.")
	cmd.Flags().StringSliceVar(&opts.slmpCommands, "slmp-command", nil,
		"slmp: SLMP command codes to allow (uint16, decimal or 0x..; "+
			"e.g. 0x1401 Device Write Batch, 0x1002 Remote Stop). Reads "+
			"always pass; a mutating command is admitted only when "+
			"listed. Repeatable.")
	cmd.Flags().StringSliceVar(&opts.slmpDevices, "slmp-device", nil,
		"slmp: optionally narrow an allowed Device Write Batch "+
			"(subcommand 0x0000) to specific device codes (byte, decimal "+
			"or 0x..; e.g. 0xA8 D, 0x90 M). Empty = any device. Repeatable.")
	cmd.Flags().StringSliceVar(&opts.gesrtpServices, "gesrtp-service", nil,
		"gesrtp: SRTP service-request codes to allow (byte, decimal or "+
			"0x..; e.g. 0x07 WRITE_SYS_MEM, 0x23 SET_PLC_RUN, 0x40 "+
			"PROG_LOAD). Reads always pass; a mutating service is admitted "+
			"only when listed. Repeatable.")
	cmd.Flags().StringSliceVar(&opts.codesysCommands, "codesys-command", nil,
		"codesys: L7 commands to allow as SERVICE:CMD byte pairs (decimal "+
			"or 0x..; e.g. 0x02:0x10 CmpApp/Start, 0x02:0x11 CmpApp/Stop). "+
			"Reads (handshake, status, variable reads) always pass; a "+
			"mutating command is admitted only when its (service, cmd) is "+
			"listed. The gate scans the reassembled stream for every L7 "+
			"service header (magic 0x55cd/0x7557) and refuses the session "+
			"on any unlisted write/unknown. Repeatable.")
	cmd.Flags().StringSliceVar(&opts.redlionTypes, "redlion-type", nil,
		"redlion: Crimson v3 Type opcodes to allow (uint16, decimal or "+
			"0x..; e.g. 0x1500 config/firmware chunk, 0x1300 value write, "+
			"0x0300 register push). Read opcodes (0x1b00 mem-read, 0x1700 "+
			"poll) always pass; every other opcode - including handshake / "+
			"no-payload opcodes whose read/write semantics the public "+
			"dissector does not establish - is refused unless listed here. "+
			"Repeatable.")
	addDNP3AllowlistFlags(cmd.Flags(), &opts.dnp3AppFCs, &opts.dnp3Links, &opts.dnp3Controls, &opts.dnp3Analogs, &opts.dnp3Primaries)
}

// registerProxyListenSIPFlags adds the sip-specific flags.
func registerProxyListenSIPFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().StringSliceVar(&opts.methods, "method", nil, "sip: gated methods to allow")
	cmd.Flags().StringSliceVar(&opts.toPrefixes, "to-prefix", nil, "sip: optional INVITE destination allowlist (prefixes like +34, +44). Only applies to INVITE; other methods unaffected (v1.9+).")
	cmd.Flags().StringSliceVar(&opts.aors, "aor", nil, "sip: optional REGISTER AOR allowlist (e.g. sip:alice@pbx.internal, repeatable). Only applies to REGISTER; exact match, not prefix. Registration-hijack mitigation (v1.10+).")
	cmd.Flags().StringSliceVar(&opts.fromDomains, "from-domain", nil, "sip: optional From-header domain allowlist (e.g. internal.pbx, repeatable). Applies to every gated method; exact host match. Identity-spoof mitigation (v1.12+).")
}

// registerProxyListenIAX2PBXFlags adds iax2 + pbxhttp flags.
func registerProxyListenIAX2PBXFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().StringSliceVar(&opts.subclasses, "subclass", nil, "iax2: gated subclasses to allow (NEW/REGREQ/AUTHREP/ACCEPT)")
	cmd.Flags().StringSliceVar(&opts.allowEntries, "allow", nil, "pbxhttp: METHOD:/path pairs to allow")
}

// registerProxyListenModbusFlags adds the modbus flags.
func registerProxyListenModbusFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().UintSliceVar(&opts.functions, "function", nil, "modbus: function codes to allow (e.g. 6 for WriteSingleRegister, 16 for WriteMultipleRegisters). Legacy form, any unit, any address. For per-entry unit+FC+address-range tightening use --write instead.")
	cmd.Flags().StringSliceVar(&opts.modbusWritesCLI, "write", nil, "modbus: structured allowlist entry unit=N;fc=M;start=A;end=B (repeatable). unit/start/end are optional (0 = any). Example: unit=1;fc=6;start=100;end=200. v1.12+.")
	cmd.Flags().StringSliceVar(&opts.modbusDiagCLI, "diag-subfunction", nil, "modbus: authorise one mutating FC 8 Diagnostics sub-function (repeatable; hex 0x04 or decimal). Read/counter sub-functions never need this. Mutating: 0x01 Restart, 0x03 Change Delimiter, 0x04 Force Listen Only, 0x0A Clear Counters, 0x14 Clear Overrun. Default-deny without it.")
}

// registerProxyListenOPCUAFlags adds the opcua flags.
func registerProxyListenOPCUAFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().UintSliceVar(&opts.services, "service", nil, "opcua: service TypeIDs to allow (e.g. 673 WriteRequest, 704 CallRequest)")
	cmd.Flags().StringSliceVar(&opts.nodeIDs, "node-id", nil, "opcua: optional per-NodeId allowlist (repeatable). Accepts ns=N;i=M (numeric), ns=N;s=STR (string), ns=N;g=HEX (guid), ns=N;b=HEX (bytestring). Tightens the gate from service-TypeID to specific NodeIds; v1.12+ walks every WriteValue in a batched WriteRequest (v1.6 chunk 2 only checked the first).")
	cmd.Flags().StringSliceVar(&opts.callMethods, "call-method", nil, "opcua: optional per-CallMethod allowlist (repeatable). Format: object=<NodeId>;method=<NodeId> where each NodeId is canonical-string form (ns=N;{i,s,g,b}=…). Restricts CallRequest to specific (object, method) pairs; exact match only. v1.12+.")
}

// registerProxyListenBACnetFlags adds the bacnet flags.
func registerProxyListenBACnetFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().UintSliceVar(&opts.serviceChoices, "service-choice", nil, "bacnet: confirmed-service choices to allow (e.g. 15 WriteProperty, 20 ReinitializeDevice)")
	cmd.Flags().StringSliceVar(&opts.bacnetObjects, "object", nil, "bacnet: optional per-object allowlist for WriteProperty (svc 15, v1.12+) and WritePropertyMultiple (svc 16, v1.13+). Format: type=N;instance=M;property=P (repeatable, exact match). Both gates walk every (object, property) tuple in the request. Other mutating services keep service-only gating.")
	cmd.Flags().StringSliceVar(&opts.bacnetDeleteObjects, "delete-object", nil, "bacnet: optional per-target allowlist for DeleteObject (svc 11, v1.13+). Format: type=N;instance=M (repeatable, exact match). Object-level only.")
	cmd.Flags().UintSliceVar(&opts.bacnetCreateObjectTypes, "create-object-type", nil, "bacnet: optional per-type allowlist for CreateObject (svc 10, v1.13+). Numeric BACnetObjectType (e.g. 17 for Schedule, 19 for MultiStateValue). Type-only, instance ignored at gate level. Pair with --create-object-instance for per-(type,instance) tightening (v1.16+).")
	cmd.Flags().StringSliceVar(&opts.bacnetCreateObjectInstances, "create-object-instance", nil, "bacnet: optional per-(type, instance) allowlist for CreateObject (svc 10, v1.16+). Format: type=N;instance=M (repeatable, exact match). Refines --create-object-type when the ACS uses the [1] objectIdentifier CHOICE form (operator pre-declares which exact instance the device should create). When this list is set AND the request uses CHOICE [0] objectType (no explicit instance), the per-type list governs.")
	cmd.Flags().UintSliceVar(&opts.bacnetReinitStates, "reinit-state", nil, "bacnet: optional per-state allowlist for ReinitializeDevice (svc 20, v1.13+). Numeric reinitializedStateOfDevice enum (0 coldstart, 1 warmstart, 2..6 backup/restore, 7 activate-changes). Operator typically allows only 7.")
	cmd.Flags().UintSliceVar(&opts.bacnetDCCStates, "dcc-state", nil, "bacnet: optional per-state allowlist for DeviceCommunicationControl (svc 17, v1.13+). Numeric enableDisable enum (0 enable, 1 disable, 2 disableInitiation). Operator typically allows only 0 (recovery from attacker-induced silence) and refuses 1/2.")
	cmd.Flags().UintSliceVar(&opts.bacnetLSOOps, "lso-op", nil, "bacnet: optional per-operation allowlist for LifeSafetyOperation (svc 27, v1.13+). Numeric BACnetLifeSafetyOperation enum (0 none, 1/2/3 silence variants, POTENTIALLY LETHAL on fire-alarm panels, 4/5/6 reset variants, 7/8/9 unsilence variants). Operator typically allows 7/8/9 freely + 4/5/6 case-by-case + REFUSES 1/2/3 outright on production life-safety buses. Pair with --lso-target for per-(op, type, instance) tightening (v1.16+).")
	cmd.Flags().StringSliceVar(&opts.bacnetLSOTargets, "lso-target", nil, "bacnet: optional per-(operation, type, instance) allowlist for LifeSafetyOperation (svc 27, v1.16+). Format: op=N;type=N;instance=N (repeatable, exact match). Refines --lso-op when the ACS includes the [3] objectIdentifier (operator-scoped LSO at a specific Life-Safety-Point object). Per-target match wins; falls back to --lso-op for device-wide requests (those without [3]).")
	cmd.Flags().UintSliceVar(&opts.bacnetAWFFiles, "awf-file", nil, "bacnet: optional per-File-instance allowlist for AtomicWriteFile (svc 7, v1.13+). Numeric File-object instance number (ObjectType implicitly 10 = File). Restricts file overwrites to specific File instances, useful when File#1 is firmware blob and File#5 is a log file; allow log writes but refuse firmware overwrites.")
	cmd.Flags().StringSliceVar(&opts.bacnetListElements, "list-element", nil, "bacnet: optional per-(object, property) allowlist for AddListElement (svc 8) AND RemoveListElement (svc 9, v1.13+). Format: type=N;instance=M;property=P (repeatable, exact match). Same shape as --object but applies only to the list-mutation services. Common targets: NotificationClass#N.recipient_list (102), Schedule#N.exception_schedule (38).")
}

// registerProxyListenCWMPFlags adds the cwmp flags.
func registerProxyListenCWMPFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().StringSliceVar(&opts.rpcs, "rpc", nil, "cwmp: SOAP RPC name(s) to allow (e.g. SetParameterValues, Reboot, FactoryReset). Case-sensitive per TR-069 §A.4; \"cwmp:\" prefix tolerated. Read-only + protocol-flow RPCs (GetParameter*, Inform, TransferComplete, …) always pass (v1.11+).")
	cmd.Flags().StringSliceVar(&opts.paramPrefixes, "param-prefix", nil, "cwmp: optional per-parameter-path allowlist, prefixes like \"InternetGatewayDevice.WANDevice.\" constrain Set* RPCs to specific sub-trees. Every Name in the request must match at least one prefix. Case-sensitive per TR-069 data model. Non-Set RPCs unaffected (v1.12+).")
	cmd.Flags().StringSliceVar(&opts.cwmpFirmware, "firmware", nil, "cwmp: optional per-image allowlist for Download RPC. Format: url=<full-url>;sha256=<hex> (sha256 optional; repeatable). URL must EXACTLY match the <URL> the ACS sends. SHA256 is metadata for downstream verification (not enforced at RPC time, TR-069 doesn't carry it). v1.12+.")
	cmd.Flags().BoolVar(&opts.cwmpVerifyFirmwareOnComplete, "verify-firmware-on-complete", false, "cwmp: opt-in async post-flash firmware re-fetch (v1.19+). On every successful TransferComplete with a resolved Authorisation + non-empty AllowlistSHA256, the proxy spawns a goroutine that re-downloads the URL, hashes it, and emits a `cwmp_firmware_verify` audit row with status match/mismatch/unreachable. Catches firmware swaps on the source server (supply-chain attack) that the CPE-side TC report alone can't surface. Async, doesn't block the proxy.")
	cmd.Flags().DurationVar(&opts.cwmpVerifyFirmwareTimeout, "verify-firmware-timeout", 5*time.Minute, "cwmp: timeout for the v1.19+ async firmware re-fetch (only used when --verify-firmware-on-complete is set). Default 5m; bump for slow links / large images. A timeout produces a `cwmp_firmware_verify` audit row with status `unreachable`.")
}

// registerProxyListenSessionFlags adds the session-control
// flags (allow-file, accept-writes, confirm-target/token,
// timeouts, max-conns).
func registerProxyListenSessionFlags(cmd *cobra.Command, opts *proxyListenOpts) {
	cmd.Flags().StringVar(&opts.allowFile, "allow-file", "", "read --plugin/--target/allowlist from a YAML file (see docs/manual for schema)")
	cmd.Flags().BoolVar(&opts.acceptWrites, "accept-writes", false, "positive opt-in for real delivery (ADR-039)")
	cmd.Flags().StringVar(&opts.confirmTarget, "confirm-target", "", "must match --target byte-for-byte")
	cmd.Flags().StringVar(&opts.confirmToken, "confirm-token", "", "confirm-token derived from dry-run (leaks via ps/history; prefer --confirm-token-file)")
	cmd.Flags().StringVar(&opts.confirmTokenFile, "confirm-token-file", "", "read the confirm-token from a 0600 file instead of argv")
	cmd.Flags().DurationVar(&opts.dialTimeout, "dial-timeout", 5*time.Second, "upstream dial timeout")
	cmd.Flags().DurationVar(&opts.idleTimeout, "idle-timeout", 120*time.Second, "per-connection idle timeout")
	cmd.Flags().IntVar(&opts.maxConns, "max-conns", 0, "max concurrent clients (0 = unlimited)")
	cmd.Flags().BoolVar(&opts.reloadAllowFile, "reload-allow-file", false, "v1.17+: enable in-process SIGUSR1 reload of --allow-file. On SIGUSR1 the proxy re-reads the allow-file, re-reads the sidecar `<allow-file>.token` (0600) for the new confirm-token, builds + authorises the new handler, and atomically swaps it. In-flight connections finish with the old allowlist; new connections use the new. Requires --allow-file. Mutually-exclusive with the v1.15 SIGHUP supervisor-restart pattern only insofar as SIGHUP still exits 75, operators choose: USR1 in-process or HUP supervisor restart.")
	cmd.Flags().StringVar(&opts.recordPath, "record", "", "v1.30+: capture every byte that crosses the gate to FILE as `elsereno-replay/v1` NDJSON (one line per chunk, both directions, RFC3339 microsecond timestamps). The file is created 0600. Operators replay later with `elsereno proxy replay FILE`. Empty (default) disables recording. Recording adds zero overhead to the bytes flowing, the recorder is a tee, but expect FILE to grow at line-rate. Pair with `--max-conns 1` for clean per-session captures.")
	// Shared across plugins that ship a token-generation cookie
	// (v1.16+ for bacnet; v1.17+ adding cwmp + others). Each
	// plugin's handler builder picks this up, only the active
	// --plugin's gate consumes it. Folds into the session hash
	// so confirm-tokens minted with a different generation are
	// rejected.
	cmd.Flags().Uint32Var(&opts.tokenGeneration, "token-generation", 0, "optional: token-generation cookie (v1.16+ bacnet, v1.17+ all 7 write-gated plugins). Folds into the session hash so a confirm-token minted with a different generation is rejected. Bump on allow-file edit to invalidate stale tokens, the cryptographic foundation for in-process allow-file reload (paired with --reload-allow-file). 0 (default) preserves the prior-cycle hash for backwards-compat. Plugins without per-plugin generation support ignore this flag.")
}

type proxyListenOpts struct {
	plugin                              string
	target, listen                      string
	methods, subclasses, allowEntries   []string
	functions, services, serviceChoices []uint
	// cwmpFirmware holds the cwmp per-image allowlist for the
	// Download RPC in CLI-friendly "url=<u>;sha256=<hex>" form
	// (v1.12+). Restricts Download to specific firmware URLs;
	// SHA256 is metadata only (TR-069 reports it later via
	// TransferComplete).
	cwmpFirmware []string
	// cwmpVerifyFirmwareOnComplete enables the v1.19 chunk-3
	// post-flash firmware re-fetch. When set + the
	// TransferComplete observer fires with a resolved
	// Authorisation + non-empty AllowlistSHA256, the proxy
	// spawns a goroutine that re-downloads the URL + hashes
	// it + emits a `cwmp_firmware_verify` audit row.
	cwmpVerifyFirmwareOnComplete bool
	// cwmpVerifyFirmwareTimeout caps the connection + body-
	// read for the v1.19 chunk-3 re-fetch. Default 5 minutes.
	cwmpVerifyFirmwareTimeout time.Duration
	// tokenGeneration is the shared --token-generation cookie
	// (v1.16+ for bacnet; v1.17+ for cwmp; rolling out to
	// other plugins as cycles proceed). Each plugin's handler
	// builder picks this up; plugins without generation support
	// ignore it.
	tokenGeneration uint32
	// bacnetObjects holds the bacnet per-object WriteProperty
	// allowlist in the CLI-friendly
	// "type=N;instance=M;property=P" form (v1.12+). Restricts
	// service 15 WriteProperty (and v1.13+ service 16
	// WritePropertyMultiple) requests to specific
	// (ObjectType, ObjectInstance, PropertyID) tuples.
	bacnetObjects []string
	// bacnetDeleteObjects holds the bacnet per-target
	// DeleteObject allowlist in the CLI-friendly
	// "type=N;instance=M" form (v1.13+). Object-level only,
	// PropertyID doesn't apply to deletion. Restricts service
	// 11 DeleteObject requests to specific (ObjectType,
	// ObjectInstance) pairs.
	bacnetDeleteObjects []string
	// bacnetCreateObjectTypes holds the bacnet per-type
	// CreateObject allowlist (v1.13+). Numeric BACnetObjectType
	// values (10-bit). When non-empty, CreateObject (svc 10)
	// requests are forwarded only when the inferred ObjectType
	// matches one of these entries (instance is ignored).
	bacnetCreateObjectTypes []uint
	// bacnetCreateObjectInstances holds the bacnet per-(type,
	// instance) CreateObject allowlist (v1.16+). Each entry is
	// a "type=N;instance=M" string. Refines the per-type list
	// for CHOICE [1] objectIdentifier requests where the ACS
	// pre-declares which exact instance the device should
	// create.
	bacnetCreateObjectInstances []string
	// bacnetLSOTargets holds the bacnet per-(operation, type,
	// instance) LifeSafetyOperation allowlist (v1.16+). Each
	// entry is an "op=N;type=N;instance=N" string. Refines the
	// per-operation list when the ACS includes the [3]
	// objectIdentifier on a per-LSP-scoped request.
	bacnetLSOTargets []string
	// bacnetReinitStates holds the bacnet per-state
	// ReinitializeDevice allowlist (v1.13+). Numeric ASHRAE 135
	// §16.4 reinitializedStateOfDevice enum (0..7). When
	// non-empty, ReinitializeDevice (svc 20) requests forward
	// only when the parsed state value matches one of these.
	bacnetReinitStates []uint
	// bacnetDCCStates holds the bacnet per-state
	// DeviceCommunicationControl allowlist (v1.13+). Numeric
	// ASHRAE 135 §16.1 enableDisable enum (0..2). When
	// non-empty, DeviceCommunicationControl (svc 17) requests
	// forward only when the parsed state value matches one of
	// these.
	bacnetDCCStates []uint
	// bacnetLSOOps holds the bacnet per-operation
	// LifeSafetyOperation allowlist (v1.13+). Numeric ASHRAE
	// 135 §21 BACnetLifeSafetyOperation enum (0..9). When
	// non-empty, LifeSafetyOperation (svc 27) requests forward
	// only when the parsed operation value matches one of
	// these. CRITICAL for life-safety systems: silencing
	// operations can be life-threatening on production
	// fire-alarm panels.
	bacnetLSOOps []uint
	// bacnetAWFFiles holds the bacnet per-File-instance
	// AtomicWriteFile allowlist (v1.13+). 22-bit File-object
	// instance number (ObjectType implicitly 10 = File). When
	// non-empty, AtomicWriteFile (svc 7) requests forward only
	// when the parsed fileIdentifier's instance matches one of
	// these.
	bacnetAWFFiles []uint
	// bacnetListElements holds the bacnet per-(object, property)
	// allowlist for AddListElement (svc 8) AND RemoveListElement
	// (svc 9), v1.13+. CLI-friendly "type=N;instance=M;property=P"
	// form. When non-empty, both services forward only when the
	// parsed (type, instance, property) tuple matches one of
	// these entries.
	bacnetListElements []string
	// callMethods holds the opcua per-CallMethod allowlist in
	// the CLI-friendly "object=<NodeId>;method=<NodeId>" form
	// (v1.12+). When non-empty, a CallRequest MSG is forwarded
	// only when every CallMethodRequest's (ObjectId, MethodId)
	// pair matches one of these entries.
	callMethods []string
	// nodeIDs holds the opcua per-NodeId allowlist in the CLI-
	// friendly "ns=N;i=M" form. Loaded from --node-id flags OR
	// from the allow-file's structured `node_ids:` field (the
	// loader converts structs to this string form). When
	// non-empty, the opcua gate tightens from service-TypeID-
	// only to (service-TypeID + first-WriteValue-NodeId-match).
	nodeIDs []string
	// toPrefixes holds the sip INVITE destination allowlist
	// (v1.9+). E.164-style prefixes (e.g. "+34", "+44") or bare
	// extensions. Empty → v1.4 method-only gating.
	toPrefixes []string
	// aors holds the sip REGISTER AOR allowlist (v1.10+). Full
	// AoRs (e.g. "sip:alice@pbx.internal"), exact-match after
	// canonicalisation. Empty → v1.9 (or v1.4) gating without
	// AOR-level tightening.
	aors []string
	// fromDomains holds the sip From-header domain allowlist
	// (v1.12+). Host names (e.g. "internal.pbx"), exact-match
	// after canonicalisation, applied to every gated method.
	// Empty → v1.10 (or earlier) gating without from-domain
	// tightening.
	fromDomains []string
	// rpcs holds the cwmp SOAP RPC allowlist (v1.11+). RPC
	// names (e.g. "SetParameterValues", "Reboot"), case-
	// sensitive per TR-069 §A.4. Empty → only read-only +
	// protocol-flow RPCs pass; every write-capable RPC refused.
	rpcs []string
	// paramPrefixes holds the cwmp per-parameter-path
	// allowlist (v1.12+). TR-069 parameter-name prefixes (e.g.
	// "InternetGatewayDevice.WANDevice.") that constrain Set*
	// RPCs to specific sub-trees. Case-sensitive. Empty → RPC-
	// only gating (v1.11 behaviour).
	paramPrefixes []string
	// modbusWritesCLI holds structured --write flag values in
	// their CLI string form ("unit=N;fc=M;start=A;end=B"). v1.12
	// chunk 4 adds per-entry unit+FC+address-range granularity.
	// Parsed in buildModbusHandler; merged with opts.functions.
	modbusWritesCLI []string
	// modbusWritesYAML holds structured entries loaded from the
	// allow-file's `writes:` field. Kept separate from CLI so the
	// loader can overwrite without losing the legacy functions
	// list (which may also be present in the same YAML).
	modbusWritesYAML []proxyModbusWrite
	// modbusDiagCLI holds --diag-subfunction flag values in their raw
	// CLI form (hex "0x04" or decimal). Each authorises one mutating
	// FC 8 Diagnostics sub-function. Read/counter sub-functions never
	// need listing. Parsed in buildModbusHandler.
	modbusDiagCLI []string
	// modbusDiagYAML holds diag sub-functions loaded from the allow-
	// file's `diag_subfunctions:` field. Merged with modbusDiagCLI.
	modbusDiagYAML                                        []mbwire.DiagSubFunction
	allowFile                                             string
	acceptWrites                                          bool
	confirmTarget, confirmToken, confirmTokenFile, ppFile string
	// scopePath is --scope (PITF-095).
	scopePath                string
	dialTimeout, idleTimeout time.Duration
	maxConns                 int
	// reloadAllowFile enables the v1.17 chunk-4 SIGUSR1
	// in-process reload. Requires allowFile to be set.
	reloadAllowFile bool
	// recordPath is the v1.30-chunk-2 capture-to-file flag.
	// When non-empty, the proxy opens a replay.Recorder for
	// the lifetime of the listener, wraps the constructed
	// handler's Recorder field, and emits one NDJSON line
	// per byte chunk that crosses the gate (both directions,
	// timestamped). Empty (default) disables recording.
	recordPath string
	// v1.35+: legacy-ICS plugin allowlists.
	// intents holds the operator-supplied free-text tags for
	// pcworx + mms (session-level, no wire allowlist; each
	// intent rolls into the session-mutation hash).
	intents []string
	// cipCommands holds the enip allowlist of CIP encapsulation
	// command codes (uint16). Wire-aware; the gate parses each
	// frame's enipwire.ReadPacket and admits only listed Cmd
	// values.
	cipCommands []uint
	// cipAttrs is the enip per-(class,instance,attribute) allowlist
	// (--cip-attr). When set, a CIP service inside SendRRData /
	// SendUnitData is admitted only if its MR target matches one entry,
	// tightening the gate from encapsulation-command level to CIP object
	// level (so authorising SendRRData no longer admits every service).
	cipAttrs []string
	// s7Functions holds the s7 allowlist of S7 function codes
	// (uint8). Wire-aware; the gate parses each TPKT envelope
	// and admits only frames whose inner-PDU FC is listed.
	s7Functions []uint
	// finsCommands holds the finsudp allowlist of FINS command
	// codes in "MRC:SRC" form (bytes, decimal or 0x-hex; e.g.
	// 0x01:0x02 Memory Area Write). Reads always pass; a mutating
	// command is admitted only when its (MRC,SRC) is listed.
	finsCommands []string
	// finsAreas optionally narrows an allowlisted Memory Area Write
	// to specific FINS memory area codes (byte, decimal or 0x-hex;
	// e.g. 0x82 DM, 0xB0 CIO). Empty = command-level only.
	finsAreas []string
	// slmpCommands holds the slmp allowlist of SLMP command codes
	// (uint16 as decimal or 0x-hex; e.g. 0x1401 Device Write
	// Batch). Reads always pass; a mutating command is admitted
	// only when its command code is listed.
	slmpCommands []string
	// slmpDevices optionally narrows an allowlisted Device Write
	// Batch (subcommand 0x0000) to specific device codes (byte,
	// decimal or 0x-hex; e.g. 0xA8 D, 0x90 M). Empty = any device.
	slmpDevices []string
	// gesrtpServices holds the gesrtp allowlist of SRTP service-
	// request codes (byte, decimal or 0x-hex; e.g. 0x07 WRITE_SYS_MEM,
	// 0x23 SET_PLC_RUN). Reads always pass; a mutating service is
	// admitted only when listed.
	gesrtpServices []string
	// codesysCommands holds the codesys allowlist of L7 commands in
	// "SERVICE:CMD" byte-pair form (decimal or 0x-hex; e.g. 0x02:0x10
	// CmpApp/Start). Reads always pass; a mutating command is admitted
	// only when its (service, cmd) is listed. The gate scans the
	// reassembled client->server stream for every L7 service header.
	codesysCommands []string
	// redlionTypes holds the redlion allowlist of Crimson v3 Type
	// opcodes (uint16, decimal or 0x-hex; e.g. 0x1500 chunk upload).
	// Read opcodes always pass; every other opcode is admitted only
	// when its Type is listed (the public dissector does not establish
	// read/write semantics for the handshake opcodes, so they too must
	// be allowlisted).
	redlionTypes []string
	// dnp3* hold the DNP3 allowlist in raw CLI-string form: application
	// function codes, CROB (index-range, control-code) scopes,
	// master->outstation link pins, and optional link-layer primary
	// function codes. Parsed by buildDNP3Allowlist, shared with the
	// dry-run so the confirm-token matches.
	dnp3AppFCs    []string
	dnp3Controls  []string
	dnp3Analogs   []string
	dnp3Links     []string
	dnp3Primaries []string
}

func runProxyListen(cmd *cobra.Command, opts proxyListenOpts) error {
	if err := prepareProxyListenOpts(&opts); err != nil {
		return err
	}

	rt, err := newOffensiveRuntime(cmd, opts.ppFile)
	if err != nil {
		return err
	}
	defer rt.Close()

	c := confirm.Confirm{
		AcceptsWrites: opts.acceptWrites,
		ConfirmTarget: opts.confirmTarget,
		ConfirmToken:  opts.confirmToken,
	}

	handler, err := buildGatedHandler(opts, rt, c)
	if err != nil {
		return fail(core.ExitUsage, err)
	}

	// v1.30 chunk 2: --record FILE → wire a Recorder on the
	// handler. Open BEFORE Authorise so a permission failure on
	// the capture file fails fast (no audit entry yet for an
	// unstartable session). Close on every exit path; the proxy
	// runtime owns the recorder for the listener's lifetime.
	if opts.recordPath != "" {
		rec, err := replay.Open(opts.recordPath, opts.plugin, opts.target)
		if err != nil {
			return fail(core.ExitOSErr, fmt.Errorf("--record %s: %w", opts.recordPath, err))
		}
		defer func() { _ = rec.Close() }()
		if !attachRecorder(handler, rec) {
			return fail(core.ExitUsage, fmt.Errorf("--record: plugin %q does not support recording (supported: sip, iax2, pbxhttp, modbus, opcua, opcuahttps, bacnet, cwmp)", opts.plugin))
		}
		cmd.Printf("proxy: recording to %s (NDJSON, schema=elsereno-replay/v1)\n", opts.recordPath)
	}

	// Authorise now (before the listener binds) so the operator
	// sees token-mismatch errors immediately rather than on the
	// first client connection.
	if err := authoriseHandler(cmd.Context(), handler); err != nil {
		return fail(core.ExitError, fmt.Errorf("authorise: %w", err))
	}

	// v1.17 chunk 4: when --reload-allow-file is set, wrap the
	// handler in a reloadableHandler so SIGUSR1 can swap the
	// allowlist atomically. Plain runs (no flag) install the
	// concrete handler directly, same as pre-v1.17 behaviour.
	servedHandler := wrapForReload(opts, handler)

	srv, err := proxy.New(proxy.Options{
		Listen:      opts.listen,
		Upstream:    opts.target,
		Handler:     servedHandler,
		DialTimeout: opts.dialTimeout,
		IdleTimeout: opts.idleTimeout,
		MaxConns:    opts.maxConns,
		Network:     proxyNetwork(opts.plugin),
	})
	if err != nil {
		return fail(core.ExitError, err)
	}
	return runProxyServer(cmd, opts, rt, srv, servedHandler)
}

// runProxyServer wires the signal handlers (SIGINT/SIGTERM/SIGHUP
// + v1.17-chunk-4 SIGUSR1) and runs the proxy.Server. Extracted
// from runProxyListen so the parent stays under funlen as the
// chunk-4 reload-watcher plumbing adds branches.
func runProxyServer(cmd *cobra.Command, opts proxyListenOpts, rt *offensiveRuntime, srv *proxy.Server, servedHandler gatedProxyHandler) error {
	// v1.15 chunk 5: distinguish SIGHUP (reload-style exit 75)
	// from SIGINT/SIGTERM (clean exit 0). Wrap the existing
	// signal.NotifyContext with a side-channel that captures
	// which signal fired; we still cancel the same context so
	// the server-stop path is unchanged.
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)

	// v1.17 chunk 4: SIGUSR1 → in-process reload. Only active
	// when --reload-allow-file is set (signalled by servedHandler
	// being a *reloadableHandler).
	if reloader, ok := servedHandler.(*reloadableHandler); ok {
		startReloadWatcher(ctx, cmd, opts, rt, reloader)
	}

	cmd.Printf("proxy: plugin=%s listen=%s target=%s\n", opts.plugin, opts.listen, opts.target)
	if opts.reloadAllowFile {
		cmd.Printf("proxy: authorised; waiting for client connections (SIGINT/SIGTERM stop, SIGHUP supervisor-reload, SIGUSR1 in-process reload of --allow-file via sidecar token)\n")
	} else {
		cmd.Printf("proxy: authorised; waiting for client connections (SIGINT/SIGTERM stop, SIGHUP reloads via supervisor restart)\n")
	}
	cmd.Printf("proxy: audit: %s\n", rt.AuditPath())

	if rerr := srv.Run(ctx); rerr != nil && !errors.Is(rerr, context.Canceled) {
		return fail(core.ExitError, rerr)
	}
	return finishProxyListen(cmd, hupCh)
}

// wrapForReload returns a gatedProxyHandler suitable for
// proxy.Server. When --reload-allow-file is set, returns a
// reloadableHandler wrapping h. Otherwise returns h directly
// so non-reload runs are byte-identical to pre-v1.17 behaviour.
func wrapForReload(opts proxyListenOpts, h gatedProxyHandler) gatedProxyHandler {
	if !opts.reloadAllowFile {
		return h
	}
	return newReloadableHandler(h)
}

// startReloadWatcher spawns a goroutine that listens for
// SIGUSR1 and triggers performReload. The goroutine exits when
// ctx is canceled. v1.17 chunk 4.
//
// On reload failure the old handler stays installed; the
// operator sees the failure on stderr and can retry after
// fixing the allow-file or sidecar token.
func startReloadWatcher(ctx context.Context, cmd *cobra.Command, opts proxyListenOpts, rt *offensiveRuntime, target *reloadableHandler) {
	usrCh := make(chan os.Signal, 1)
	signal.Notify(usrCh, syscall.SIGUSR1)
	go func() {
		defer signal.Stop(usrCh)
		for {
			select {
			case <-ctx.Done():
				return
			case <-usrCh:
				if err := performReload(ctx, cmd, opts, rt, target); err != nil {
					cmd.PrintErrf("proxy: SIGUSR1 reload failed: %v\n", err)
				}
			}
		}
	}()
}

// finishProxyListen distinguishes SIGHUP (exit 75) from
// SIGINT/SIGTERM (exit 0) after the proxy server returns.
// Extracted from runProxyListen so the parent stays under
// funlen as the v1.15 chunk-5 SIGHUP path adds plumbing.
func finishProxyListen(cmd *cobra.Command, hupCh <-chan os.Signal) error {
	// If SIGHUP fired, signal the supervisor that this is a
	// reload (exit 75 / EX_TEMPFAIL). systemd's Restart=always
	// + RestartPreventExitStatus= can distinguish this from a
	// real crash; runit / s6 just restart unconditionally.
	select {
	case <-hupCh:
		cmd.Printf("proxy: stopping for SIGHUP reload (exit %d, supervisor should restart)\n", core.ExitTempFail)
		return fail(core.ExitTempFail, errReloadRequested)
	default:
	}
	cmd.Printf("proxy: stopped cleanly\n")
	return nil
}

// errReloadRequested is the sentinel returned when SIGHUP triggers
// a graceful exit. The exit-code wrapper translates this into
// core.ExitTempFail (75) so supervisors can distinguish reload
// from crash.
var errReloadRequested = errors.New("proxy: SIGHUP reload requested (operator should restart with updated config)")

// validateProxyListenOpts returns a typed error describing the
// first missing required flag, or nil when the options are
// structurally complete.
// resolveAndValidateProxyOpts resolves the confirm-token (from the
// flag or a 0600 file) into opts, then validates the option set.
func resolveAndValidateProxyOpts(opts *proxyListenOpts) error {
	ct, err := resolveConfirmToken(opts.confirmToken, opts.confirmTokenFile)
	if err != nil {
		return err
	}
	opts.confirmToken = ct
	return validateProxyListenOpts(*opts)
}

func validateProxyListenOpts(opts proxyListenOpts) error {
	if opts.target == "" {
		return errors.New("--target is required")
	}
	if opts.listen == "" {
		return errors.New("--listen is required")
	}
	if !opts.acceptWrites {
		return errors.New("--accept-writes is required for real delivery")
	}
	if opts.confirmTarget == "" || opts.confirmToken == "" {
		return errors.New("--confirm-target and --confirm-token (or --confirm-token-file) are required")
	}
	if opts.ppFile == "" {
		return errors.New("--vault-passphrase-file is required (for key derivation + audit)")
	}
	if opts.reloadAllowFile && opts.allowFile == "" {
		return errors.New("--reload-allow-file requires --allow-file (the SIGUSR1 reload path re-reads the YAML)")
	}
	return nil
}

// gatedProxyHandler bundles the protocol-handler interface with
// its Authorise callback. We need a wrapping interface because
// each write-gate's WriteGatedHandler type is different but they
// all expose the same Authorise + Handle shape.
type gatedProxyHandler interface {
	core.ProxyHandler
	Authorise(ctx context.Context) error
}

// proxyNetwork returns the proxy transport for a plugin: "udp" for
// the datagram protocols (finsudp UDP/9600, iax2 UDP/4569), "tcp" for
// the rest. Both UDP handlers are datagram-oriented (one frame per
// Read); the framework's UDP transport drives them per client source
// address.
func proxyNetwork(plugin string) string {
	switch strings.ToLower(plugin) {
	case pluginNameFINS, pluginNameIAX2:
		return "udp"
	default:
		return "tcp"
	}
}

// buildGatedHandler dispatches on --plugin (case-folded) to the
// per-plugin constructor. Returning a gatedProxyHandler
// interface lets the caller keep a uniform Authorise() + Handle()
// surface regardless of the concrete plugin type.
func buildGatedHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (gatedProxyHandler, error) {
	switch strings.ToLower(opts.plugin) {
	case pluginNameSIP:
		return buildSIPHandler(opts, rt, c), nil
	case pluginNameIAX2:
		return buildIAX2Handler(opts, rt, c)
	case pluginNamePBXHTTP:
		return buildPBXHTTPHandler(opts, rt, c)
	case pluginNameModbus:
		return buildModbusHandler(opts, rt, c)
	case pluginNameOPCUA:
		return buildOPCUAHandler(opts, rt, c)
	case pluginNameOPCUAHTTPS:
		return buildOPCUAHTTPSHandler(opts, rt, c)
	case pluginNameBACnet:
		return buildBACnetHandler(opts, rt, c)
	case pluginNameCWMP:
		h, err := buildCWMPHandler(opts, rt, c)
		if err != nil {
			return nil, err
		}
		return h, nil
	}
	// Legacy-ICS plugins live in their own dispatcher so neither switch
	// trips gocyclo as the plugin roster keeps growing.
	return buildICSGatedHandler(opts, rt, c)
}

// buildICSGatedHandler dispatches the legacy-ICS write-gate plugins
// (pcworx / mms / enip / s7 / finsudp / slmp / gesrtp / codesys /
// redlion). Split out of buildGatedHandler to keep both switches under
// the cyclomatic-complexity budget.
func buildICSGatedHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (gatedProxyHandler, error) {
	switch strings.ToLower(opts.plugin) {
	case pluginNamePcworx:
		return buildPcworxHandler(opts, rt, c), nil
	case pluginNameMMS:
		return buildMMSHandler(opts, rt, c), nil
	case pluginNameENIP:
		return buildENIPHandler(opts, rt, c)
	case pluginNameS7:
		return buildS7Handler(opts, rt, c)
	case pluginNameFINS:
		return buildFINSHandler(opts, rt, c)
	case pluginNameSLMP:
		return buildSLMPHandler(opts, rt, c)
	case pluginNameGESRTP:
		return buildGESRTPHandler(opts, rt, c)
	case pluginNameCoDeSys:
		return buildCoDeSysHandler(opts, rt, c)
	case pluginNameRedLion:
		return buildRedLionHandler(opts, rt, c)
	case pluginNameDNP3:
		return buildDNP3Handler(opts, rt, c)
	}
	return nil, fmt.Errorf("--plugin %q: supported values are sip / iax2 / pbxhttp / modbus / opcua / opcuahttps / bacnet / cwmp / pcworx / mms / enip / s7 / finsudp / slmp / gesrtp / codesys / redlion / dnp3", opts.plugin)
}

// buildPcworxHandler v1.35+. Session-level allowlist of
// operator-supplied free-text intents (no wire allowlist).
func buildPcworxHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) *pcworxwrite.WriteGatedHandler {
	allowed := make([]pcworxwrite.AllowedIntent, 0, len(opts.intents))
	for _, intent := range opts.intents {
		allowed = append(allowed, pcworxwrite.AllowedIntent{Description: intent})
	}
	return &pcworxwrite.WriteGatedHandler{
		Target:         opts.target,
		Allowed:        allowed,
		Deriver:        rt.Vault,
		Auditor:        rt.Auditor,
		SessionConfirm: c,
	}
}

// buildMMSHandler v1.35+. Session-level allowlist of
// operator-supplied free-text intents (mirror of pcworx).
func buildMMSHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) *mmswrite.WriteGatedHandler {
	allowed := make([]mmswrite.AllowedIntent, 0, len(opts.intents))
	for _, intent := range opts.intents {
		allowed = append(allowed, mmswrite.AllowedIntent{Description: intent})
	}
	return &mmswrite.WriteGatedHandler{
		Target:         opts.target,
		Allowed:        allowed,
		Deriver:        rt.Vault,
		Auditor:        rt.Auditor,
		SessionConfirm: c,
	}
}

// parseFINSCommand parses one --fins-command value "MRC:SRC" into an
// AllowedCommand. Each half is a byte (decimal or 0x-hex).
func parseFINSCommand(s string) (finswrite.AllowedCommand, error) {
	var a finswrite.AllowedCommand
	kv := strings.SplitN(strings.TrimSpace(s), ":", 2)
	if len(kv) != 2 {
		return a, fmt.Errorf("--fins-command %q: want MRC:SRC", s)
	}
	mrc, err := strconv.ParseUint(strings.TrimSpace(kv[0]), 0, 8)
	if err != nil {
		return a, fmt.Errorf("--fins-command %q: bad MRC %q: %w", s, kv[0], err)
	}
	src, err := strconv.ParseUint(strings.TrimSpace(kv[1]), 0, 8)
	if err != nil {
		return a, fmt.Errorf("--fins-command %q: bad SRC %q: %w", s, kv[1], err)
	}
	// #nosec G115 -- ParseUint bitSize=8 bounds both halves to a byte.
	return finswrite.AllowedCommand{MRC: byte(mrc), SRC: byte(src)}, nil
}

// buildFINSHandler constructs the finsudp write-gated proxy. Wire-
// aware: reads always pass, and a mutating FINS command is admitted
// only when the operator allowlisted its (MRC,SRC) via
// --fins-command.
func buildFINSHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*finswrite.WriteGatedHandler, error) {
	allowed := make([]finswrite.AllowedCommand, 0, len(opts.finsCommands))
	for _, raw := range opts.finsCommands {
		cmd, err := parseFINSCommand(raw)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, cmd)
	}
	areas, err := parseFINSAreas(opts.finsAreas)
	if err != nil {
		return nil, err
	}
	return &finswrite.WriteGatedHandler{
		Target:         opts.target,
		Allowed:        allowed,
		AllowedAreas:   areas,
		Deriver:        rt.Vault,
		Auditor:        rt.Auditor,
		SessionConfirm: c,
	}, nil
}

// parseFINSAreas parses --fins-area values (byte, decimal or 0x-hex)
// into the AllowedArea list for Memory Area Write scoping.
func parseFINSAreas(raw []string) ([]finswrite.AllowedArea, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	areas := make([]finswrite.AllowedArea, 0, len(raw))
	for _, s := range raw {
		v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 8)
		if err != nil {
			return nil, fmt.Errorf("--fins-area %q: %w", s, err)
		}
		// #nosec G115 -- ParseUint bitSize=8 bounds v to a byte.
		areas = append(areas, finswrite.AllowedArea{Area: byte(v)})
	}
	return areas, nil
}

// buildSLMPHandler constructs the slmp write-gated proxy. Wire-aware:
// reads always pass, and a mutating SLMP command is admitted only
// when the operator allowlisted its command code via --slmp-command.
func buildSLMPHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*slmpwrite.WriteGatedHandler, error) {
	allowed := make([]slmpwrite.AllowedCommand, 0, len(opts.slmpCommands))
	for _, raw := range opts.slmpCommands {
		v, err := strconv.ParseUint(strings.TrimSpace(raw), 0, 16)
		if err != nil {
			return nil, fmt.Errorf("--slmp-command %q: %w", raw, err)
		}
		// #nosec G115 -- ParseUint bitSize=16 bounds v to a uint16.
		allowed = append(allowed, slmpwrite.AllowedCommand{Command: uint16(v)})
	}
	devices, err := parseSLMPDevices(opts.slmpDevices)
	if err != nil {
		return nil, err
	}
	return &slmpwrite.WriteGatedHandler{
		Target:         opts.target,
		Allowed:        allowed,
		AllowedDevices: devices,
		Deriver:        rt.Vault,
		Auditor:        rt.Auditor,
		SessionConfirm: c,
	}, nil
}

// parseGESRTPServices parses --gesrtp-service values (byte, decimal or
// 0x-hex) into the AllowedService list.
func parseGESRTPServices(raw []string) ([]gewrite.AllowedService, error) {
	svcs := make([]gewrite.AllowedService, 0, len(raw))
	for _, s := range raw {
		v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 8)
		if err != nil {
			return nil, fmt.Errorf("--gesrtp-service %q: %w", s, err)
		}
		// #nosec G115 -- ParseUint bitSize=8 bounds v to a byte.
		svcs = append(svcs, gewrite.AllowedService{Code: byte(v)})
	}
	return svcs, nil
}

// buildGESRTPHandler constructs the gesrtp write-gated proxy. Wire-
// aware: read services always pass, and a mutating SRTP service is
// admitted only when the operator allowlisted its code via
// --gesrtp-service.
func buildGESRTPHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*gewrite.WriteGatedHandler, error) {
	allowed, err := parseGESRTPServices(opts.gesrtpServices)
	if err != nil {
		return nil, err
	}
	return &gewrite.WriteGatedHandler{
		Target:         opts.target,
		Allowed:        allowed,
		Deriver:        rt.Vault,
		Auditor:        rt.Auditor,
		SessionConfirm: c,
	}, nil
}

// parseCoDeSysCommand parses one --codesys-command value "SERVICE:CMD"
// into an AllowedCommand. Each half is a byte (decimal or 0x-hex).
func parseCoDeSysCommand(s string) (cswrite.AllowedCommand, error) {
	var a cswrite.AllowedCommand
	kv := strings.SplitN(strings.TrimSpace(s), ":", 2)
	if len(kv) != 2 {
		return a, fmt.Errorf("--codesys-command %q: want SERVICE:CMD", s)
	}
	svc, err := strconv.ParseUint(strings.TrimSpace(kv[0]), 0, 8)
	if err != nil {
		return a, fmt.Errorf("--codesys-command %q: bad SERVICE %q: %w", s, kv[0], err)
	}
	cmd, err := strconv.ParseUint(strings.TrimSpace(kv[1]), 0, 8)
	if err != nil {
		return a, fmt.Errorf("--codesys-command %q: bad CMD %q: %w", s, kv[1], err)
	}
	// #nosec G115 -- ParseUint bitSize=8 bounds both halves to a byte.
	return cswrite.AllowedCommand{Service: byte(svc), Cmd: byte(cmd)}, nil
}

// buildCoDeSysHandler constructs the codesys write-gated proxy. The
// gate does not parse the CODESYS L3/L4 transport (the reference
// dissector itself locates layers by byte-magic scan, so a length we
// misread would be a bypass); it scans the reassembled client->server
// stream for every L7 service header and forwards only while every
// located command is a read or an allowlisted write.
func buildCoDeSysHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*cswrite.WriteGatedHandler, error) {
	allowed := make([]cswrite.AllowedCommand, 0, len(opts.codesysCommands))
	for _, raw := range opts.codesysCommands {
		cmd, err := parseCoDeSysCommand(raw)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, cmd)
	}
	return &cswrite.WriteGatedHandler{
		Target:         opts.target,
		Allowed:        allowed,
		Deriver:        rt.Vault,
		Auditor:        rt.Auditor,
		SessionConfirm: c,
	}, nil
}

// parseRedLionType parses one --redlion-type value (uint16, decimal or
// 0x-hex) into an AllowedType.
func parseRedLionType(s string) (rlwrite.AllowedType, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 16)
	if err != nil {
		return rlwrite.AllowedType{}, fmt.Errorf("--redlion-type %q: %w", s, err)
	}
	// #nosec G115 -- ParseUint bitSize=16 bounds v to a uint16.
	return rlwrite.AllowedType{Type: uint16(v)}, nil
}

// buildRedLionHandler constructs the redlion (Crimson v3) write-gated
// proxy. Read opcodes always pass; a mutating (or dissector-
// unclassified) opcode is admitted only when the operator allowlisted
// its Type via --redlion-type.
func buildRedLionHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*rlwrite.WriteGatedHandler, error) {
	allowed := make([]rlwrite.AllowedType, 0, len(opts.redlionTypes))
	for _, raw := range opts.redlionTypes {
		a, err := parseRedLionType(raw)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, a)
	}
	return &rlwrite.WriteGatedHandler{
		Target:         opts.target,
		Allowed:        allowed,
		Deriver:        rt.Vault,
		Auditor:        rt.Auditor,
		SessionConfirm: c,
	}, nil
}

// buildDNP3Handler wires the DNP3 write-gated proxy from the same four
// allowlist flags the dry-run mints against (app-FCs, CROB scopes,
// link pins, link-layer primaries), so the confirm-token matches.
func buildDNP3Handler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*dnpwrite.WriteGatedHandler, error) {
	al, err := buildDNP3Allowlist(opts.dnp3AppFCs, opts.dnp3Links, opts.dnp3Controls, opts.dnp3Analogs, opts.dnp3Primaries)
	if err != nil {
		return nil, err
	}
	return &dnpwrite.WriteGatedHandler{
		Target:               opts.target,
		Allowed:              al.Control,
		AllowedAppFC:         al.AppFC,
		AllowedLink:          al.Links,
		AllowedControlOutput: al.ControlOutput,
		AllowedAnalogOutput:  al.AnalogOutput,
		Deriver:              rt.Vault,
		Auditor:              rt.Auditor,
		SessionConfirm:       c,
		OnIIN:                dnp3IINObserver(opts.target, rt),
		OnDecision:           dnp3GateDecisionObserver(opts.target, rt),
	}, nil
}

// parseSLMPDevices parses --slmp-device values (byte, decimal or
// 0x-hex) into the AllowedDevice list for Device Write Batch scoping.
func parseSLMPDevices(raw []string) ([]slmpwrite.AllowedDevice, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	devs := make([]slmpwrite.AllowedDevice, 0, len(raw))
	for _, s := range raw {
		v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 8)
		if err != nil {
			return nil, fmt.Errorf("--slmp-device %q: %w", s, err)
		}
		// #nosec G115 -- ParseUint bitSize=8 bounds v to a byte.
		devs = append(devs, slmpwrite.AllowedDevice{Code: byte(v)})
	}
	return devs, nil
}

// parseU32 parses a decimal or 0x-hex number into uint32.
func parseU32(s string) (uint32, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil // #nosec G115 -- ParseUint bitSize=32 bounds v to uint32
}

// parseCIPAttr parses one --cip-attr value: class=N;instance=N;attr=N
// (numbers decimal or 0x-hex). class is required. The MatchType is
// inferred: attr present -> exact; instance without attr -> class+
// instance; class only -> class-only.
func parseCIPAttr(s string) (enipwrite.AllowedAttribute, error) {
	var a enipwrite.AllowedAttribute
	var hasClass, hasInstance, hasAttr bool
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return a, fmt.Errorf("--cip-attr %q: want key=value, got %q", s, part)
		}
		val, err := parseU32(kv[1])
		if err != nil {
			return a, fmt.Errorf("--cip-attr %q: bad number %q: %w", s, kv[1], err)
		}
		switch strings.ToLower(strings.TrimSpace(kv[0])) {
		case "class":
			a.Class, hasClass = val, true
		case "instance":
			a.Instance, hasInstance = val, true
		case "attr", "attribute":
			a.Attribute, hasAttr = val, true
		default:
			return a, fmt.Errorf("--cip-attr %q: unknown key %q (want class/instance/attr)", s, kv[0])
		}
	}
	if !hasClass {
		return a, fmt.Errorf("--cip-attr %q: class is required", s)
	}
	switch {
	case hasAttr:
		a.MatchType = enipwrite.MatchExact
	case hasInstance:
		a.MatchType = enipwrite.MatchClassInstance
	default:
		a.MatchType = enipwrite.MatchClassOnly
	}
	return a, nil
}

// buildENIPHandler v1.35+. Wire-aware allowlist of CIP encapsulation
// command codes (--cip-command) plus an optional per-(class, instance,
// attribute) object-level allowlist (--cip-attr) that tightens the gate
// below the encapsulation command.
func buildENIPHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*enipwrite.WriteGatedHandler, error) {
	allowed := make([]enipwrite.AllowedCommand, 0, len(opts.cipCommands))
	for _, n := range opts.cipCommands {
		if n > 0xFFFF {
			return nil, fmt.Errorf("--cip-command %d: exceeds uint16 range (encapsulation Cmd is 16-bit)", n)
		}
		allowed = append(allowed, enipwrite.AllowedCommand{Cmd: uint16(n)})
	}
	attrs := make([]enipwrite.AllowedAttribute, 0, len(opts.cipAttrs))
	for _, s := range opts.cipAttrs {
		at, err := parseCIPAttr(s)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, at)
	}
	return &enipwrite.WriteGatedHandler{
		Target:            opts.target,
		Allowed:           allowed,
		AllowedAttributes: attrs,
		Deriver:           rt.Vault,
		Auditor:           rt.Auditor,
		SessionConfirm:    c,
	}, nil
}

// buildS7Handler v1.35+. Wire-aware allowlist of S7
// function codes (uint8). Each --s7-fc flag value is mapped
// 1:1 onto s7wire.FunctionCode.
func buildS7Handler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*s7write.WriteGatedHandler, error) {
	allowed := make([]s7write.AllowedFunction, 0, len(opts.s7Functions))
	for _, n := range opts.s7Functions {
		if n > 0xFF {
			return nil, fmt.Errorf("--s7-fc %d: exceeds uint8 range (S7 FC is 8-bit)", n)
		}
		allowed = append(allowed, s7write.AllowedFunction{FC: s7wire.FunctionCode(n)})
	}
	return &s7write.WriteGatedHandler{
		Target:         opts.target,
		Allowed:        allowed,
		Deriver:        rt.Vault,
		Auditor:        rt.Auditor,
		SessionConfirm: c,
	}, nil
}

func buildSIPHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) *sipwrite.WriteGatedHandler {
	allowed := make([]sipwrite.AllowedMethod, 0, len(opts.methods))
	for _, m := range opts.methods {
		allowed = append(allowed, sipwrite.AllowedMethod{Method: m})
	}
	prefixes := make([]sipwrite.AllowedToURIPrefix, 0, len(opts.toPrefixes))
	for _, p := range opts.toPrefixes {
		prefixes = append(prefixes, sipwrite.AllowedToURIPrefix{Prefix: p})
	}
	aors := make([]sipwrite.AllowedAOR, 0, len(opts.aors))
	for _, a := range opts.aors {
		aors = append(aors, sipwrite.AllowedAOR{AOR: a})
	}
	fromDomains := make([]sipwrite.AllowedFromDomain, 0, len(opts.fromDomains))
	for _, d := range opts.fromDomains {
		fromDomains = append(fromDomains, sipwrite.AllowedFromDomain{Domain: d})
	}
	return &sipwrite.WriteGatedHandler{
		Target:               opts.target,
		Allowed:              allowed,
		AllowedToURIPrefixes: prefixes,
		AllowedAORs:          aors,
		AllowedFromDomains:   fromDomains,
		TokenGeneration:      opts.tokenGeneration,
		Deriver:              rt.Vault,
		Auditor:              rt.Auditor,
		SessionConfirm:       c,
	}
}

func buildIAX2Handler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*iaxwrite.WriteGatedHandler, error) {
	allowed := make([]iaxwrite.AllowedSubclass, 0, len(opts.subclasses))
	for _, s := range opts.subclasses {
		sub, err := iaxSubclassByName(s)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, iaxwrite.AllowedSubclass{Subclass: sub})
	}
	return &iaxwrite.WriteGatedHandler{
		Target:          opts.target,
		Allowed:         allowed,
		TokenGeneration: opts.tokenGeneration,
		Deriver:         rt.Vault,
		Auditor:         rt.Auditor,
		SessionConfirm:  c,
	}, nil
}

func buildPBXHTTPHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*pbxwrite.WriteGatedHandler, error) {
	allowed := make([]pbxwrite.AllowedWrite, 0, len(opts.allowEntries))
	for _, e := range opts.allowEntries {
		aw, err := parseAllowEntry(e)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, aw)
	}
	return &pbxwrite.WriteGatedHandler{
		Target:          opts.target,
		Allowed:         allowed,
		TokenGeneration: opts.tokenGeneration,
		Deriver:         rt.Vault,
		Auditor:         rt.Auditor,
		SessionConfirm:  c,
	}, nil
}

func buildModbusHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*modwrite.WriteGatedHandler, error) {
	allowed, err := buildModbusAllowlist(opts)
	if err != nil {
		return nil, err
	}
	diag, err := buildModbusDiagAllowlist(opts)
	if err != nil {
		return nil, err
	}
	return &modwrite.WriteGatedHandler{
		Target:          opts.target,
		Allowed:         allowed,
		AllowedDiag:     diag,
		TokenGeneration: opts.tokenGeneration,
		Deriver:         rt.Vault,
		Auditor:         rt.Auditor,
		SessionConfirm:  c,
	}, nil
}

// buildModbusDiagAllowlist merges the --diag-subfunction CLI flags with
// the allow-file's diag_subfunctions entries into the flat list the
// gate binds into the session token. Read/counter sub-functions never
// belong here; only mutating (or reserved) sub-functions the operator
// deliberately authorised.
func buildModbusDiagAllowlist(opts proxyListenOpts) ([]mbwire.DiagSubFunction, error) {
	diag := make([]mbwire.DiagSubFunction, 0, len(opts.modbusDiagCLI)+len(opts.modbusDiagYAML))
	for _, raw := range opts.modbusDiagCLI {
		d, err := parseDiagSubFlag(raw)
		if err != nil {
			return nil, err
		}
		diag = append(diag, d)
	}
	diag = append(diag, opts.modbusDiagYAML...)
	return diag, nil
}

// buildModbusAllowlist merges the three input sources a proxy-
// listen session can carry: legacy --function FC list, the v1.12
// --write structured flags, and the allow-file's `writes:` YAML
// entries. Produces the flat []AllowedWrite the library expects.
func buildModbusAllowlist(opts proxyListenOpts) ([]modwrite.AllowedWrite, error) {
	allowed := make([]modwrite.AllowedWrite, 0,
		len(opts.functions)+len(opts.modbusWritesCLI)+len(opts.modbusWritesYAML))
	for _, f := range opts.functions {
		fc, err := parseByteFlag("--function", f)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, modwrite.AllowedWrite{FC: mbwire.FunctionCode(fc)})
	}
	for _, raw := range opts.modbusWritesCLI {
		w, err := parseModbusWriteFlag(raw)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, w)
	}
	for _, w := range opts.modbusWritesYAML {
		allowed = append(allowed, modwrite.AllowedWrite{
			Unit:      w.Unit,
			FC:        mbwire.FunctionCode(w.FC),
			StartAddr: w.Start,
			EndAddr:   w.End,
		})
	}
	// Reject a zero FC loudly here rather than let it reach the proxy
	// as a silent wildcard (L5): an fc: 0 row (blank/malformed YAML or
	// --function 0) authorises nothing, so it is an operator error.
	for _, a := range allowed {
		if a.FC == 0 {
			return nil, fmt.Errorf("modbus allowlist: an entry has fc=0, which is not a write function code; specify a write FC (5/6/15/16/22/23)")
		}
	}
	return allowed, nil
}

func buildOPCUAHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*opwrite.WriteGatedHandler, error) {
	allowed := make([]opwrite.AllowedService, 0, len(opts.services))
	for _, s := range opts.services {
		tid, err := parseUint16Flag("--service", s)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, opwrite.AllowedService{TypeID: tid})
	}
	nodeIDs, canonNodeIDs, err := parseNodeIDFlags(opts.nodeIDs)
	if err != nil {
		return nil, err
	}
	calls, err := parseCallMethodFlags(opts.callMethods)
	if err != nil {
		return nil, err
	}
	return &opwrite.WriteGatedHandler{
		Target:                  opts.target,
		Allowed:                 allowed,
		AllowedNodeIDs:          nodeIDs,
		AllowedCanonicalNodeIDs: canonNodeIDs,
		AllowedCallMethods:      calls,
		TokenGeneration:         opts.tokenGeneration,
		Deriver:                 rt.Vault,
		Auditor:                 rt.Auditor,
		SessionConfirm:          c,
	}, nil
}

// buildOPCUAHTTPSHandler wires the OPC UA HTTPS (Part 6 §7.4) write-gated
// proxy from the same allowlist flags as the opcua TCP gate. The gate
// classifies the bare UA-Binary POST body; the token is scoped to
// protocol "opcuahttps" so an opcua-TCP token does not authorise it.
func buildOPCUAHTTPSHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*uahttpswrite.WriteGatedHandler, error) {
	allowed := make([]opwrite.AllowedService, 0, len(opts.services))
	for _, s := range opts.services {
		tid, err := parseUint16Flag("--service", s)
		if err != nil {
			return nil, err
		}
		allowed = append(allowed, opwrite.AllowedService{TypeID: tid})
	}
	nodeIDs, canonNodeIDs, err := parseNodeIDFlags(opts.nodeIDs)
	if err != nil {
		return nil, err
	}
	calls, err := parseCallMethodFlags(opts.callMethods)
	if err != nil {
		return nil, err
	}
	return &uahttpswrite.WriteGatedHandler{
		Target:                  opts.target,
		Allowed:                 allowed,
		AllowedNodeIDs:          nodeIDs,
		AllowedCanonicalNodeIDs: canonNodeIDs,
		AllowedCallMethods:      calls,
		TokenGeneration:         opts.tokenGeneration,
		Deriver:                 rt.Vault,
		Auditor:                 rt.Auditor,
		SessionConfirm:          c,
	}, nil
}

func buildBACnetHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*bacwrite.WriteGatedHandler, error) {
	allowed, err := buildBACnetServiceList(opts.serviceChoices)
	if err != nil {
		return nil, err
	}
	parsed, err := parseBACnetProxyOpts(opts)
	if err != nil {
		return nil, err
	}
	return &bacwrite.WriteGatedHandler{
		Target:                       opts.target,
		Allowed:                      allowed,
		AllowedObjects:               parsed.objs,
		AllowedDeleteObjects:         parsed.delObjs,
		AllowedCreateObjects:         parsed.creObjs,
		AllowedCreateObjectInstances: parsed.creObjInst,
		AllowedReinitStates:          parsed.reiSts,
		AllowedDCCStates:             parsed.dccSts,
		AllowedLSOOperations:         parsed.lsoOps,
		AllowedLSOTargets:            parsed.lsoTargets,
		AllowedAtomicWriteFiles:      parsed.awfFiles,
		AllowedListElements:          parsed.listEls,
		TokenGeneration:              opts.tokenGeneration,
		Deriver:                      rt.Vault,
		Auditor:                      rt.Auditor,
		SessionConfirm:               c,
	}, nil
}

// buildBACnetServiceList parses --service-choice values into
// AllowedService entries. Extracted from buildBACnetHandler so
// the latter stays under the funlen threshold.
func buildBACnetServiceList(in []uint) ([]bacwrite.AllowedService, error) {
	out := make([]bacwrite.AllowedService, 0, len(in))
	for _, s := range in {
		sc, err := parseByteFlag("--service-choice", s)
		if err != nil {
			return nil, err
		}
		out = append(out, bacwrite.AllowedService{ServiceChoice: sc})
	}
	return out, nil
}

// parsedBACnetProxyOpts holds the parsed per-service-dimension
// allowlists for buildBACnetHandler. Pulled into its own struct
// so the parser helper can return them all without growing the
// signature past readability.
type parsedBACnetProxyOpts struct {
	objs       []bacwrite.AllowedObject
	delObjs    []bacwrite.AllowedDeleteObject
	creObjs    []bacwrite.AllowedCreateObject
	creObjInst []bacwrite.AllowedCreateObjectInstance
	reiSts     []bacwrite.AllowedReinitState
	dccSts     []bacwrite.AllowedDCCState
	lsoOps     []bacwrite.AllowedLSOOperation
	lsoTargets []bacwrite.AllowedLSOTarget
	awfFiles   []bacwrite.AllowedAtomicWriteFile
	listEls    []bacwrite.AllowedListElement
}

// parseBACnetProxyOpts parses every per-service-dimension flag
// from the proxy listen opts struct and returns them bundled.
// Extracted from buildBACnetHandler so the latter stays under
// the funlen threshold (v1.16 chunk 3 added the LSOTargets
// dimension which pushed it over).
func parseBACnetProxyOpts(opts proxyListenOpts) (parsedBACnetProxyOpts, error) {
	var p parsedBACnetProxyOpts
	var err error
	if p.objs, err = parseBACnetObjectFlags(opts.bacnetObjects); err != nil {
		return p, err
	}
	if p.delObjs, err = parseBACnetDeleteObjectFlags(opts.bacnetDeleteObjects); err != nil {
		return p, err
	}
	if p.creObjs, err = parseBACnetCreateObjectTypes(opts.bacnetCreateObjectTypes); err != nil {
		return p, err
	}
	if p.creObjInst, err = parseBACnetCreateObjectInstanceFlags(opts.bacnetCreateObjectInstances); err != nil {
		return p, err
	}
	if p.reiSts, err = parseBACnetReinitStates(opts.bacnetReinitStates); err != nil {
		return p, err
	}
	if p.dccSts, err = parseBACnetDCCStates(opts.bacnetDCCStates); err != nil {
		return p, err
	}
	if p.lsoOps, err = parseBACnetLSOOps(opts.bacnetLSOOps); err != nil {
		return p, err
	}
	if p.lsoTargets, err = parseBACnetLSOTargetFlags(opts.bacnetLSOTargets); err != nil {
		return p, err
	}
	if p.awfFiles, err = parseBACnetAWFFiles(opts.bacnetAWFFiles); err != nil {
		return p, err
	}
	if p.listEls, err = parseBACnetListElementFlags(opts.bacnetListElements); err != nil {
		return p, err
	}
	return p, nil
}

// buildCWMPHandler wires opts.rpcs onto a CWMP WriteGatedHandler.
// Read-only / protocol-flow RPCs are hardcoded in the library's
// alwaysSafeRPCs set and don't need to pass through here, the
// operator only supplies the write-capable RPCs they want to
// authorise (SetParameterValues, Reboot, Download, etc.).
func buildCWMPHandler(opts proxyListenOpts, rt *offensiveRuntime, c confirm.Confirm) (*cwmpwrite.WriteGatedHandler, error) {
	allowed := make([]cwmpwrite.AllowedRPC, 0, len(opts.rpcs))
	for _, r := range opts.rpcs {
		allowed = append(allowed, cwmpwrite.AllowedRPC{Name: r})
	}
	paths := make([]cwmpwrite.AllowedParameterPath, 0, len(opts.paramPrefixes))
	for _, p := range opts.paramPrefixes {
		paths = append(paths, cwmpwrite.AllowedParameterPath{Prefix: p})
	}
	firmware, err := parseCWMPFirmwareFlags(opts.cwmpFirmware)
	if err != nil {
		return nil, err
	}
	return &cwmpwrite.WriteGatedHandler{
		Target:                opts.target,
		Allowed:               allowed,
		AllowedParameterPaths: paths,
		AllowedFirmware:       firmware,
		TokenGeneration:       opts.tokenGeneration,
		// v1.15 chunk 1: passive observer for the CPE → ACS
		// TransferComplete RPC. Operators see the firmware-push
		// outcome alongside their dry-run authorisation in the
		// proxy log stream.
		// v1.19 chunk 3: when --verify-firmware-on-complete is
		// set, wrap the default observer with the verifying
		// variant that spawns the async re-fetch.
		OnTransferComplete: chooseTransferCompleteObserver(opts, rt),
		Deriver:            rt.Vault,
		Auditor:            rt.Auditor,
		SessionConfirm:     c,
	}, nil
}

// chooseTransferCompleteObserver returns the default observer
// when --verify-firmware-on-complete is off (v1.15 chunk 1
// behaviour), or the verifying wrapper when it's on (v1.19
// chunk 3). Extracted to keep buildCWMPHandler under funlen.
func chooseTransferCompleteObserver(opts proxyListenOpts, rt *offensiveRuntime) cwmpwrite.TransferCompleteObserver {
	if opts.cwmpVerifyFirmwareOnComplete {
		return verifyingTransferCompleteObserver(opts.target, rt, opts.cwmpVerifyFirmwareTimeout)
	}
	return defaultTransferCompleteObserver(opts.target)
}

// defaultTransferCompleteObserver writes a structured stderr
// log line for each TransferComplete envelope seen by the
// CWMP gate. Format mirrors the existing ElSereno operator
// stream: TIMESTAMP level=info msg=cwmp_transfer_complete
// target=... outcome=... command_key=... fault_code=... ...
//
// v1.16 chunk 1 enrichment: when the gate resolves the prior
// Download authorisation that started this transfer, the log
// line carries `outcome=succeeded|failed` plus
// `download_url=` + `allowlist_sha256=` cross-references.
// When no matching authorisation is found,
// `outcome=orphan_complete|orphan_fault` and the cross-ref
// fields are empty, operators should alert on orphan rows.
//
// Lightweight on purpose, runs synchronously on the proxy
// request goroutine. Operators wanting structured ingest
// should pipe stderr through their existing zerolog/loki/etc.
// pipeline.
func defaultTransferCompleteObserver(target string) cwmpwrite.TransferCompleteObserver {
	return func(f cwmpwrite.TransferCompleteFields) {
		var (
			downloadURL string
			allowSHA256 string
			authoredAt  string
		)
		if f.Authorisation != nil {
			downloadURL = f.Authorisation.DownloadURL
			allowSHA256 = f.Authorisation.AllowlistSHA256
			authoredAt = f.Authorisation.AuthorisedAt.Format(time.RFC3339Nano)
		}
		fmt.Fprintf(os.Stderr,
			"%s level=info msg=cwmp_transfer_complete target=%q outcome=%s command_key=%q fault_code=%q fault_string=%q start=%q complete=%q download_url=%q allowlist_sha256=%q authorised_at=%q\n",
			time.Now().UTC().Format(time.RFC3339Nano),
			target, f.Outcome(), f.CommandKey, f.FaultCode, f.FaultString,
			f.StartTime, f.CompleteTime,
			downloadURL, allowSHA256, authoredAt,
		)
	}
}

// parseByteFlag validates that a --function / --service-choice
// value fits in a uint8.
func parseByteFlag(name string, v uint) (uint8, error) {
	if v > 0xFF {
		return 0, fmt.Errorf("%s %s: must be 0-255", name, strconv.FormatUint(uint64(v), 10))
	}
	return uint8(v), nil
}

// parseUint16Flag validates that a --service value fits in a uint16.
func parseUint16Flag(name string, v uint) (uint16, error) {
	if v > 0xFFFF {
		return 0, fmt.Errorf("%s %s: must be 0-65535", name, strconv.FormatUint(uint64(v), 10))
	}
	return uint16(v), nil
}

// authoriseHandler calls Authorise on the plugin's handler. All
// gated handlers share the Authorise(ctx) shape.
func authoriseHandler(ctx context.Context, h gatedProxyHandler) error {
	return h.Authorise(ctx)
}

// _ ensure iaxwire is referenced so the import isn't dropped on
// refactors (it's implicitly used via iaxSubclassByName).
var _ = iaxwire.IAXNew

// attachRecorder threads the open Recorder onto the concrete
// handler's Recorder field. Returns true if the plugin supports
// recording. v1.30 chunk 1 wired the 7 default plugins; v1.30
// chunk 1 also wired pcworx + mms + enip + s7 (the recorder
// fields exist on those types since v1.28 chunk 3 / v1.30
// chunk 1), so v1.35 chunk 1 just adds the type-switch arms.
//
// We type-switch rather than extending the gatedProxyHandler
// interface because the interface should stay narrow (Authorise
// + Handle), recording is an orthogonal capture concern.
func attachRecorder(h gatedProxyHandler, rec *replay.Recorder) bool {
	switch t := h.(type) {
	case *sipwrite.WriteGatedHandler:
		t.Recorder = rec
	case *iaxwrite.WriteGatedHandler:
		t.Recorder = rec
	case *pbxwrite.WriteGatedHandler:
		t.Recorder = rec
	case *modwrite.WriteGatedHandler:
		t.Recorder = rec
	case *opwrite.WriteGatedHandler:
		t.Recorder = rec
	case *uahttpswrite.WriteGatedHandler:
		t.Recorder = rec
	case *bacwrite.WriteGatedHandler:
		t.Recorder = rec
	case *cwmpwrite.WriteGatedHandler:
		t.Recorder = rec
	case *pcworxwrite.WriteGatedHandler:
		t.Recorder = rec
	case *mmswrite.WriteGatedHandler:
		t.Recorder = rec
	case *enipwrite.WriteGatedHandler:
		t.Recorder = rec
	case *s7write.WriteGatedHandler:
		t.Recorder = rec
	default:
		return false
	}
	return true
}
