//go:build !mini

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"local/elsereno/internal/config"
	"local/elsereno/internal/core"
	"local/elsereno/internal/creds"
	"local/elsereno/internal/netutil"
	"local/elsereno/internal/repo"
	"local/elsereno/internal/scanorch"
	"local/elsereno/internal/scope"
	"local/elsereno/internal/telemetry"
	"local/elsereno/internal/web"
	"local/elsereno/internal/web/auth"
	"local/elsereno/internal/web/handlers"
	"local/elsereno/internal/web/stream"
)

func newServeCmd() *cobra.Command {
	var opts serveOpts
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the HTTP dashboard + /api/v1",
		Long: "serve binds the HTTP server. It requires an initialised " +
			"vault (ADR-017) because the CSRF key is pre-derived from the " +
			"master key via HKDF for the not-yet-wired cookie/CSRF " +
			"middleware (PITF-087); auth today is Bearer-token only. " +
			"Non-loopback binds additionally require --tls-cert, " +
			"--tls-key, and --i-know-what-im-doing.\n\n" + serveScanPaceHelp,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServe(cmd, opts)
		},
	}
	cmd.Flags().StringVar(&opts.addr, "addr", "", "bind address (default 127.0.0.1:8787)")
	cmd.Flags().StringVar(&opts.tlsCert, "tls-cert", "", "TLS certificate (required for non-loopback)")
	cmd.Flags().StringVar(&opts.tlsKey, "tls-key", "", "TLS key (required for non-loopback)")
	cmd.Flags().BoolVar(&opts.iKnow, "i-know-what-im-doing", false, "acknowledge a non-loopback bind")
	cmd.Flags().StringVar(&opts.scanStore, "scan-store", "off",
		"scan-orchestration backend: off (disabled, 503), memory (in-process, lost on restart), db (postgres-persistent, requires DATABASE_URL)")
	cmd.Flags().IntVar(&opts.scanPool, "scan-pool", 2,
		"concurrent scan-job workers (clamped to [1, 64])")
	cmd.Flags().StringVar(&opts.scopePath, "scope", "",
		"path to scope.yaml; when set, scan-job targets outside its ranges or ports are dropped before dialling and plugins outside its protocols do not run, as in elsereno scan --scope")
	cmd.Flags().IntVar(&opts.auditRetentionDays, "audit-retention-days", 0,
		"schedule-audit retention in days; 0 = disabled, >0 spawns a daily pruner (v1.87+)")
	addPassphraseFileFlag(cmd, &opts.passphraseFile)
	addPacingFlags(cmd, &opts.pacingFlags)
	return cmd
}

type serveOpts struct {
	addr            string
	tlsCert, tlsKey string
	iKnow           bool
	passphraseFile  string
	// scanStore selects the scanorch.Store backend: off | memory | db.
	scanStore string
	// scanPool sets the worker pool concurrency.
	scanPool int
	// scopePath points at a scope.yaml; when set, scan-job targets
	// outside scope are rejected before dialling, same as the CLI's
	// `elsereno scan --scope`. Empty means no scope guardrail.
	scopePath string
	// auditRetentionDays (v1.87+) controls the background
	// pruner. Zero (default) disables it; positive values
	// spawn a daily AuditPruner that deletes audit events
	// older than the configured days.
	auditRetentionDays int
	// scanner is the config's scanner section (concurrency caps),
	// filled in by runServe.
	scanner config.ScannerConfig
	// pacingFlags and pace are the scan jobs' pace: the same flags
	// and resolver as scan (serve_pacing.go).
	pacingFlags pacingFlags
	pace        pacing
}

// enforceBindScope applies binds.allow from --scope: serve may bind only
// an address the scope lists (PITF-098). No --scope, or an empty
// binds.allow, allows any bind.
func enforceBindScope(opts serveOpts) error {
	if opts.scopePath == "" {
		return nil
	}
	sc, err := scope.Load(opts.scopePath)
	if err != nil {
		return fail(core.ExitConfig, err)
	}
	if err := sc.CheckBind(opts.addr); err != nil {
		return fail(core.ExitNoPerm, err)
	}
	return nil
}

// validateBindSecurity refuses a network-facing bind that lacks TLS or
// real auth. A non-loopback bind requires --tls-cert/--tls-key and the
// explicit --i-know-what-im-doing, and OIDC must be enabled: in DEV
// mode the operator identity comes from the spoofable X-Operator
// header, so exposing the API to the network without OIDC is fail-open.
func validateBindSecurity(opts serveOpts, oidcEnabled bool) error {
	if isLoopbackAddr(opts.addr) {
		return nil
	}
	if opts.tlsCert == "" || opts.tlsKey == "" || !opts.iKnow {
		return fmt.Errorf("non-loopback bind %q requires --tls-cert, --tls-key and --i-know-what-im-doing", opts.addr)
	}
	if !oidcEnabled {
		return fmt.Errorf("non-loopback bind %q requires OIDC auth (cfg.Auth.OIDC); refusing to serve the API with the spoofable X-Operator dev header", opts.addr)
	}
	return nil
}

func runServe(cmd *cobra.Command, opts serveOpts) error {
	cfg, _, err := loadConfig()
	if err != nil {
		return fail(core.ExitConfig, err)
	}
	// Dashboard scans honour the same concurrency caps and pacing
	// profiles as scan, resolved before anything else starts.
	if err := opts.resolveScanPace(cmd, cfg.Scanner); err != nil {
		return err
	}
	v, err := unlockVault(cmd, opts.passphraseFile)
	if err != nil {
		return err
	}
	// Zeroize the vault master key when serve returns, including the
	// graceful-shutdown path: the first SIGINT/SIGTERM cancels the
	// command context (main.go NotifyContext), ExecuteContext unwinds,
	// and this defer runs. The second-signal hard-exit path skips
	// defers, so main.go purges all memguard buffers there instead.
	defer v.Lock()

	if opts.addr == "" {
		opts.addr = "127.0.0.1:8787"
	}
	if err := validateBindSecurity(opts, cfg.Auth.OIDC.Enabled()); err != nil {
		return fail(core.ExitUsage, err)
	}
	if err := enforceBindScope(opts); err != nil {
		return err
	}

	// Optional DB pool for the /api/v1/findings, /runs, /triage
	// endpoints (v1.2 chunk 1b). If DATABASE_URL isn't set, the
	// pool is nil and those endpoints return 503, serve still
	// runs.
	pool := maybeOpenPool(cmd, cfg)
	if pool != nil {
		defer pool.Close()
	}

	// v1.63: build the SSE broadcaster up-front so the scan-
	// orchestration wrapper can publish state-change events on
	// the same bus the dashboard listens to.
	broadcaster := stream.New(128)

	scanStore, scheduleStore, auditStore, stopScan, scanErr := buildScanAndSchedule(cmd.Context(), opts, pool, broadcaster)
	if scanErr != nil {
		return fail(core.ExitUsage, scanErr)
	}
	defer stopScan()

	srvOpts := buildWebOptions(opts, cfg, v, pool, scanStore, scheduleStore, auditStore, broadcaster)
	srv, err := web.NewServer(srvOpts)
	if err != nil {
		return fail(core.ExitSoftware, err)
	}

	stopAuditTail := startAuditTail(cmd.Context(), srv)
	defer stopAuditTail()

	_, _ = fmt.Fprintf(os.Stderr, "elsereno serve: listening on %s\n", opts.addr)
	// v2.59: surface auth mode at startup so operators
	// don't deploy with "thought I configured OIDC" foot-
	// guns. Dev mode (X-Operator) is the back-compat default.
	if cfg.Auth.OIDC.Enabled() {
		_, _ = fmt.Fprintf(os.Stderr,
			"elsereno serve: OIDC enforcement ENABLED (issuer=%s aud=%s)\n",
			cfg.Auth.OIDC.Issuer, cfg.Auth.OIDC.Audience)
	} else {
		_, _ = fmt.Fprintln(os.Stderr,
			"elsereno serve: auth in DEV mode (X-Operator header; no OIDC)")
	}
	_, _ = fmt.Fprintln(os.Stderr, rateLimitBanner(cfg.Web))
	if err := srv.Run(cmd.Context()); err != nil &&
		!errors.Is(err, http.ErrServerClosed) && !errors.Is(err, context.Canceled) {
		return fail(core.ExitSoftware, err)
	}
	return nil
}

// rateLimitBanner states the request caps serve enforces (PITF-100), so
// an operator who changed or zeroed them sees it at startup.
func rateLimitBanner(w config.WebConfig) string {
	limit := func(n int, extra string) string {
		if n <= 0 {
			return "off"
		}
		return fmt.Sprintf("%d/min%s", n, extra)
	}
	return fmt.Sprintf("elsereno serve: rate limits per IP %s, per token %s",
		limit(w.RateLimitPerMinIP, " (loopback exempt)"), limit(w.RateLimitPerMinToken, ""))
}

// buildWebOptions assembles the web.Options struct from the
// runServe scope. Splitting this out keeps runServe's
// cyclomatic complexity below the linter's 15-branch ceiling.
func buildWebOptions(opts serveOpts, cfg config.Config, v *creds.Vault, pool *pgxpool.Pool, scanStore scanorch.Store, scheduleStore scanorch.ScheduleStore, auditStore scanorch.ScheduleAuditStore, broadcaster *stream.Broadcaster) web.Options {
	out := web.Options{
		Addr:               opts.addr,
		Version:            version,
		Web:                cfg.Web,
		Vault:              v,
		TLSCert:            opts.tlsCert,
		TLSKey:             opts.tlsKey,
		ScanStore:          scanStore,
		ScheduleStore:      scheduleStore,
		ScheduleAuditStore: auditStore,
		Broadcaster:        broadcaster,
		// Web carries rate_limit_per_min_ip/token; NewServer builds the
		// limiter from it (PITF-100), the path its wiring test covers.
	}
	if pool != nil {
		out.Querier = pool
		// v2.58: wire the pgxpool through a PoolStatter shim
		// so /api/v1/health/pool exposes runtime stats. Shim
		// adapts pgxpool.Stat (a *pgxpool.Stat) into the local
		// handlers.PoolStat shape per its public methods.
		out.PoolStatter = &pgxpoolStatter{pool: pool}
	}
	// v2.59: when cfg.Auth.OIDC is fully configured, wire the
	// verifier. Footgun-safe, partial config (Enabled()==
	// false) falls through to nil → back-compat dev mode.
	if cfg.Auth.OIDC.Enabled() {
		out.AuthVerifier = auth.NewVerifier(
			cfg.Auth.OIDC.Issuer,
			cfg.Auth.OIDC.Audience,
			cfg.Auth.OIDC.JWKSURL,
		)
	}
	// v2.60: mount /metrics. We register the pool collector on
	// the global Metrics registry first (when a pool exists)
	// so the elsereno_pool_* gauges show up alongside the
	// pre-v2.55 counters/histograms.
	out.MetricsHandler = buildMetricsHandler(out.PoolStatter)
	return out
}

// buildMetricsHandler (v2.60+) returns the Prometheus handler
// for /metrics. Registers any deployment-specific collectors
// onto the global telemetry registry first.
func buildMetricsHandler(stat handlers.PoolStatter) http.Handler {
	m := telemetry.Global()
	if stat != nil {
		// Adapt handlers.PoolStat (web-facing JSON shape) into
		// telemetry.PoolStat (Prometheus-facing, same fields,
		// different struct so each package stays dep-light).
		collector := telemetry.NewPoolCollector(&handlersToTelemetryStat{src: stat})
		// MustRegister panics on duplicate registration; in
		// production cmd_serve runs once per process, so re-
		// registration is impossible. Tests that construct
		// multiple serve options would need a fresh telemetry
		// registry; out of scope here.
		_ = m.Registry().Register(collector)
	}
	return m.Handler()
}

// handlersToTelemetryStat (v2.60+) bridges the two PoolStat
// shapes. Both packages declare their own struct so neither
// pulls a heavy dep on the other.
type handlersToTelemetryStat struct {
	src handlers.PoolStatter
}

func (h *handlersToTelemetryStat) Stat() *telemetry.PoolStat {
	s := h.src.Stat()
	if s == nil {
		return nil
	}
	return &telemetry.PoolStat{
		AcquireCount:            s.AcquireCount,
		AcquireDurationNS:       int64(s.AcquireDuration),
		AcquiredConns:           s.AcquiredConns,
		CanceledAcquireCount:    s.CanceledAcquireCount,
		ConstructingConns:       s.ConstructingConns,
		EmptyAcquireCount:       s.EmptyAcquireCount,
		IdleConns:               s.IdleConns,
		MaxConns:                s.MaxConns,
		TotalConns:              s.TotalConns,
		NewConnsCount:           s.NewConnsCount,
		MaxLifetimeDestroyCount: s.MaxLifetimeDestroyCount,
		MaxIdleDestroyCount:     s.MaxIdleDestroyCount,
	}
}

// pgxpoolStatter (v2.58+) adapts a *pgxpool.Pool to the
// handlers.PoolStatter interface. Single Stat() call per scrape;
// no caching needed (pgxpool.Pool.Stat() is cheap, it builds
// a fresh struct from atomic counters on each call).
type pgxpoolStatter struct {
	pool *pgxpool.Pool
}

// Stat reads the live pgxpool snapshot + projects it into the
// handlers.PoolStat shape. nil pool → nil stat (handler 503s).
func (p *pgxpoolStatter) Stat() *handlers.PoolStat {
	if p == nil || p.pool == nil {
		return nil
	}
	s := p.pool.Stat()
	if s == nil {
		return nil
	}
	return &handlers.PoolStat{
		AcquireCount:            s.AcquireCount(),
		AcquireDuration:         s.AcquireDuration(),
		AcquiredConns:           s.AcquiredConns(),
		CanceledAcquireCount:    s.CanceledAcquireCount(),
		ConstructingConns:       s.ConstructingConns(),
		EmptyAcquireCount:       s.EmptyAcquireCount(),
		IdleConns:               s.IdleConns(),
		MaxConns:                s.MaxConns(),
		TotalConns:              s.TotalConns(),
		NewConnsCount:           s.NewConnsCount(),
		MaxLifetimeDestroyCount: s.MaxLifetimeDestroyCount(),
		MaxIdleDestroyCount:     s.MaxIdleDestroyCount(),
	}
}

// buildScanAndSchedule wraps buildScanOrchestrator with the
// v1.70 schedule-store + scheduler goroutine. Returns a stop
// closure that the caller defers, handles both the worker
// pool Stop and the scan-store cleanup. Splitting this out
// keeps runServe under the gocyclo 15-branch ceiling.
//
// v1.71: when --scan-store=db, the schedule store is also
// DB-backed so schedules survive serve restart. memory mode
// keeps the in-memory schedule store (matches the single-
// process scan-store choice).
func buildScanAndSchedule(ctx context.Context, opts serveOpts, pool *pgxpool.Pool, broadcaster *stream.Broadcaster) (scanorch.Store, scanorch.ScheduleStore, scanorch.ScheduleAuditStore, func(), error) {
	scanStore, scanPool, err := buildScanOrchestrator(ctx, opts, pool, broadcaster)
	if err != nil {
		return nil, nil, nil, func() {}, err
	}
	stop := func() {
		if scanPool != nil {
			scanPool.Stop()
		}
	}
	if scanStore == nil {
		// scan-store=off → no scheduler.
		return nil, nil, nil, stop, nil
	}
	var (
		scheduleStore scanorch.ScheduleStore
		auditStore    scanorch.ScheduleAuditStore
	)
	if opts.scanStore == "db" && pool != nil {
		scheduleStore = scanorch.NewDBScheduleStore(pool)
		// v1.84: DB-backed audit store survives serve
		// restart, matching the schedule store's durability.
		auditStore = scanorch.NewDBScheduleAuditStore(pool)
		// v2.26: PG-backed Idempotency-Key cache. Multi-
		// process serve deployments now share replay state.
		// Operators running --scan-store=memory keep the
		// in-memory cache (per-process; documented).
		handlers.SetDefaultIdempotencyCache(handlers.NewPGIdempotencyCache(pool))
	} else {
		scheduleStore = scanorch.NewMemoryScheduleStore()
		// v1.84: memory-mode audit lives only for the
		// process lifetime, matches scan-store=memory
		// semantics.
		auditStore = scanorch.NewMemoryScheduleAuditStore()
	}
	startScheduler(ctx, scheduleStore, scanStore)
	// v1.87: optional background audit pruner. Disabled
	// (default) keeps the v1.86 behaviour where operators
	// curl DELETE /api/v1/schedules/audit manually.
	//
	// v1.89: pass scheduleStore so the pruner can honour
	// per-schedule audit_retention_days overrides. Nil
	// scheduleStore (shouldn't happen in serve, but defensive)
	// → pruner falls back to v1.87 global-only behaviour.
	if opts.auditRetentionDays > 0 {
		startAuditPruner(ctx, auditStore, scheduleStore, opts.auditRetentionDays)
	}
	return scanStore, scheduleStore, auditStore, stop, nil
}

// startAuditPruner (v1.87+) spawns the background goroutine
// that enforces audit retention. The pruner clamps its own
// retention + interval; we just translate days → duration
// and wire the OnPrune/OnError callbacks to stderr.
//
// v1.89: scheduleStore is wired in so the pruner can resolve
// per-schedule AuditRetentionDays overrides on each tick. nil
// is tolerated (falls back to global-only retention).
func startAuditPruner(ctx context.Context, auditStore scanorch.ScheduleAuditStore, scheduleStore scanorch.ScheduleStore, days int) {
	if auditStore == nil || days <= 0 {
		return
	}
	pruner := &scanorch.AuditPruner{
		AuditStore:      auditStore,
		ScheduleStore:   scheduleStore,
		RetentionPeriod: time.Duration(days) * 24 * time.Hour,
		Interval:        24 * time.Hour,
		// v1.90: enable cross-process serialisation when the
		// audit store supports advisory locking (PG). Memory
		// store doesn't implement AdvisoryLockedAuditStore, so
		// the pruner falls back to non-locked semantics
		// silently. Multi-process serve against a shared DB
		// will see only one instance prune per cutoff;
		// OnLockSkipped logs the skip from the other
		// instances.
		AdvisoryLockKey: scanorch.AuditPrunerLockKey,
		// v1.91: wire pruner outcomes into Prometheus alongside
		// the existing stderr logging. Operators can graph the
		// "acquired vs skipped_lock vs error" mix to see if the
		// v1.90 advisory lock is keeping replicas in line + the
		// "events_deleted_total" rate to detect retention drift.
		OnPrune: func(count int64, cutoff time.Time) {
			_, _ = fmt.Fprintf(os.Stderr,
				"elsereno serve: audit pruner deleted %d events older than %s\n",
				count, cutoff.Format(time.RFC3339))
			m := telemetry.Global()
			m.AuditPrunerRunsTotal.WithLabelValues("acquired").Inc()
			if count > 0 {
				m.AuditPrunerEventsDeletedTotal.Add(float64(count))
			}
		},
		OnError: func(err error) {
			_, _ = fmt.Fprintf(os.Stderr,
				"elsereno serve: audit pruner error: %v\n", err)
			telemetry.Global().AuditPrunerRunsTotal.WithLabelValues("error").Inc()
		},
		OnLockSkipped: func(key int64) {
			_, _ = fmt.Fprintf(os.Stderr,
				"elsereno serve: audit pruner skipped tick, advisory lock %d held by another instance\n", key)
			telemetry.Global().AuditPrunerRunsTotal.WithLabelValues("skipped_lock").Inc()
		},
		// v1.94: tick duration histogram. Observed on every tick
		// regardless of outcome, operators graphing p99 see the
		// blended distribution of "got lock + did work" vs.
		// "skipped" vs. "errored".
		OnTick: func(d time.Duration) {
			telemetry.Global().AuditPrunerTickDurationSeconds.Observe(d.Seconds())
		},
	}
	go func() {
		if err := pruner.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			_, _ = fmt.Fprintf(os.Stderr,
				"elsereno serve: audit pruner exited: %v\n", err)
		}
	}()
}

// startScheduler spawns the v1.70 Scheduler goroutine. Tied to
// ctx cancellation tears it down cleanly. Errors during a
// fire are logged to stderr; the next tick re-evaluates the
// schedule, so a transient Submit failure isn't fatal.
func startScheduler(ctx context.Context, schedStore scanorch.ScheduleStore, scanStore scanorch.Store) {
	announceEnabledSchedules(ctx, os.Stderr, schedStore)
	sc := &scanorch.Scheduler{
		ScheduleStore: schedStore,
		ScanStore:     scanStore,
		OnFire: func(scheduleID string, job scanorch.Job) {
			_, _ = fmt.Fprintf(os.Stderr,
				"elsereno serve: scheduler fired %s → job %s\n",
				scheduleID, job.ID)
		},
		OnFireError: func(scheduleID string, err error) {
			_, _ = fmt.Fprintf(os.Stderr,
				"elsereno serve: scheduler fire error (sched %s): %v\n",
				scheduleID, err)
		},
	}
	go func() {
		if err := sc.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			_, _ = fmt.Fprintf(os.Stderr,
				"elsereno serve: scheduler exited: %v\n", err)
		}
	}()
}

// announceEnabledSchedules tells the operator on start how many
// schedules will fire. Since 2026-10-17 a fire is a real scan; before,
// the job stayed queued (PITF-094). A failed listing prints nothing:
// the scheduler reports it on its first tick.
func announceEnabledSchedules(ctx context.Context, w io.Writer, schedStore scanorch.ScheduleStore) {
	list, err := schedStore.List(ctx)
	if err != nil {
		return
	}
	n := 0
	for _, s := range list {
		if s.Enabled {
			n++
		}
	}
	switch {
	case n == 1:
		_, _ = fmt.Fprintln(w, "elsereno serve: 1 enabled schedule runs a real scan each time it is due; the first tick fires it if it is already due")
	case n > 1:
		_, _ = fmt.Fprintf(w,
			"elsereno serve: %d enabled schedules run a real scan each time they are due; the first tick fires every one already due\n", n)
	}
}

// startAuditTail spins up the audit-file tailer so offensive
// verbs (which run in a separate process and append to
// ~/.elsereno/audit.jsonl) light up the dashboard's live feed.
// Best-effort: a missing home dir or unreadable audit path
// just means the feed stays quiet for audit events, it does
// NOT block `serve` startup. Returns a stop func that cancels
// the tail goroutine.
func startAuditTail(parent context.Context, srv *web.Server) func() {
	tailCtx, cancelTail := context.WithCancel(parent)
	if path, derr := dashboardAuditPath(); derr == nil {
		go func() {
			_ = stream.TailAudit(tailCtx, srv.Broadcaster(), path, 0)
		}()
	}
	return cancelTail
}

// buildScanOrchestrator constructs the scanorch.Store + Worker
// pool selected by `--scan-store`. Returns (nil, nil, nil) when
// the operator chose `off`: APIV1Deps.ScanStore stays nil and
// /api/v1/scans/ surfaces 503.
//
// db requires a non-nil pgxpool.Pool from maybeOpenPool. memory
// works regardless of DB state (handy for dev runs without
// DATABASE_URL).
//
// v1.63: the chosen store is wrapped with a stream.BroadcastingStore
// so every successful Submit / Transition publishes a
// scan_state_change event on the supplied broadcaster. The same
// wrapped store goes to BOTH the REST handler (APIV1Deps) AND
// the worker pool, so transitions from operator-driven REST
// calls (Submit, Cancel) AND from the worker (Running →
// Completed) all flow through the SSE bus.
func buildScanOrchestrator(ctx context.Context, opts serveOpts, pool *pgxpool.Pool, broadcaster *stream.Broadcaster) (scanorch.Store, *scanorch.Pool, error) {
	var inner scanorch.Store
	switch opts.scanStore {
	case "", "off":
		return nil, nil, nil
	case "memory":
		inner = scanorch.NewMemoryStore()
		_, _ = fmt.Fprintf(os.Stderr,
			"elsereno serve: scan-store=memory; pool=%d (jobs lost on restart)\n", opts.scanPool)
	case "db":
		if pool == nil {
			return nil, nil, fmt.Errorf("--scan-store=db requires DATABASE_URL to be set so the DB pool is open")
		}
		inner = scanorch.NewDBStore(pool)
		_, _ = fmt.Fprintf(os.Stderr,
			"elsereno serve: scan-store=db; pool=%d (jobs survive restart; queued ones from before this start do not run)\n", opts.scanPool)
	default:
		return nil, nil, fmt.Errorf("--scan-store: unknown value %q (off | memory | db)", opts.scanStore)
	}
	// Load the scope guardrail once at startup so a malformed
	// scope.yaml fails serve fast (fail-closed) instead of silently
	// letting out-of-scope scans through. A nil scope (no --scope) is
	// a pass-through in the runner.
	sc, err := scope.Load(opts.scopePath)
	if err != nil {
		return nil, nil, fmt.Errorf("serve: load scope: %w", err)
	}
	if sc != nil {
		_, _ = fmt.Fprintf(os.Stderr,
			"elsereno serve: scope guardrail active (%s); out-of-scope scan targets rejected\n", opts.scopePath)
	}
	store := stream.NewBroadcastingStore(inner, broadcaster)
	// v1.65: progress throttle for mid-run Stats snapshots.
	// Default 500ms cadence, balances "operator sees the
	// counter tick" against "100k-target scan doesn't flood
	// the SSE bus". Attached to the store so terminal
	// transitions clear per-job state.
	progress := stream.NewScanProgressThrottle(broadcaster, 500*time.Millisecond)
	store.AttachProgressThrottle(progress)
	// Findings go to the runs/targets/findings tables the dashboard
	// reads when there is a database, and to the SSE stream always
	// (PITF-094).
	var recorder runRecorder = streamRunRecorder{b: broadcaster}
	if pool != nil {
		recorder = dbRunRecorder{w: repo.NewRunWriter(pool), b: broadcaster}
	}
	pace := opts.jobPace()
	printServePace(os.Stderr, pace)
	worker := &scanorch.Worker{
		Store:  store,
		Runner: newServeScanRunner(pace, sc, recorder),
		OnProgress: func(jobID string, s scanorch.Stats, byPlugin map[string]int) {
			progress.Report(jobID, s, byPlugin)
		},
	}
	p := scanorch.NewPool(worker, opts.scanPool)
	// Jobs queued before this start (the backlog of the days when
	// nothing ran them, or what a stopped serve left) are not run.
	feedSince := time.Now().UTC().Truncate(time.Millisecond)
	p.Start(ctx)
	// Hand queued jobs (dashboard, API, schedules) to the pool. Until
	// 2026-10-17 nothing did, and every job stayed queued (PITF-094).
	go func() {
		if err := p.Feed(ctx, store, feedSince, time.Second); err != nil &&
			!errors.Is(err, context.Canceled) && !errors.Is(err, scanorch.ErrPoolClosed) {
			_, _ = fmt.Fprintf(os.Stderr, "elsereno serve: scan feed stopped: %v\n", err)
		}
	}()
	return store, p, nil
}

// maybeOpenPool opens the DB pool when DATABASE_URL is set; nil
// means "serve without DB-backed findings/runs/triage endpoints".
// Split out of runServe so the gocyclo count on the parent stays
// under the linter's threshold.
func maybeOpenPool(cmd *cobra.Command, cfg config.Config) *pgxpool.Pool {
	if os.Getenv("DATABASE_URL") == "" {
		return nil
	}
	p, perr := openPool(cmd, cfg)
	if perr != nil {
		_, _ = fmt.Fprintf(os.Stderr,
			"elsereno serve: DB pool failed, findings endpoints disabled: %v\n", perr)
		return nil
	}
	return p
}

// dashboardAuditPath returns the conventional audit-log location
// (~/.elsereno/audit.jsonl). Parent-dir creation is the operator's
// responsibility; the file itself is created on demand by the
// first offensive verb to write.
func dashboardAuditPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".elsereno", "audit.jsonl"), nil
}

// unlockVault loads the file-backed vault and sources the
// passphrase either from passphraseFile (when non-empty; ADR-026 /
// PITF-016) or by prompting. Returns the unlocked Vault on success.
//
// Lives in vault_unlock.go (extracted v1.29 chunk 1 so the mini
// build keeps the helper available; cmd_serve.go is `!mini`).

// isLoopbackAddr returns true iff addr binds only to loopback.
// Delegates to netutil.IsLoopbackHostPort which catches every
// IPv6 variant (longform `[0:0:0:0:0:0:0:1]:port`, zone-scoped
// `[::1%lo0]:port`, etc.), the previous substring-based
// implementation only matched `[::1]:` shortform.
func isLoopbackAddr(addr string) bool {
	return netutil.IsLoopbackHostPort(addr)
}
