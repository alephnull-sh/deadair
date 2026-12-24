package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alephnull-sh/deadair/internal/backend/sentinel"
	"github.com/alephnull-sh/deadair/internal/exporter"
	"github.com/alephnull-sh/deadair/internal/report"
)

func runServe(args []string, stderr io.Writer) int {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return runServeWithContext(ctx, args, stderr)
}

func runServeWithContext(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { serveUsage(stderr) }
	var o connOpts
	addBackendFlags(fs, &o)
	addAssessmentFlags(fs, &o)
	bind := fs.String("bind", "127.0.0.1:9317", "exporter listen address; keep loopback unless the scrape path is authenticated")
	interval := fs.Duration("interval", 5*time.Minute, "time between scans")
	jsonFile := fs.String("json-out", "", "write the latest JSON report atomically after each scan (created 0600 on POSIX)")
	htmlFile := fs.String("html-out", "", "write the latest static HTML report atomically after each scan (single-instance only, 0600 on POSIX)")
	redactNames := fs.Bool("redact", false, "replace source names in metric labels and saved reports with HMAC pseudonyms")
	redactKeyFile := fs.String("redact-key-file", os.Getenv("DEADAIR_REDACT_KEY_FILE"), "read the HMAC redaction key from a file")
	if parsed, code := parseFlags(fs, args); !parsed {
		return code
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "deadair: serve does not accept positional arguments: %q\n", fs.Arg(0))
		return report.ExitError
	}
	if *interval <= 0 {
		fmt.Fprintln(stderr, "deadair: --interval must be greater than zero")
		return report.ExitError
	}
	if err := validateScanOptions(o, *htmlFile); err != nil {
		fmt.Fprintf(stderr, "deadair: %v\n", err)
		return report.ExitError
	}
	redactionEnabled := *redactNames || *redactKeyFile != ""
	redactor, err := loadRedactor(redactionEnabled, *redactKeyFile)
	if err != nil {
		printProtectedError(stderr, redactionEnabled, "redaction setup failed; check key file access and use a random key of at least 32 bytes", err)
		return report.ExitError
	}
	if o.policyFile != "" {
		if _, err := report.LoadPolicy(o.policyFile, time.Now().UTC()); err != nil {
			printProtectedError(stderr, redactionEnabled, "policy could not be loaded or validated", err)
			return report.ExitError
		}
	}

	insts, err := o.resolveInstances(stderr)
	if err != nil {
		printProtectedError(stderr, redactionEnabled, "scan target configuration could not be loaded", err)
		return report.ExitError
	}
	if host, _, err := net.SplitHostPort(*bind); err == nil && host != "127.0.0.1" && host != "::1" && host != "localhost" {
		fmt.Fprintln(stderr, "deadair: warning: exporter bound beyond loopback — metric labels enumerate your log sources; put an authenticated proxy (mTLS/reverse proxy) in front")
	}

	listener, err := net.Listen("tcp", *bind)
	if err != nil {
		fmt.Fprintf(stderr, "deadair: cannot listen on %s: %v\n", *bind, err)
		return report.ExitError
	}
	defer listener.Close()

	srv := &exporter.Server{}
	cycle := 0
	scan := func(ctx context.Context) {
		if cycle > 0 {
			// Re-read secret, CA, and fleet configuration files on each subsequent
			// tick so rotated credentials take effect without restarting serve.
			reloaded, rerr := o.resolveInstances(io.Discard)
			if rerr != nil {
				printProtectedError(stderr, redactionEnabled, "reloading scan target configuration failed; keeping previous configuration", rerr)
			} else {
				insts = reuseSentinelCredentials(insts, reloaded)
			}
		}
		cycle++
		run := func(inst fleetInstance, io connOpts) (scanResult, error) {
			sctx, cancel := context.WithTimeout(ctx, io.timeout)
			defer cancel()
			return scanOnce(sctx, inst.backend, io, inst.name, inst.targetID)
		}
		f, commits := scanFleet(insts, o, run)
		if ctx.Err() != nil {
			return
		}
		if redactionEnabled {
			f.RedactWith(redactor)
		}
		for _, e := range f.Errors {
			fmt.Fprintf(stderr, "deadair: scan failed (%s): %s\n", e.Instance, e.Error)
		}
		srv.Update(f)
		persistOK := true
		if *jsonFile != "" {
			var werr error
			if o.fleetFile != "" {
				werr = f.Write(*jsonFile)
			} else if len(f.Instances) == 1 {
				werr = f.Instances[0].Write(*jsonFile)
			}
			if werr != nil {
				persistOK = false
				printProtectedError(stderr, redactionEnabled, "report output could not be written", werr)
			}
		}
		if *htmlFile != "" && len(f.Instances) == 1 {
			if werr := f.Instances[0].WriteHTML(*htmlFile); werr != nil {
				persistOK = false
				printProtectedError(stderr, redactionEnabled, "HTML output could not be written", werr)
			}
		}
		if persistOK {
			for _, c := range commits {
				if err := c.commitState(); err != nil {
					printProtectedError(stderr, redactionEnabled, "state could not be saved", err)
				}
			}
		}
	}
	fmt.Fprintf(stderr, "deadair: serving metrics on http://%s/metrics (scan interval %s)\n", listener.Addr(), *interval)
	if err := serveMetrics(ctx, listener, *interval, srv.Handler(), scan); err != nil {
		fmt.Fprintf(stderr, "deadair: %v\n", err)
		return report.ExitError
	}
	return 0
}

// reuseSentinelCredentials preserves existing Sentinel client instances (and
// their cached Entra tokens) across serve hot-reloads when the target identity
// has not changed, while swapping in freshly loaded HTTP/TLS transports.
func reuseSentinelCredentials(prev, next []fleetInstance) []fleetInstance {
	prevByTarget := make(map[string]*sentinel.Client, len(prev))
	for _, p := range prev {
		if sc, ok := p.backend.(*sentinel.Client); ok {
			prevByTarget[p.name+"\x00"+p.targetID] = sc
		}
	}
	for i := range next {
		if sc, ok := next[i].backend.(*sentinel.Client); ok {
			if existing, ok := prevByTarget[next[i].name+"\x00"+next[i].targetID]; ok {
				existing.HTTP = sc.HTTP
				existing.Concurrency = sc.Concurrency
				next[i].backend = existing
			}
		}
	}
	return next
}

func serveMetrics(parent context.Context, listener net.Listener, interval time.Duration, handler http.Handler, scan func(context.Context)) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	httpSrv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			scan(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			_ = httpSrv.Close()
		}
	}()
	err := httpSrv.Serve(listener)
	cancel()
	<-workerDone
	<-shutdownDone
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
