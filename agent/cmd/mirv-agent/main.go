// Command mirv-agent is the native MIRV Agent. It is a separate product from
// MirvMon and contains no monitoring, metrics, website-probe or inbound
// listener functionality.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/mirivlad/MIRV/agent/internal/atomicfile"
	"github.com/mirivlad/MIRV/agent/internal/buildinfo"
	"github.com/mirivlad/MIRV/agent/internal/collector"
	"github.com/mirivlad/MIRV/agent/internal/config"
	"github.com/mirivlad/MIRV/agent/internal/diagnostic"
	"github.com/mirivlad/MIRV/agent/internal/enroll"
	"github.com/mirivlad/MIRV/agent/internal/install"
	"github.com/mirivlad/MIRV/agent/internal/protocol"
	"github.com/mirivlad/MIRV/agent/internal/runner"
	"github.com/mirivlad/MIRV/agent/internal/snapshot"
	"github.com/mirivlad/MIRV/agent/internal/transport"
	"github.com/mirivlad/MIRV/agent/internal/update"
)

const (
	exitSuccess = 0
	exitRuntime = 1
	exitInvalid = 2
	exitPending = 3
)

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}

var (
	activateEnrollment             = enroll.Activate
	writeSnapshotOutput            = atomicfile.Write
	applyUpdateHandoff             = update.ApplyHandoff
	recoverUpdateHandoff           = update.PlatformRecoverHandoff
	workerInput          io.Reader = os.Stdin
)

func execute(arguments []string, stdout, stderr io.Writer) int {
	if len(arguments) == 0 {
		fmt.Fprintln(stderr, "usage: mirv-agent <run|check|once|enroll|collect|install|uninstall|apply-update|smbios-collect|version>")
		return exitInvalid
	}
	switch arguments[0] {
	case "smbios-collect":
		if len(arguments) != 1 {
			fmt.Fprintln(stderr, "invalid smbios-collect arguments")
			return exitInvalid
		}
		if code := collector.RunSMBIOSCollector(); code != exitSuccess {
			fmt.Fprintln(stderr, "smbios collection failed")
			return code
		}
		return exitSuccess
	case "version":
		if len(arguments) != 1 {
			fmt.Fprintln(stderr, "usage: mirv-agent version")
			return exitInvalid
		}
		fmt.Fprintf(stdout, "%s %s %s %s/%s %s\n", buildinfo.Version, buildinfo.Commit, buildinfo.BuildTime, runtime.GOOS, runtime.GOARCH, buildinfo.Artifact)
		return exitSuccess
	case "install":
		return executeInstall(arguments[1:], stderr)
	case "uninstall":
		return executeUninstall(arguments[1:], stderr)
	case "enroll":
		return executeEnroll(arguments[1:], stderr)
	case "collect":
		return executeCollect(arguments[1:], stdout, stderr)
	case "collect-worker":
		return collector.RunWorker(arguments[1:], workerInput, stdout, stderr)
	case "run", "once", "check":
		return executeConfigured(arguments, stderr)
	case "apply-update":
		return executeApplyUpdate(arguments[1:], stderr)
	default:
		fmt.Fprintln(stderr, "unknown command")
		return exitInvalid
	}
}

func executeInstall(arguments []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("install", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	bootstrapPath := flags.String("bootstrap", "", "protected enrollment bootstrap file")
	bootstrapBase64 := flags.String("bootstrap-base64", "", "protected base64 enrollment bootstrap")
	serverURL := flags.String("url", "", "server origin URL")
	registrationKey := flags.String("key", "", "one-time registration key")
	orgID := flags.String("org", "", "organization UUID binding")
	departmentID := flags.String("department", "", "department UUID binding")
	locationID := flags.String("location", "", "location UUID binding")
	configPath := flags.String("config", "", "installed configuration path override")
	queuePath := flags.String("queue-path", "", "durable queue path override")
	noStart := flags.Bool("no-start", false, "configure without starting the service")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "invalid install arguments")
		return exitInvalid
	}
	if err := install.Install(context.Background(), install.Options{
		BootstrapPath:   *bootstrapPath,
		BootstrapBase64: *bootstrapBase64,
		ServerURL:       *serverURL,
		Key:             *registrationKey,
		OrgID:           *orgID,
		DepartmentID:    *departmentID,
		LocationID:      *locationID,
		ConfigPath:      *configPath,
		QueuePath:       *queuePath,
		NoStart:         *noStart,
	}); err != nil {
		fmt.Fprintln(stderr, "agent installation failed")
		return exitRuntime
	}
	fmt.Fprintln(stderr, "MIRV Agent installed")
	return exitSuccess
}

func executeUninstall(arguments []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	credentials := flags.String("credentials", string(install.CredentialsPreserve), "preserve or revoke local credentials")
	preserve := flags.Bool("preserve-credentials", false, "preserve local credentials and state")
	revoke := flags.Bool("revoke-credentials", false, "revoke (remove) local credentials and state")
	configPath := flags.String("config", "", "installed configuration path override")
	queuePath := flags.String("queue-path", "", "durable queue path override")
	removeBinary := flags.Bool("remove-binary", false, "remove the installed agent binary")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || (*preserve && *revoke) {
		fmt.Fprintln(stderr, "invalid uninstall arguments")
		return exitInvalid
	}
	policy := install.CredentialsPolicy(*credentials)
	if *preserve {
		policy = install.CredentialsPreserve
	}
	if *revoke {
		policy = install.CredentialsRevoke
	}
	if err := install.Uninstall(context.Background(), install.Options{
		Credentials:  policy,
		ConfigPath:   *configPath,
		QueuePath:    *queuePath,
		RemoveBinary: *removeBinary,
	}); err != nil {
		fmt.Fprintf(stderr, "agent uninstallation failed: %v\n", err)
		return exitRuntime
	}
	if policy == install.CredentialsRevoke {
		fmt.Fprintln(stderr, "MIRV Agent uninstalled (local credentials removed; server credential requires administrator revocation)")
	} else {
		fmt.Fprintln(stderr, "MIRV Agent uninstalled (local credentials preserved)")
	}
	return exitSuccess
}

func executeEnroll(arguments []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("enroll", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	bootstrapPath := flags.String("config", "", "protected enrollment bootstrap")
	outputConfig := flags.String("output-config", "", "native configuration output")
	queuePath := flags.String("queue-path", "", "durable queue path override")
	if err := flags.Parse(arguments); err != nil || *bootstrapPath == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "invalid enrollment arguments")
		return exitInvalid
	}
	if err := activateEnrollment(context.Background(), enroll.Request{
		BootstrapPath: *bootstrapPath,
		OutputConfig:  *outputConfig,
		QueuePath:     *queuePath,
		Version:       buildinfo.Version,
	}); err != nil {
		if errors.Is(err, enroll.ErrPendingApproval) {
			fmt.Fprintln(stderr, "agent enrollment pending administrator approval")
			return exitPending
		}
		if errors.Is(err, enroll.ErrEnrollmentRejected) {
			fmt.Fprintln(stderr, "agent enrollment rejected by administrator")
			return exitRuntime
		}
		if atomicfile.Committed(err) {
			fmt.Fprintln(stderr, "agent enrollment committed with warning (durability not confirmed)")
		} else {
			fmt.Fprintln(stderr, "agent enrollment failed")
		}
		return exitRuntime
	}
	return exitSuccess
}

func executeCollect(arguments []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("collect", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	outputPath := flags.String("output", "", "snapshot JSON output file")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "invalid collect arguments")
		return exitInvalid
	}
	raw, err := collector.New(buildinfo.Version, buildinfo.CollectorVersion).CollectRaw(context.Background(), "offline", "")
	if err != nil {
		fmt.Fprintf(stderr, "collection failed (%s)\n", diagnostic.Classify(err))
		return exitRuntime
	}
	if *outputPath == "" {
		_, _ = stdout.Write(raw)
		_, _ = stdout.Write([]byte("\n"))
		return exitSuccess
	}
	if err := writeSnapshotOutput(filepath.Clean(*outputPath), append(raw, '\n'), 0600); err != nil {
		if atomicfile.Committed(err) {
			fmt.Fprintln(stderr, "snapshot output committed with warning (durability not confirmed)")
		} else {
			fmt.Fprintln(stderr, "snapshot output failed")
		}
		return exitRuntime
	}
	return exitSuccess
}

func executeApplyUpdate(arguments []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("apply-update", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "configuration file")
	requestPath := flags.String("request", "", "fixed update request")
	installedPath := flags.String("installed", "", "installed executable")
	parentPID := flags.Int("parent", 0, "service process to wait for")
	if err := flags.Parse(arguments); err != nil || *configPath == "" || *requestPath == "" ||
		*installedPath == "" || *parentPID < 0 || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "invalid update arguments")
		return exitInvalid
	}
	if _, err := config.Load(*configPath); err != nil {
		fmt.Fprintln(stderr, "invalid configuration")
		return exitInvalid
	}
	if hostIntegrationRequested(*requestPath) {
		if err := refreshHostIntegration(*requestPath); err != nil {
			fmt.Fprintln(stderr, "host integration refresh failed")
			update.RemoveHandoff(*requestPath)
			return exitRuntime
		}
		update.RemoveHandoff(*requestPath)
		return exitSuccess
	}
	if _, err := update.ReadHandoff(*requestPath); err != nil {
		if handled, code := collector.RunSMBIOSCollectorFallback(); handled {
			update.RemoveHandoff(*requestPath)
			if code != exitSuccess {
				fmt.Fprintln(stderr, "smbios collection failed")
				return exitRuntime
			}
			return exitSuccess
		}
		update.RemoveHandoff(*requestPath)
		_ = recoverUpdateHandoff(*installedPath, *parentPID)
		fmt.Fprintln(stderr, "invalid update request")
		return exitInvalid
	}
	_, applyErr := applyUpdateHandoff(*requestPath, *installedPath, *parentPID)
	update.RemoveHandoff(*requestPath)
	if applyErr != nil {
		if recoverErr := recoverUpdateHandoff(*installedPath, *parentPID); recoverErr != nil {
			fmt.Fprintln(stderr, "agent update recovery failed")
			return exitRuntime
		}
		if errors.Is(applyErr, update.ErrRolledBack) {
			fmt.Fprintln(stderr, "agent update rolled back")
			return exitRuntime
		}
		fmt.Fprintln(stderr, "agent update failed")
		return exitRuntime
	}
	return exitSuccess
}

func configureRunner(configuration config.Config, configPath string) (*runner.Runner, error) {
	ensureHostIntegration(configuration)
	persistentSnapshot, err := snapshot.Open(configuration.QueuePath)
	if err != nil {
		return nil, errors.New("snapshot store unavailable")
	}
	api := transport.New(configuration, buildinfo.Version)
	stateDirectory := filepath.Dir(configuration.QueuePath)
	updateRequestPath := filepath.Join(stateDirectory, "update-request.json")
	manager := update.Manager{
		Store:            update.NewStore(configuration.QueuePath),
		Downloader:       update.Downloader{Client: api},
		InstalledVersion: buildinfo.Version,
		Artifact:         buildinfo.Artifact,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		ExecutableSHA256: update.ExecutableSHA256,
		Apply: func(_ context.Context, requestID string, manifest protocol.UpdateManifest, _ string) error {
			if err := update.WriteHandoff(updateRequestPath, update.Handoff{RequestID: requestID, Manifest: manifest}); err != nil {
				return err
			}
			if err := update.PlatformHandoff(updateRequestPath, configPath); err != nil {
				if errors.Is(err, update.ErrRestartRequired) {
					return err
				}
				update.RemoveHandoff(updateRequestPath)
				return err
			}
			return nil
		},
	}
	// Confirm or diagnose persisted awaiting_restart state against the actual
	// running version/artifact before serving requests.
	if err := manager.Reconcile(time.Now()); err != nil {
		return nil, errors.New("update state reconciliation failed")
	}
	return runner.New(runner.Dependencies{
		Snapshot:   persistentSnapshot,
		API:        api,
		Collector:  collector.New(buildinfo.Version, buildinfo.CollectorVersion),
		Config:     configuration,
		ConfigPath: configPath,
		Version:    buildinfo.Version,
		Commit:     buildinfo.Commit,
		Artifact:   buildinfo.Artifact,
		Updater:    manager,
	})
}

func enrollmentRetryDelay(err error) time.Duration {
	var retryErr *enroll.RetryAfterError
	if errors.As(err, &retryErr) && retryErr.RetryAfter > 0 {
		return retryErr.RetryAfter
	}
	return 10 * time.Second
}

func waitPendingConfig(ctx context.Context, configPath string, stderr io.Writer) (config.Config, bool, error) {
	logged := false
	for {
		err := enroll.Resume(ctx, enroll.ResumeRequest{ConfigPath: configPath, Version: buildinfo.Version})
		if err == nil {
			configuration, loadErr := config.Load(configPath)
			if loadErr != nil {
				return config.Config{}, false, errors.New("invalid configuration")
			}
			return configuration, true, nil
		}
		if errors.Is(err, enroll.ErrEnrollmentRejected) {
			fmt.Fprintln(stderr, "agent enrollment rejected by administrator")
			return config.Config{}, false, nil
		}
		if !logged {
			if errors.Is(err, enroll.ErrPendingApproval) || diagnostic.IsDeliveryPending(err) {
				fmt.Fprintln(stderr, "agent enrollment pending administrator approval")
			} else {
				fmt.Fprintf(stderr, "agent enrollment pending (%s)\n", diagnostic.Classify(err))
			}
			logged = true
		}
		timer := time.NewTimer(enrollmentRetryDelay(err))
		select {
		case <-ctx.Done():
			timer.Stop()
			return config.Config{}, false, ctx.Err()
		case <-timer.C:
		}
	}
}

func pendingExit(stderr io.Writer, err error) int {
	if errors.Is(err, enroll.ErrEnrollmentRejected) {
		fmt.Fprintln(stderr, "agent enrollment rejected by administrator")
		return exitPending
	}
	if errors.Is(err, enroll.ErrPendingApproval) {
		fmt.Fprintln(stderr, "agent enrollment pending administrator approval")
		return exitPending
	}
	if diagnostic.IsDeliveryPending(err) {
		fmt.Fprintf(stderr, "enrollment pending (%s): %s\n", diagnostic.Classify(err), diagnostic.SafeMessage(err))
		return exitPending
	}
	fmt.Fprintln(stderr, "agent enrollment failed")
	return exitPending
}

func agentRuntimeExit(err error, stderr io.Writer) int {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, update.ErrRestartRequired) {
		return exitSuccess
	}
	if errors.Is(err, runner.ErrDisabled) {
		fmt.Fprintln(stderr, "agent disabled by server")
		return exitPending
	}
	if errors.Is(err, runner.ErrAuthentication) {
		fmt.Fprintf(stderr, "authentication failed (%s): %s\n", diagnostic.Classify(err), diagnostic.SafeMessage(err))
		return exitPending
	}
	if errors.Is(err, runner.ErrDeliveryPending) {
		fmt.Fprintf(stderr, "delivery pending (%s): %s\n", diagnostic.Classify(err), diagnostic.SafeMessage(err))
		return exitPending
	}
	if diagnostic.IsDeliveryPending(err) {
		fmt.Fprintf(stderr, "delivery pending (%s): %s\n", diagnostic.Classify(err), diagnostic.SafeMessage(err))
		return exitPending
	}
	fmt.Fprintf(stderr, "agent runtime failed (%s): %s\n", diagnostic.Classify(err), diagnostic.SafeMessage(err))
	return exitRuntime
}

func executeConfigured(arguments []string, stderr io.Writer) int {
	command := arguments[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	configPath := flags.String("config", "", "configuration file")
	requireDelivery := flags.Bool("require-delivery", false, "require accepted delivery")
	checkServer := flags.Bool("server", false, "check authenticated server configuration")
	if err := flags.Parse(arguments[1:]); err != nil || *configPath == "" || flags.NArg() != 0 ||
		(command != "once" && *requireDelivery) || (command != "check" && *checkServer) {
		fmt.Fprintln(stderr, "invalid command arguments")
		return exitInvalid
	}
	configuration, err := config.Load(*configPath)
	if err != nil {
		if !enroll.PendingAvailable(*configPath) {
			fmt.Fprintln(stderr, "invalid configuration")
			return exitInvalid
		}
		if command == "check" {
			if !*checkServer {
				fmt.Fprintln(stderr, "agent enrollment pending administrator approval")
				return exitPending
			}
			if resumeErr := enroll.Resume(context.Background(), enroll.ResumeRequest{ConfigPath: *configPath, Version: buildinfo.Version}); resumeErr != nil {
				return pendingExit(stderr, resumeErr)
			}
			return exitSuccess
		}
		if command == "once" {
			if resumeErr := enroll.Resume(context.Background(), enroll.ResumeRequest{ConfigPath: *configPath, Version: buildinfo.Version}); resumeErr != nil {
				return pendingExit(stderr, resumeErr)
			}
			configuration, err = config.Load(*configPath)
			if err != nil {
				fmt.Fprintln(stderr, "invalid configuration")
				return exitInvalid
			}
		} else {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			err = runner.RunServiceFunc(ctx, func(ctx context.Context) error {
				cfg, ok, waitErr := waitPendingConfig(ctx, *configPath, stderr)
				if waitErr != nil || !ok {
					return waitErr
				}
				agentRunner, initErr := configureRunner(cfg, *configPath)
				if initErr != nil {
					fmt.Fprintln(stderr, "agent initialization failed")
					return initErr
				}
				return agentRunner.Run(ctx)
			})
			return agentRuntimeExit(err, stderr)
		}
	}
	if command == "check" {
		if *checkServer {
			api := transport.New(configuration, buildinfo.Version)
			if _, _, err := api.PullConfig(context.Background(), configuration.ConfigRevision); err != nil {
				fmt.Fprintf(stderr, "server check failed (%s): %s\n", diagnostic.Classify(err), diagnostic.SafeMessage(err))
				return exitPending
			}
		}
		return exitSuccess
	}
	agentRunner, err := configureRunner(configuration, *configPath)
	if err != nil {
		fmt.Fprintln(stderr, "agent initialization failed")
		return exitRuntime
	}
	if command == "once" {
		err = agentRunner.Once(context.Background(), *requireDelivery)
	} else {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = runner.RunServiceFunc(ctx, agentRunner.Run)
	}
	return agentRuntimeExit(err, stderr)
}
