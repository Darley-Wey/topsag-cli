package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/captcha"
	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/Darley-Wey/topsag-cli/v2/internal/credential"
	"github.com/Darley-Wey/topsag-cli/v2/internal/logging"
	"github.com/Darley-Wey/topsag-cli/v2/internal/sshclient"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("remote command exited with status %d", e.Code)
}
func (e *ExitError) Unwrap() error { return e.Err }

type app struct {
	version                                                string
	path, url, username, captchaCode                       string
	logLevel, logFormat, logFile                           string
	insecure, verifyTLS, legacyTLS, noStore, forgetSession bool
	logStderr                                              bool
	timeout                                                time.Duration
	store                                                  credential.Store
	logHandle                                              *logging.Handle
	now                                                    func() time.Time
	warned                                                 bool
	quietStatus                                            bool
	reader                                                 *bufio.Reader
}

func (a *app) statusf(cmd *cobra.Command, format string, args ...any) {
	if a.quietStatus {
		return
	}
	fmt.Fprintf(cmd.ErrOrStderr(), format, args...)
}

func (a *app) log() *slog.Logger {
	if a == nil || a.logHandle == nil {
		return logging.Discard()
	}
	return a.logHandle.Logger()
}

func suppressClientStatus(cmd *cobra.Command, args []string) bool {
	if cmd == nil {
		return false
	}
	switch cmd.Name() {
	case "exec":
		return true
	case "ssh":
		if len(args) > 1 {
			return true
		}
		noTTY, err := cmd.Flags().GetBool("no-tty")
		return err == nil && noTTY
	default:
		return false
	}
}

func (a *app) wrapRunE(fn func(cmd *cobra.Command, args []string) error) func(cmd *cobra.Command, args []string) error {
	return func(cmd *cobra.Command, args []string) error {
		a.quietStatus = suppressClientStatus(cmd, args)
		defer func() { a.quietStatus = false }()
		if err := a.initLogging(cmd); err != nil {
			if cmd.Name() != "logout" {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: diagnostics unavailable (%v); continuing with logout.\n", err)
		}
		defer a.closeLogging()
		a.log().Info("command start", "cmd", cmd.CommandPath(), "version", a.version, "config", a.configPath())
		err := fn(cmd, args)
		if err != nil {
			code := 1
			var exitErr *ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.Code
			} else if errors.Is(err, context.Canceled) {
				code = 130
			}
			if exitErr != nil && exitErr.Err == nil {
				a.log().Info("command exited", "cmd", cmd.CommandPath(), "exit_code", code)
			} else {
				a.log().Error("command failed", "cmd", cmd.CommandPath(), "exit_code", code, "err", err)
			}
			return err
		}
		a.log().Info("command completed", "cmd", cmd.CommandPath())
		return nil
	}
}

func New(version string) *cobra.Command {
	return newWithApp(&app{version: version, store: credential.System{}})
}

func newWithApp(a *app) *cobra.Command {
	root := &cobra.Command{Use: "topsag", Short: "Connect to TopSAG assets from an independent SSH client", Version: a.version, SilenceUsage: true, SilenceErrors: true}
	root.CompletionOptions.DisableDefaultCmd = true
	f := root.PersistentFlags()
	f.StringVar(&a.path, "config", config.DefaultPath(), "Tool configuration file (TOPSAG_CONFIG)")
	f.StringVar(&a.url, "url", "", "Bastion HTTPS URL")
	f.StringVar(&a.username, "username", "", "TopSAG username")
	f.BoolVar(&a.insecure, "insecure", false, "Skip HTTPS certificate verification")
	f.BoolVar(&a.verifyTLS, "verify-tls", false, "Require HTTPS certificate verification, overriding config")
	f.BoolVar(&a.legacyTLS, "legacy-tls", false, "Allow legacy RSA/AES-GCM TLS suites required by older bastions")
	f.DurationVar(&a.timeout, "timeout", 30*time.Second, "HTTP request and SSH connection timeout")
	f.BoolVar(&a.noStore, "no-store", false, "Do not read or write the system credential store")
	f.BoolVar(&a.forgetSession, "forget-session", false, "Discard cached session before authenticating")
	f.StringVar(&a.captchaCode, "captcha", "", "Captcha for the first fetched image")
	f.StringVar(&a.logLevel, "log-level", "", "Diagnostic log level: debug, info, warn, error, off (TOPSAG_LOG_LEVEL)")
	f.StringVar(&a.logFormat, "log-format", "", "Diagnostic log format: text, json (TOPSAG_LOG_FORMAT)")
	f.StringVar(&a.logFile, "log-file", "", "Write logs to an explicit file path (TOPSAG_LOG_FILE)")
	f.BoolVar(&a.logStderr, "log-stderr", false, "Mirror diagnostic logs to stderr (TOPSAG_LOG_STDERR)")
	root.MarkFlagsMutuallyExclusive("insecure", "verify-tls")
	login := &cobra.Command{Use: "login", Short: "Log in and save configuration and credentials", Args: cobra.NoArgs, RunE: a.wrapRunE(a.login)}
	logout := &cobra.Command{Use: "logout", Short: "Remove this account's local credentials and session", Args: cobra.NoArgs, RunE: a.wrapRunE(a.logout)}
	var asJSON bool
	assets := &cobra.Command{Use: "assets", Short: "List all authorized assets and accounts", Args: cobra.NoArgs, RunE: a.wrapRunE(func(cmd *cobra.Command, _ []string) error {
		cfg, err := a.prepare(cmd, false)
		if err != nil {
			return err
		}
		client := a.client(cfg)
		defer client.Close()
		items, err := a.assets(cmd, client, cfg, true)
		if err != nil {
			return a.websiteError(err, cfg)
		}
		return printAssets(cmd.OutOrStdout(), items, asJSON)
	})}
	assets.Flags().BoolVar(&asJSON, "json", false, "Emit asset metadata as JSON (no credentials)")
	root.AddCommand(a.sshCommand(), a.execCommand(), a.configCommand(), a.logsCommand(), a.scpCommand(), login, logout, assets, &cobra.Command{Use: "version", Short: "Print version", Args: cobra.NoArgs, Run: func(cmd *cobra.Command, _ []string) { fmt.Fprintln(cmd.OutOrStdout(), a.version) }})
	return root
}

type connectOptions struct {
	target     string
	remote     string
	account    string
	sshPort    int
	tty        bool
	noTTY      bool
	acceptNew  bool
	knownHosts string
}

func (a *app) sshCommand() *cobra.Command {
	var opts connectOptions
	cmd := &cobra.Command{
		Use:                   "ssh [flags] [ACCOUNT@]TARGET [COMMAND [ARG...]]",
		Short:                 "Open an interactive SSH session or execute a remote command",
		DisableFlagsInUseLine: true,
		Args: func(_ *cobra.Command, args []string) error {
			_, _, _, err := parseSSHArgs(args, opts.account)
			return err
		},
		RunE: a.wrapRunE(func(cmd *cobra.Command, args []string) error {
			target, account, remote, err := parseSSHArgs(args, opts.account)
			if err != nil {
				return err
			}
			runOpts := opts
			runOpts.target = target
			runOpts.account = account
			runOpts.remote = remote
			return a.connect(cmd, runOpts)
		}),
	}
	// Follow OpenSSH flag parsing on `ssh`: stop parsing options at TARGET so
	// remote command arguments (including flags like `-la` or `--help`) do not
	// need `--`.
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVarP(&opts.account, "account", "l", "", "Authorized SSH account name")
	cmd.Flags().IntVarP(&opts.sshPort, "ssh-port", "p", 0, "Bastion SSH port (default config or 2222)")
	cmd.Flags().StringVar(&opts.knownHosts, "known-hosts", "", "Tool-owned known_hosts file (default beside config)")
	cmd.Flags().BoolVar(&opts.acceptNew, "accept-new", false, "Trust previously unseen host keys; changed keys are rejected")
	cmd.Flags().BoolVarP(&opts.tty, "tty", "t", false, "Allocate a remote PTY (the default for TopSAG compatibility)")
	cmd.Flags().BoolVarP(&opts.noTTY, "no-tty", "T", false, "Disable PTY for clean binary output and separate stdout/stderr")
	cmd.MarkFlagsMutuallyExclusive("tty", "no-tty")
	return cmd
}

func (a *app) execCommand() *cobra.Command {
	var opts connectOptions
	cmd := &cobra.Command{
		Use:   "exec TARGET -- 'COMMAND'",
		Short: "Execute one remote shell command and preserve its exit status",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 2 || cmd.ArgsLenAtDash() != 1 || strings.TrimSpace(args[1]) == "" {
				return errors.New("usage: topsag exec TARGET -- 'COMMAND' (pass the remote shell command as one quoted argument)")
			}
			return nil
		},
		RunE: a.wrapRunE(func(cmd *cobra.Command, args []string) error {
			runOpts := opts
			runOpts.target = args[0]
			runOpts.remote = args[1]
			return a.connect(cmd, runOpts)
		}),
	}
	cmd.Flags().StringVar(&opts.account, "account", "", "Authorized SSH account name")
	cmd.Flags().IntVar(&opts.sshPort, "ssh-port", 0, "Bastion SSH port (default config or 2222)")
	cmd.Flags().StringVar(&opts.knownHosts, "known-hosts", "", "Tool-owned known_hosts file (default beside config)")
	cmd.Flags().BoolVar(&opts.acceptNew, "accept-new", false, "Trust previously unseen host keys; changed keys are rejected")
	cmd.Flags().BoolVar(&opts.tty, "tty", false, "Allocate a remote PTY (the default for TopSAG compatibility)")
	cmd.Flags().BoolVar(&opts.noTTY, "no-tty", false, "Disable PTY for clean binary output and separate stdout/stderr")
	cmd.MarkFlagsMutuallyExclusive("tty", "no-tty")
	return cmd
}

func parseSSHArgs(args []string, accountFlag string) (target, account, remote string, err error) {
	if len(args) < 1 {
		return "", "", "", errors.New("usage: topsag ssh [flags] [ACCOUNT@]TARGET [COMMAND [ARG...]]")
	}
	target, account, err = parseSSHTarget(args[0], accountFlag)
	if err != nil {
		return "", "", "", err
	}
	if len(args) > 1 {
		remote = strings.Join(args[1:], " ")
		if strings.TrimSpace(remote) == "" {
			return "", "", "", errors.New("remote command cannot be empty")
		}
	}
	return target, account, remote, nil
}

func parseSSHTarget(raw, accountFlag string) (target, account string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", "", errors.New("target cannot be empty")
	}
	if idx := strings.LastIndexByte(raw, '@'); idx >= 0 {
		user := raw[:idx]
		host := raw[idx+1:]
		if strings.TrimSpace(user) == "" || strings.TrimSpace(host) == "" {
			return "", "", fmt.Errorf("invalid target %q: expected [ACCOUNT@]TARGET", raw)
		}
		if accountFlag != "" && accountFlag != user {
			return "", "", fmt.Errorf("conflicting accounts specified via --account/-l (%q) and target (%q)", accountFlag, user)
		}
		return host, user, nil
	}
	return raw, accountFlag, nil
}

func (a *app) prepare(cmd *cobra.Command, interactive bool) (config.Config, error) {
	a.path = config.ExpandPath(a.path)
	var cfg config.Config
	var err error
	if cmd.Name() == "logout" {
		cfg = config.Defaults()
		cfg.BaseURL, cfg.Username, err = config.LoadAccount(a.path)
	} else {
		cfg, err = config.Load(a.path)
	}
	if err != nil {
		return cfg, a.configReadError(err)
	}
	if a.url != "" {
		cfg.BaseURL = a.url
	}
	if a.username != "" {
		cfg.Username = a.username
	} else if cfg.Username == "" {
		cfg.Username = os.Getenv("TOPSAG_USERNAME")
	}
	if cmd.Flags().Changed("insecure") || a.insecure {
		cfg.Insecure = a.insecure
	}
	if a.verifyTLS {
		cfg.Insecure = false
	}
	if cmd.Flags().Changed("legacy-tls") {
		cfg.LegacyTLS = a.legacyTLS
	}
	if a.timeout <= 0 {
		return cfg, errors.New("--timeout must be positive")
	}
	if interactive && isTerminal(cmd.InOrStdin()) {
		if !cmd.Flags().Changed("url") {
			cfg.BaseURL, err = a.prompt(cmd, "Bastion URL", cfg.BaseURL)
			if err != nil {
				return cfg, err
			}
		}
		if !cmd.Flags().Changed("username") {
			cfg.Username, err = a.prompt(cmd, "Username", cfg.Username)
			if err != nil {
				return cfg, err
			}
		}
	}
	cfg.BaseURL, err = config.NormalizeURL(cfg.BaseURL)
	if err != nil {
		return cfg, a.configValueError(err, "base_url")
	}
	cfg.Username, err = config.NormalizeUsername(cfg.Username)
	if err != nil {
		return cfg, a.configValueError(err, "username")
	}
	if cfg.SSHPort < 1 || cfg.SSHPort > 65535 {
		return cfg, a.configValueError(errors.New("ssh_port must be between 1 and 65535"), "ssh_port")
	}
	if cfg.Language == "" {
		cfg.Language = "zh-cn"
	}
	return cfg, nil
}

func isTerminal(r io.Reader) bool { f, ok := r.(*os.File); return ok && term.IsTerminal(int(f.Fd())) }

func (a *app) prompt(cmd *cobra.Command, label, def string) (string, error) {
	if !isTerminal(cmd.InOrStdin()) {
		return "", fmt.Errorf("%s requires terminal input", label)
	}
	fmt.Fprint(cmd.ErrOrStderr(), label)
	if def != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), " [%s]", def)
	}
	fmt.Fprint(cmd.ErrOrStderr(), ": ")
	if a.reader == nil {
		a.reader = bufio.NewReader(cmd.InOrStdin())
	}
	type result struct {
		value string
		err   error
	}
	done := make(chan result, 1)
	go func() { s, err := a.reader.ReadString('\n'); done <- result{s, err} }()
	var s string
	var err error
	select {
	case <-cmd.Context().Done():
		return "", cmd.Context().Err()
	case r := <-done:
		s, err = r.value, r.err
	}
	if err != nil {
		return "", err
	}
	s = strings.TrimSpace(s)
	if s == "" {
		s = def
	}
	return s, nil
}

func (a *app) storeWarning(cmd *cobra.Command) {
	if !a.warned {
		a.log().Warn("credential store unavailable")
		a.statusf(cmd, "Credential store unavailable; credentials will not be cached. Use --no-store to disable it explicitly.\n")
		a.warned = true
	}
}

func (a *app) get(cmd *cobra.Command, service, account string) string {
	if a.noStore {
		a.log().Debug("credential store lookup skipped", "service", service, "disabled", true)
		return ""
	}
	value, err := a.store.Get(service, account)
	if err != nil && !credential.NotFound(err) {
		a.log().Warn("credential store read failed", "service", service, "err", err)
		a.storeWarning(cmd)
		return ""
	}
	a.log().Debug("credential store lookup", "service", service, "hit", value != "")
	return value
}

func (a *app) password(cmd *cobra.Command, cfg config.Config) (string, error) {
	if password := os.Getenv("TOPSAG_PASSWORD"); password != "" {
		a.log().Debug("password resolved", "password_source", "env")
		return password, nil
	}
	if password := a.get(cmd, credential.PasswordService, credential.Account(cfg.BaseURL, cfg.Username)); password != "" {
		a.log().Debug("password resolved", "password_source", "keyring")
		return password, nil
	}
	if !isTerminal(cmd.InOrStdin()) {
		a.log().Warn("password unavailable in non-interactive mode")
		return "", a.withGuidance(errors.New("password unavailable"), "Log in interactively or supply TOPSAG_PASSWORD for this account:\n  "+a.command("login"))
	}
	fmt.Fprint(cmd.ErrOrStderr(), "Password: ")
	fd := int(cmd.InOrStdin().(*os.File).Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, state)
	type result struct {
		value []byte
		err   error
	}
	done := make(chan result, 1)
	go func() { b, err := term.ReadPassword(fd); done <- result{b, err} }()
	var b []byte
	select {
	case <-cmd.Context().Done():
		return "", cmd.Context().Err()
	case r := <-done:
		b, err = r.value, r.err
	}
	fmt.Fprintln(cmd.ErrOrStderr())
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", errors.New("password cannot be empty")
	}
	a.log().Debug("password resolved", "password_source", "prompt")
	return string(b), nil
}

func (a *app) authenticate(cmd *cobra.Command, client *topsag.Client, cfg config.Config) (string, error) {
	password, err := a.password(cmd, cfg)
	if err != nil {
		return "", err
	}
	const attempts = 5
	err = client.Login(cmd.Context(), cfg.Username, password, cfg.Language, attempts, func(data []byte, attempt int) (string, error) {
		if a.captchaCode != "" && attempt == 0 {
			a.log().Debug("captcha solve", "captcha_attempt", attempt+1, "captcha_source", "flag")
			return a.captchaCode, nil
		}
		interactive := isTerminal(cmd.InOrStdin())
		if attempt < attempts-1 || !interactive {
			if code, err := captcha.Recognize(data); err == nil {
				a.log().Debug("captcha solve", "captcha_attempt", attempt+1, "captcha_source", "ocr", "captcha_ocr_ok", true)
				return code, nil
			} else {
				a.log().Debug("captcha ocr unclear", "captcha_attempt", attempt+1, "captcha_source", "ocr", "captcha_ocr_ok", false, "err", err)
			}
			if attempt < attempts-1 {
				a.statusf(cmd, "Captcha unclear; refreshing (%d/%d).\n", attempt+1, attempts)
				return "", topsag.ErrCaptcha
			}
		}
		if !interactive {
			a.log().Warn("captcha manual input unavailable in non-interactive mode", "captcha_attempt", attempt+1)
			return "", errors.New("captcha requires manual input; run topsag login in a terminal")
		}
		path := filepath.Join(filepath.Dir(a.path), "captcha.png")
		if err := config.WritePrivate(path, data); err != nil {
			return "", err
		}
		defer os.Remove(path)
		a.log().Debug("captcha manual input requested", "captcha_attempt", attempt+1, "captcha_source", "manual")
		fmt.Fprintln(cmd.ErrOrStderr(), "Automatic captcha recognition failed; enter captcha manually.")
		fmt.Fprintf(cmd.ErrOrStderr(), "Open the captcha image: %s\n", path)
		return a.prompt(cmd, "Captcha", "")
	})
	return password, err
}

func (a *app) saveCredentials(cmd *cobra.Command, cfg config.Config, password string, s topsag.Session) {
	if a.noStore {
		return
	}
	account := credential.Account(cfg.BaseURL, cfg.Username)
	if password != "" {
		if err := a.store.Set(credential.PasswordService, account, password); err != nil {
			a.storeWarning(cmd)
		}
	}
	// Only these fields are needed for SSO. Avoid retaining unrelated profile data
	// and stay within platform credential-store item size limits.
	s.UserInfo = map[string]any{"userName": s.UserInfo["userName"], "userId": s.UserInfo["userId"], "companyAlias": s.CompanyAlias}
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	if err = a.store.Set(credential.SessionService, account, string(b)); err != nil {
		a.storeWarning(cmd)
	}
}

func (a *app) client(cfg config.Config) *topsag.Client {
	options := []topsag.ClientOption{
		topsag.WithLogger(a.log().With("component", "topsag")),
	}
	if cfg.LegacyTLS {
		options = append(options, topsag.WithLegacyTLS())
	}
	a.log().Debug("creating topsag client", "base_url", cfg.BaseURL, "insecure", cfg.Insecure, "legacy_tls", cfg.LegacyTLS, "timeout_ms", a.timeout.Milliseconds())
	return topsag.NewClient(cfg.BaseURL, cfg.Insecure, a.timeout, options...)
}

func (a *app) login(cmd *cobra.Command, _ []string) error {
	cfg, err := a.prepare(cmd, true)
	if err != nil {
		return err
	}
	client := a.client(cfg)
	defer client.Close()
	password, err := a.authenticate(cmd, client, cfg)
	if err != nil {
		return a.websiteError(err, cfg)
	}
	if err = config.Save(a.path, cfg); err != nil {
		return err
	}
	a.saveCredentials(cmd, cfg, password, client.Session())
	fmt.Fprintf(cmd.OutOrStdout(), "Logged in. Configuration saved to %s\n", a.path)
	return nil
}

func (a *app) logout(cmd *cobra.Command, _ []string) error {
	if a.noStore {
		return errors.New("logout removes stored credentials and cannot be combined with --no-store")
	}
	cfg, err := a.prepare(cmd, false)
	if err != nil {
		return err
	}
	account := credential.Account(cfg.BaseURL, cfg.Username)
	if err := credential.ClearLogin(a.store, account); err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), "Removed local password and session. Configuration and active connections are preserved.")
	return nil
}

func (a *app) assets(cmd *cobra.Command, client *topsag.Client, cfg config.Config, persistLogin bool) ([]topsag.Asset, error) {
	account := credential.Account(cfg.BaseURL, cfg.Username)
	if a.forgetSession && !a.noStore {
		if err := a.store.Delete(credential.SessionService, account); err != nil {
			return nil, errors.New("could not discard cached session")
		}
		a.log().Debug("cached session discarded")
	}
	if !a.forgetSession {
		if raw := a.get(cmd, credential.SessionService, account); raw != "" {
			if s, err := credential.DecodeSession(raw); err == nil {
				client.SetSession(s)
				a.log().Debug("cached session loaded")
			} else {
				a.log().Warn("cached session invalid; ignoring", "err", err)
			}
		}
	}
	password := ""
	if client.Session().Token == "" {
		a.log().Debug("no cached session token; authenticating")
		var err error
		password, err = a.authenticate(cmd, client, cfg)
		if err != nil {
			return nil, err
		}
	}
	items, err := client.Assets(cmd.Context())
	if errors.Is(err, topsag.ErrAuthExpired) {
		a.log().Warn("cached session expired; re-authenticating")
		a.statusf(cmd, "Session expired; logging in again.\n")
		password, err = a.authenticate(cmd, client, cfg)
		if err != nil {
			return nil, err
		}
		items, err = client.Assets(cmd.Context())
	}
	if err == nil && persistLogin {
		a.saveCredentials(cmd, cfg, password, client.Session())
	}
	return items, err
}

func selector(cfg config.Config, target, account string) (topsag.Selector, error) {
	return selectorForProtocol(cfg, target, account, "SSH")
}

func (a *app) connect(cmd *cobra.Command, opts connectOptions) error {
	cfg, err := a.prepare(cmd, false)
	if err != nil {
		return err
	}
	mode := "ssh"
	if opts.remote != "" {
		mode = "exec"
	}
	if opts.remote == "" && !opts.noTTY && !isTerminal(cmd.InOrStdin()) {
		return errors.New("interactive SSH requires a terminal; pass a remote command or use -T/--no-tty")
	}
	port := opts.sshPort
	if port == 0 {
		port = cfg.SSHPort
	}
	if port < 1 || port > 65535 {
		return errors.New("--ssh-port must be between 1 and 65535")
	}
	s, err := selector(cfg, opts.target, opts.account)
	if err != nil {
		return err
	}
	client := a.client(cfg)
	defer client.Close()
	assets, err := a.assets(cmd, client, cfg, true)
	if err != nil {
		return a.websiteError(err, cfg)
	}
	target, err := topsag.Select(assets, s)
	if err != nil {
		return err
	}
	a.log().Info("target selected",
		"target", opts.target,
		"asset_id", string(target.Asset.ID),
		"asset_name", target.Asset.Name,
		"asset_ip", target.Asset.IP,
		"account", target.Account.Name,
		"mode", mode,
		"ssh_port", port,
	)
	info, err := client.ConnectInfo(cmd.Context(), target, port)
	if err != nil {
		return a.websiteError(err, cfg)
	}
	if err = client.KeepAlive(cmd.Context()); err != nil {
		return a.websiteError(err, cfg)
	}
	ctx, cancel := context.WithCancel(cmd.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.Heartbeat(ctx, 5*time.Second, func(err error) {
			a.statusf(cmd, "Warning: %v; the bastion may terminate this session.\n", err)
		})
	}()
	defer func() { cancel(); <-done; a.saveCredentials(cmd, cfg, "", client.Session()) }()
	knownHosts, legacyKnownHosts := config.KnownHostsPaths(a.path, opts.knownHosts)
	code, err := sshclient.Run(ctx, info, sshclient.Options{
		Command: opts.remote, TTY: !opts.noTTY, Timeout: a.timeout,
		KnownHosts: knownHosts, LegacyKnownHosts: legacyKnownHosts, AcceptNew: opts.acceptNew,
		ConfirmHost: func(label string) (bool, error) {
			if !isTerminal(cmd.InOrStdin()) {
				return false, nil
			}
			s, err := a.prompt(cmd, label+" [yes/no]", "")
			return sshclient.IsYes(s), err
		},
		Stdin: cmd.InOrStdin(), Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr(),
		Logger: a.log().With("component", "ssh"),
		OnRawTTY: func(entering bool) {
			if a.logHandle == nil {
				return
			}
			if entering {
				if path := a.logHandle.FilePath(); a.logHandle.StderrEnabled() && path != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "Debug logs paused on stderr during interactive SSH; writing to %s\n", path)
				}
				a.logHandle.PauseStderr(true)
			} else {
				a.logHandle.PauseStderr(false)
			}
		},
	})
	if err != nil || code != 0 {
		return &ExitError{Code: code, Err: a.sshError(err)}
	}
	return nil
}

func printAssets(out io.Writer, items []topsag.Asset, asJSON bool) error {
	// Build an allowlist, never serialize raw server objects into CLI output.
	type account struct {
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
	}
	type asset struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		RawID     string    `json:"raw_id"`
		AssetName string    `json:"asset_name"`
		IP        string    `json:"ip"`
		Accounts  []account `json:"accounts"`
	}
	rows := make([]asset, 0, len(items))
	for _, item := range items {
		id, name := item.Labels()
		row := asset{ID: id, Name: name, RawID: string(item.ID), AssetName: item.Name, IP: item.IP, Accounts: []account{}}
		for _, a := range item.Accounts {
			row.Accounts = append(row.Accounts, account{a.Name, a.Protocol})
		}
		rows = append(rows, row)
	}
	if asJSON {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		return encoder.Encode(rows)
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tIP\tACCOUNTS")
	for _, r := range rows {
		var accounts []string
		for _, a := range r.Accounts {
			accounts = append(accounts, clean(a.Name)+" ("+clean(a.Protocol)+")")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", clean(r.ID), clean(r.Name), clean(r.IP), strings.Join(accounts, ", "))
	}
	return w.Flush()
}
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
}
