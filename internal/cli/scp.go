package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/Darley-Wey/topsag-cli/v2/internal/sshclient"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"github.com/spf13/cobra"
)

func (a *app) scpCommand() *cobra.Command {
	var recursive, quiet, acceptNew bool
	var account, protocol, knownHosts string
	var sshPort int

	cmd := &cobra.Command{
		Use:   "scp SOURCE TARGET",
		Short: "Copy files or directories to or from a TopSAG asset over SFTP",
		Long: "Copy a file or directory between the local machine and a TopSAG asset using the bastion's SFTP channel.\n" +
			"Use TARGET:PATH for the remote side (like OpenSSH scp).\n" +
			"Examples:\n" +
			"  topsag scp ./app.tar.gz web:/tmp/\n" +
			"  topsag scp web:/var/log/app.log ./\n" +
			"  topsag scp -r ./dist web:/opt/app",
		Args: cobra.ExactArgs(2),
		RunE: a.wrapRunE(func(cmd *cobra.Command, args []string) error {
			return a.scp(cmd, args[0], args[1], scpFlags{
				recursive:  recursive,
				quiet:      quiet,
				account:    account,
				protocol:   protocol,
				sshPort:    sshPort,
				knownHosts: knownHosts,
				acceptNew:  acceptNew,
			})
		}),
	}
	cmd.Flags().BoolVarP(&recursive, "recursive", "r", false, "Recursively copy entire directories")
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Suppress file transfer progress output")
	cmd.Flags().StringVar(&account, "account", "", "Authorized SFTP/SSH account name")
	cmd.Flags().StringVar(&protocol, "protocol", "SFTP", "Bastion protocol entry to use (SFTP or SSH)")
	cmd.Flags().IntVarP(&sshPort, "ssh-port", "P", 0, "Bastion SSH/SFTP port (default config or 2222)")
	cmd.Flags().StringVar(&knownHosts, "known-hosts", "", "Tool-owned known_hosts file (default beside config)")
	cmd.Flags().BoolVar(&acceptNew, "accept-new", false, "Trust previously unseen host keys; changed keys are rejected")
	return cmd
}

type scpFlags struct {
	recursive  bool
	quiet      bool
	account    string
	protocol   string
	sshPort    int
	knownHosts string
	acceptNew  bool
}

type scpTransferSpec struct {
	direction  sshclient.CopyDirection
	target     string
	localPath  string
	remotePath string
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func parseSCPEndpoint(arg string) (target, remotePath string, isRemote bool, err error) {
	if arg == "" {
		return "", "", false, errors.New("path argument cannot be empty")
	}
	if strings.HasPrefix(arg, "/") || strings.HasPrefix(arg, "./") || strings.HasPrefix(arg, "../") ||
		strings.HasPrefix(arg, `\`) || strings.HasPrefix(arg, `.\`) || strings.HasPrefix(arg, `..\`) {
		return "", "", false, nil
	}
	colon := strings.IndexByte(arg, ':')
	if colon < 0 {
		return "", "", false, nil
	}
	// Treat Windows drive letters (e.g. C:\foo or C:/foo) as local paths.
	if runtime.GOOS == "windows" && colon == 1 && isASCIIAlpha(arg[0]) && (len(arg) == 2 || arg[2] == '\\' || arg[2] == '/') {
		return "", "", false, nil
	}
	// A path separator before ':' denotes a local path containing a colon (OpenSSH scp rule).
	if strings.ContainsAny(arg[:colon], `/\`) {
		return "", "", false, nil
	}
	if colon == 0 {
		return "", "", false, fmt.Errorf("invalid remote endpoint %q: missing target before ':'", arg)
	}
	return arg[:colon], arg[colon+1:], true, nil
}

func parseSCPArgs(src, dst string) (scpTransferSpec, error) {
	srcTarget, srcRemotePath, srcIsRemote, err := parseSCPEndpoint(src)
	if err != nil {
		return scpTransferSpec{}, err
	}
	dstTarget, dstRemotePath, dstIsRemote, err := parseSCPEndpoint(dst)
	if err != nil {
		return scpTransferSpec{}, err
	}
	switch {
	case !srcIsRemote && !dstIsRemote:
		return scpTransferSpec{}, errors.New("either SOURCE or TARGET must specify a remote host (expected TARGET:PATH)")
	case srcIsRemote && dstIsRemote:
		return scpTransferSpec{}, errors.New("remote-to-remote copy is not supported; specify one local path and one TARGET:PATH")
	case !srcIsRemote && dstIsRemote:
		return scpTransferSpec{
			direction:  sshclient.CopyUpload,
			target:     dstTarget,
			localPath:  config.ExpandPath(src),
			remotePath: dstRemotePath,
		}, nil
	default:
		localPath := config.ExpandPath(dst)
		if os.IsPathSeparator(dst[len(dst)-1]) && !os.IsPathSeparator(localPath[len(localPath)-1]) {
			localPath += string(os.PathSeparator)
		}
		return scpTransferSpec{
			direction:  sshclient.CopyDownload,
			target:     srcTarget,
			localPath:  localPath,
			remotePath: srcRemotePath,
		}, nil
	}
}

func selectorForProtocol(cfg config.Config, target, account, protocol string) (topsag.Selector, error) {
	wantProto := strings.ToUpper(strings.TrimSpace(protocol))
	if wantProto == "" {
		wantProto = "SSH"
	}
	s := topsag.Selector{Target: target, Account: account, Protocol: wantProto}
	for _, h := range cfg.Hosts {
		if h.Name != target {
			continue
		}
		if h.Protocol != "" {
			if wantProto == "SSH" && !strings.EqualFold(h.Protocol, "SSH") {
				return s, errors.New("this alias uses a non-SSH protocol")
			}
			if wantProto == "SFTP" && !strings.EqualFold(h.Protocol, "SFTP") && !strings.EqualFold(h.Protocol, "SSH") {
				return s, errors.New("this alias uses a non-SSH/SFTP protocol")
			}
		}
		s.Target, s.ID, s.Index = h.AssetName, h.AssetID, h.AssetIndex
		if s.Target == "" && s.ID == "" && s.Index == nil {
			zero := 0
			s.Index = &zero
		} // v1 alias default
		if account == "" {
			s.Account = h.Account
			if h.Protocol == "" || strings.EqualFold(h.Protocol, wantProto) {
				s.AccountIndex = h.AccountIndex
			}
		}
		break
	}
	return s, nil
}

func (a *app) scp(cmd *cobra.Command, src, dst string, opts scpFlags) error {
	spec, err := parseSCPArgs(src, dst)
	if err != nil {
		return err
	}
	wantProto := strings.ToUpper(strings.TrimSpace(opts.protocol))
	if wantProto == "" {
		wantProto = "SFTP"
	}
	if wantProto != "SFTP" && wantProto != "SSH" {
		return fmt.Errorf("--protocol must be SFTP or SSH (got %q)", opts.protocol)
	}
	// Fail fast on missing local source or directory without -r before contacting the bastion.
	if spec.direction == sshclient.CopyUpload {
		info, statErr := os.Stat(spec.localPath)
		if statErr != nil {
			return statErr
		}
		if info.IsDir() && !opts.recursive {
			return fmt.Errorf("%s is a directory; use -r to copy directories", spec.localPath)
		}
	}

	cfg, err := a.prepare(cmd, false)
	if err != nil {
		return err
	}
	port := opts.sshPort
	if port == 0 {
		port = cfg.SSHPort
	}
	if port < 1 || port > 65535 {
		return errors.New("--ssh-port must be between 1 and 65535")
	}
	s, err := selectorForProtocol(cfg, spec.target, opts.account, wantProto)
	if err != nil {
		return err
	}
	client := a.client(cfg)
	defer client.Close()
	assets, err := a.assets(cmd, client, cfg, false)
	if err != nil {
		return a.websiteError(err, cfg)
	}
	target, err := topsag.Select(assets, s)
	if err != nil {
		return err
	}
	a.log().Info("target selected",
		"target", spec.target,
		"asset_id", string(target.Asset.ID),
		"asset_name", target.Asset.Name,
		"asset_ip", target.Asset.IP,
		"account", target.Account.Name,
		"protocol", target.Account.Protocol,
		"mode", "scp-"+spec.direction.String(),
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
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %v; the bastion may terminate this session.\n", err)
		})
	}()
	defer func() { cancel(); <-done }()

	knownHosts, legacyKnownHosts := config.KnownHostsPaths(a.path, opts.knownHosts)
	_, err = sshclient.Copy(ctx, info, sshclient.CopyOptions{
		Direction:        spec.direction,
		LocalPath:        spec.localPath,
		RemotePath:       spec.remotePath,
		Recursive:        opts.recursive,
		Quiet:            opts.quiet,
		Timeout:          a.timeout,
		KnownHosts:       knownHosts,
		LegacyKnownHosts: legacyKnownHosts,
		AcceptNew:        opts.acceptNew,
		ConfirmHost: func(label string) (bool, error) {
			if !isTerminal(cmd.InOrStdin()) {
				return false, nil
			}
			reply, err := a.prompt(cmd, label+" [yes/no]", "")
			return sshclient.IsYes(reply), err
		},
		Stderr: cmd.ErrOrStderr(),
		Logger: a.log().With("component", "sftp"),
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return &ExitError{Code: 130, Err: err}
		}
		return a.sshError(scpDisplayError{err})
	}
	return nil
}

// A remote peer can supply error and path text. Preserve the error chain
// for classification while escaping control characters shown on stderr.
type scpDisplayError struct {
	error
}

func (e scpDisplayError) Error() string {
	quoted := strconv.QuoteToGraphic(e.error.Error())
	return quoted[1 : len(quoted)-1]
}

func (e scpDisplayError) Unwrap() error { return e.error }
