package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Darley-Wey/topsag-cli/v2/internal/credential"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"golang.org/x/crypto/ssh"
)

func TestParseSSHTarget(t *testing.T) {
	tests := []struct {
		raw, accountFlag string
		wantTarget       string
		wantAccount      string
		wantErr          bool
	}{
		{raw: "web", wantTarget: "web", wantAccount: ""},
		{raw: "web", accountFlag: "ops", wantTarget: "web", wantAccount: "ops"},
		{raw: "ops@web", wantTarget: "web", wantAccount: "ops"},
		{raw: "ops@web", accountFlag: "ops", wantTarget: "web", wantAccount: "ops"},
		{raw: "alice@corp@192.0.2.10", wantTarget: "192.0.2.10", wantAccount: "alice@corp"},
		{raw: "ops@web", accountFlag: "root", wantErr: true},
		{raw: "@web", wantErr: true},
		{raw: "web@", wantErr: true},
		{raw: " @web", wantErr: true},
		{raw: "ops@ ", wantErr: true},
		{raw: "", wantErr: true},
		{raw: "   ", wantErr: true},
	}
	for _, tc := range tests {
		target, acc, err := parseSSHTarget(tc.raw, tc.accountFlag)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("parseSSHTarget(%q, %q): expected error, got (%q, %q)", tc.raw, tc.accountFlag, target, acc)
			}
			continue
		}
		if err != nil || target != tc.wantTarget || acc != tc.wantAccount {
			t.Fatalf("parseSSHTarget(%q, %q) = (%q, %q, %v), want (%q, %q, nil)", tc.raw, tc.accountFlag, target, acc, err, tc.wantTarget, tc.wantAccount)
		}
	}
}

func TestSSHValidationAndInterspersedScope(t *testing.T) {
	invalid := [][]string{
		{"ssh"},
		{"ssh", "web", ""},
		{"ssh", "web", "   "},
		{"ssh", "-t", "-T", "web", "uptime"},
		{"ssh", "-l", "root", "ops@web", "uptime"},
		{"ssh", "@web", "uptime"},
		{"ssh", "web@", "uptime"},
	}
	for _, args := range invalid {
		cmd := New("test")
		cmd.SetArgs(args)
		cmd.SetIn(strings.NewReader(""))
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("invalid ssh args accepted: %v", args)
		}
	}

	// Non-terminal interactive ssh without -T should fail before contacting the bastion.
	cmd := New("test")
	cmd.SetArgs([]string{"--config", filepath.Join(t.TempDir(), "config.toml"), "--url", "https://bastion.example.com", "--username", "alice", "--no-store", "ssh", "web"})
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "requires a terminal") {
		t.Fatalf("expected non-terminal interactive ssh error, got: %v", err)
	}
}

type recordedSSHCall struct {
	account string
	pty     bool
	shell   bool
	command string
	stdin   string
}

func startLocalSSHExecServer(t *testing.T, expectUser, expectPass, remoteStderr string, exitCode uint32, onCall func(recordedSSHCall)) int {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == expectUser && string(pass) == expectPass {
				return &ssh.Permissions{}, nil
			}
			return nil, io.ErrUnexpectedEOF
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, requests, err := newChan.Accept()
					if err != nil {
						return
					}
					go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
						defer ch.Close()
						var gotPTY bool
						for req := range reqs {
							switch req.Type {
							case "pty-req":
								gotPTY = true
								req.Reply(true, nil)
							case "exec":
								var payload struct{ Command string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								req.Reply(true, nil)
								onCall(recordedSSHCall{pty: gotPTY, command: payload.Command})
								io.WriteString(ch, "ok:"+payload.Command+"\n")
								if remoteStderr != "" {
									io.WriteString(ch.Stderr(), remoteStderr)
								}
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{exitCode}))
								return
							case "shell":
								req.Reply(true, nil)
								b, _ := io.ReadAll(ch)
								onCall(recordedSSHCall{pty: gotPTY, shell: true, stdin: string(b)})
								io.WriteString(ch, "shell:"+string(b))
								ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{exitCode}))
								return
							default:
								req.Reply(false, nil)
							}
						}
					}(ch, requests)
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func startMockTopSAGServer(t *testing.T, sessionID, sshPass, accountsJSON string, expireOddAssetCalls bool, onAccount func(string)) *httptest.Server {
	t.Helper()
	var assetCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mgt/login/imgCodeStatus":
			fmt.Fprint(w, `{"status":200,"data":false}`)
		case "/mgt/login/userNameAndPwdAuth":
			info := topsag.Encrypt(`{"userName":"alice","userId":"7","companyAlias":"default"}`)
			fmt.Fprintf(w, `{"status":200,"data":{"token":"fresh-tok","userInfo":%q}}`, info)
		case "/mgt/asset/listOfOperational":
			if expireOddAssetCalls && assetCalls.Add(1)%2 == 1 {
				fmt.Fprint(w, `{"status":5008}`)
				return
			}
			fmt.Fprintf(w, `{"status":200,"data":{"list":[{"_id":"asset-1","assetName":"192e0e2e10-web-prod","assetIp":"192.0.2.10","account":%s,"protocols":[{"name":"SSH","port":"22"}]}]}}`, accountsJSON)
		case "/mgt/account/insertVerifyPwd":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if onAccount != nil {
				if acc, _ := body["accountName"].(string); acc != "" {
					onAccount(acc)
				}
			}
			fmt.Fprint(w, `{"status":200,"data":"temp-user-1"}`)
		case "/opt/asset/findUserInfo":
			fmt.Fprintf(w, `{"status":200,"data":%q}`, sshPass)
		case "/config/sso/getServerIp":
			fmt.Fprint(w, `{"status":200,"data":"127.0.0.1"}`)
		case "/opt/asset/offLine_getSSOStatus":
			fmt.Fprintf(w, `{"status":200,"data":{"conductAudit":%q}}`, sessionID)
		case "/mgt/keep/keepAlive":
			fmt.Fprint(w, `{"status":200,"data":null}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSSHOpenSSHSubsetAndExecCompatibility(t *testing.T) {
	clearLogEnv(t)
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	expectUser := base64.StdEncoding.EncodeToString([]byte("default@ssh-session-42"))
	expectPass := "ssh-one-time-pw"

	var mu sync.Mutex
	var lastAccount string
	var lastCall recordedSSHCall

	record := func(call recordedSSHCall) {
		mu.Lock()
		call.account = lastAccount
		lastCall = call
		mu.Unlock()
	}
	sshPort := startLocalSSHExecServer(t, expectUser, expectPass, "", 0, record)
	exitPort := startLocalSSHExecServer(t, expectUser, expectPass, "", 23, record)

	accounts := `[{"_id":"acc-root","account":"root","protocol":"SSH","authType":0},{"_id":"acc-ops","account":"ops","protocol":"SSH","authType":0}]`
	api := startMockTopSAGServer(t, "ssh-session-42", expectPass, accounts, false, func(acc string) {
		mu.Lock()
		lastAccount = acc
		mu.Unlock()
	})

	t.Setenv("TOPSAG_PASSWORD", "login-secret-pw")
	baseArgs := []string{"--config", cfgPath, "--url", api.URL, "--username", "alice", "--no-store"}

	// 1. OpenSSH-style `topsag ssh --timeout 10s -l ops -p PORT --accept-new web-prod ls -la --help --timeout 5s`:
	//    flags before TARGET are parsed; everything after TARGET goes untouched to the remote command.
	out, stderr, err := runCLI(append(append([]string{}, baseArgs...),
		"ssh", "--timeout", "10s", "-l", "ops", "-p", fmt.Sprint(sshPort), "--accept-new",
		"web-prod", "ls", "-la", "--help", "--timeout", "5s",
	)...)
	if err != nil {
		t.Fatalf("ssh exec failed: %v\nstderr:\n%s", err, stderr)
	}
	if out != "ok:ls -la --help --timeout 5s\n" {
		t.Fatalf("unexpected stdout: %q", out)
	}
	mu.Lock()
	got := lastCall
	mu.Unlock()
	if got.account != "ops" || !got.pty || got.command != "ls -la --help --timeout 5s" {
		t.Fatalf("unexpected ssh call: %+v", got)
	}

	// 2. `--` before TARGET also works (standard OpenSSH flag terminator).
	out, stderr, err = runCLI(append(append([]string{}, baseArgs...),
		"ssh", "-l", "ops", "-p", fmt.Sprint(sshPort), "--", "web-prod", "uptime",
	)...)
	if err != nil || out != "ok:uptime\n" {
		t.Fatalf("ssh with -- before target failed: out=%q stderr=%q err=%v", out, stderr, err)
	}

	// 3. OpenSSH-style `account@TARGET` with `-T` (no PTY) and non-zero exit code propagation.
	_, _, err = runCLI(append(append([]string{}, baseArgs...),
		"ssh", "-T", "-p", fmt.Sprint(exitPort), "--accept-new",
		"root@web-prod", "exit 23",
	)...)
	var exitErr *ExitError
	if !errors.As(err, &exitErr) || exitErr.Code != 23 {
		t.Fatalf("expected ExitError(23), got: %v", err)
	}
	mu.Lock()
	got = lastCall
	mu.Unlock()
	if got.account != "root" || got.pty || got.command != "exit 23" {
		t.Fatalf("unexpected -T ssh call: %+v", got)
	}

	// 4. `topsag ssh -T` with piped stdin (no remote command) opens a non-PTY shell.
	cmd := New("test")
	var shellOut, shellErr bytes.Buffer
	cmd.SetIn(strings.NewReader("uptime\n"))
	cmd.SetOut(&shellOut)
	cmd.SetErr(&shellErr)
	cmd.SetArgs(append(append([]string{}, baseArgs...), "ssh", "-T", "-p", fmt.Sprint(sshPort), "ops@web-prod"))
	if err := cmd.Execute(); err != nil {
		t.Fatalf("ssh -T shell failed: %v\nstderr:\n%s", err, shellErr.String())
	}
	if shellOut.String() != "shell:uptime\n" {
		t.Fatalf("unexpected shell stdout: %q", shellOut.String())
	}
	mu.Lock()
	got = lastCall
	mu.Unlock()
	if !got.shell || got.pty || got.stdin != "uptime\n" {
		t.Fatalf("unexpected non-pty shell call: %+v", got)
	}

	// 5. `topsag exec` stays backwards-compatible with flags placed after TARGET.
	out, stderr, err = runCLI(append(append([]string{}, baseArgs...),
		"exec", "web-prod", "--account", "ops", "--ssh-port", fmt.Sprint(sshPort), "--no-tty", "--", "hostname; uptime",
	)...)
	if err != nil {
		t.Fatalf("compat exec failed: %v\nstderr:\n%s", err, stderr)
	}
	if out != "ok:hostname; uptime\n" {
		t.Fatalf("unexpected exec stdout: %q", out)
	}
	mu.Lock()
	got = lastCall
	mu.Unlock()
	if got.account != "ops" || got.pty || got.command != "hostname; uptime" {
		t.Fatalf("unexpected compat exec call: %+v", got)
	}
}

type staleSessionStore struct {
	session string
}

func (s *staleSessionStore) Get(service, _ string) (string, error) {
	if service == credential.SessionService {
		return s.session, nil
	}
	return "", errors.New("not found")
}
func (s *staleSessionStore) Set(_, _, _ string) error { return errors.New("store unavailable") }
func (s *staleSessionStore) Delete(_, _ string) error { return nil }

func TestRemoteCommandSuppressesClientStatusMessages(t *testing.T) {
	clearLogEnv(t)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.toml")
	// Point log dir at a regular file so diagnostic file writes fail and trigger OnFileError.
	badLogDir := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(badLogDir, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TOPSAG_LOG_DIR", badLogDir)

	expectUser := base64.StdEncoding.EncodeToString([]byte("default@ssh-session-77"))
	expectPass := "ssh-reauth-pw"
	sshPort := startLocalSSHExecServer(t, expectUser, expectPass, "remote err\n", 0, func(recordedSSHCall) {})
	accounts := `[{"_id":"acc-ops","account":"ops","protocol":"SSH","authType":0}]`
	api := startMockTopSAGServer(t, "ssh-session-77", expectPass, accounts, true, nil)

	t.Setenv("TOPSAG_PASSWORD", "login-secret-pw")
	staleSession := `{"token":"stale-tok","user_info":{"userName":"alice","userId":"7","companyAlias":"default"},"company_alias":"default"}`

	runWithStore := func(args ...string) (string, string, error) {
		a := &app{version: "test", store: &staleSessionStore{session: staleSession}}
		root := newWithApp(a)
		var stdout, stderr bytes.Buffer
		root.SetIn(strings.NewReader(""))
		root.SetOut(&stdout)
		root.SetErr(&stderr)
		root.SetArgs(append([]string{"--config", cfgPath, "--url", api.URL, "--username", "alice"}, args...))
		err := root.Execute()
		return stdout.String(), stderr.String(), err
	}

	// Remote command via `topsag ssh` preserves remote stderr and suppresses all client status warnings.
	out, stderr, err := runWithStore("ssh", "-T", "-p", fmt.Sprint(sshPort), "--accept-new", "web-prod", "uptime")
	if err != nil {
		t.Fatalf("ssh command failed: %v\nstderr:\n%s", err, stderr)
	}
	if out != "ok:uptime\n" || stderr != "remote err\n" {
		t.Fatalf("unexpected ssh output: out=%q stderr=%q", out, stderr)
	}

	// Remote command via `topsag exec` also preserves only remote output.
	out, stderr, err = runWithStore("exec", "web-prod", "--ssh-port", fmt.Sprint(sshPort), "--no-tty", "--", "uptime")
	if err != nil {
		t.Fatalf("exec command failed: %v\nstderr:\n%s", err, stderr)
	}
	if out != "ok:uptime\n" || stderr != "remote err\n" {
		t.Fatalf("unexpected exec output: out=%q stderr=%q", out, stderr)
	}

	// Own CLI command (`topsag assets`) still reports session expiration and log warnings on stderr.
	_, stderr, err = runWithStore("assets")
	if err != nil {
		t.Fatalf("assets failed: %v\nstderr:\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "Session expired; logging in again.") {
		t.Fatalf("expected session expired notice on assets stderr, got: %q", stderr)
	}
	if !strings.Contains(stderr, "Warning: diagnostic file operation failed") {
		t.Fatalf("expected diagnostic file warning on assets stderr, got: %q", stderr)
	}
}
