package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/Darley-Wey/topsag-cli/v2/internal/sshclient"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func TestParseSCPArgs(t *testing.T) {
	// Upload
	spec, err := parseSCPArgs("./local.txt", "web:/tmp/out.txt")
	if err != nil || spec.direction != sshclient.CopyUpload || spec.target != "web" || spec.localPath != "./local.txt" || spec.remotePath != "/tmp/out.txt" {
		t.Fatalf("upload parse: %+v %v", spec, err)
	}
	// Download with empty remote path (home dir)
	spec, err = parseSCPArgs("dev-project-ragflow:", "./dest/")
	if err != nil || spec.direction != sshclient.CopyDownload || spec.target != "dev-project-ragflow" || spec.remotePath != "" || spec.localPath != "./dest/" {
		t.Fatalf("download parse: %+v %v", spec, err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	spec, err = parseSCPArgs("web:/tmp/out.txt", "~/downloads/")
	if want := filepath.Join(home, "downloads") + string(os.PathSeparator); err != nil || spec.localPath != want {
		t.Fatalf("download directory: got %q, want %q (err=%v)", spec.localPath, want, err)
	}
	// Paths with colons can be made explicitly local on any platform.
	for _, local := range []string{`./file:with:colon`, `dir/sub:file`} {
		spec, err = parseSCPArgs(local, "web:/tmp/")
		if err != nil || spec.direction != sshclient.CopyUpload || spec.localPath != local {
			t.Fatalf("local path %q misclassified: %+v %v", local, spec, err)
		}
	}
	if runtime.GOOS == "windows" {
		for _, local := range []string{`C:\Users\alice\a.txt`, `C:/a.txt`} {
			spec, err = parseSCPArgs(local, "web:/tmp/")
			if err != nil || spec.localPath != local {
				t.Fatalf("Windows path %q misclassified: %+v %v", local, spec, err)
			}
		}
	} else {
		for _, remote := range []string{"c:", "c:/remote"} {
			spec, err = parseSCPArgs(remote, "./dest")
			if err != nil || spec.target != "c" || spec.direction != sshclient.CopyDownload {
				t.Fatalf("single-letter alias %q misclassified: %+v %v", remote, spec, err)
			}
		}
	}
	// Reject both local, both remote, or missing host before colon.
	for _, pair := range [][2]string{
		{"./a", "./b"},
		{"web:/a", "db:/b"},
		{":/a", "./b"},
		{"", "web:/tmp"},
	} {
		if _, err := parseSCPArgs(pair[0], pair[1]); err == nil {
			t.Fatalf("accepted invalid scp args: %v", pair)
		}
	}
}

func TestSelectorForProtocolAllowsSSHAliasInSCP(t *testing.T) {
	idx := 0
	cfg := config.Config{
		Hosts: []config.Host{
			{Name: "web", AssetName: "web-prod", Account: "ops", AccountIndex: &idx, Protocol: "SSH"},
		},
	}
	sel, err := selectorForProtocol(cfg, "web", "", "SFTP")
	if err != nil {
		t.Fatalf("expected SSH alias to work for SFTP: %v", err)
	}
	if sel.Target != "web-prod" || sel.Account != "ops" || sel.Protocol != "SFTP" || sel.AccountIndex != nil {
		t.Fatalf("unexpected selector: %+v", sel)
	}
}

func startLocalSFTPServer(t *testing.T, rootDir, expectUser, expectPass string) int {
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
						for req := range reqs {
							if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
								req.Reply(true, nil)
								srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(rootDir))
								if err != nil {
									return
								}
								_ = srv.Serve()
								_ = srv.Close()
								return
							}
							req.Reply(false, nil)
						}
					}(ch, requests)
				}
			}(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestSCPEndToEndUploadAndDownloadViaSFTPProtocol(t *testing.T) {
	clearLogEnv(t)
	remoteDir := t.TempDir()
	localDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	logFile := filepath.Join(t.TempDir(), "scp.log")

	expectUser := base64.StdEncoding.EncodeToString([]byte("default@sftp-session-99"))
	expectPass := "sftp-one-time-pw"
	sftpPort := startLocalSFTPServer(t, remoteDir, expectUser, expectPass)

	var seenVerifyProto, seenSSOProto string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mgt/login/imgCodeStatus":
			fmt.Fprint(w, `{"status":200,"data":false}`)
		case "/mgt/login/userNameAndPwdAuth":
			info := topsag.Encrypt(`{"userName":"alice","userId":"7","companyAlias":"default"}`)
			fmt.Fprintf(w, `{"status":200,"data":{"token":"tok-sftp","userInfo":%q}}`, info)
		case "/mgt/asset/listOfOperational":
			fmt.Fprint(w, `{"status":200,"data":{"list":[{"_id":"asset-1","assetName":"192e0e2e10-web-prod","assetIp":"192.0.2.10","account":[{"_id":"acc-ssh","account":"ops","protocol":"SSH","authType":0},{"_id":"acc-sftp","account":"ops","protocol":"SFTP","authType":0}],"protocols":[{"name":"SSH","port":"22"},{"name":"SFTP","port":"22"}]}]}}`)
		case "/mgt/account/insertVerifyPwd":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			seenVerifyProto, _ = body["protocol"].(string)
			fmt.Fprint(w, `{"status":200,"data":"temp-user-1"}`)
		case "/opt/asset/findUserInfo":
			fmt.Fprintf(w, `{"status":200,"data":%q}`, expectPass)
		case "/config/sso/getServerIp":
			fmt.Fprint(w, `{"status":200,"data":"127.0.0.1"}`)
		case "/opt/asset/offLine_getSSOStatus":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			plain, _ := topsag.Decrypt(body["info"])
			var info map[string]any
			_ = json.Unmarshal(plain, &info)
			seenSSOProto, _ = info["protocol"].(string)
			fmt.Fprint(w, `{"status":200,"data":{"conductAudit":"sftp-session-99"}}`)
		case "/mgt/keep/keepAlive":
			fmt.Fprint(w, `{"status":200,"data":null}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer api.Close()

	t.Setenv("TOPSAG_PASSWORD", "login-secret-pw")

	// Upload a local file via `topsag scp`.
	srcFile := filepath.Join(localDir, "hello.txt")
	if err := os.WriteFile(srcFile, []byte("hello-topsag-sftp"), 0644); err != nil {
		t.Fatal(err)
	}
	out, stderr, err := runCLI(
		"--config", cfgPath,
		"--url", api.URL,
		"--username", "alice",
		"--no-store",
		"--log-level", "debug",
		"--log-file", logFile,
		"scp",
		"-P", fmt.Sprint(sftpPort),
		"--accept-new",
		srcFile,
		"web-prod:~/uploaded.txt",
	)
	if err != nil {
		t.Fatalf("scp upload failed: %v\nstderr:\n%s", err, stderr)
	}
	if out != "" {
		t.Fatalf("scp upload polluted stdout: %q", out)
	}
	if seenVerifyProto != "SFTP" || seenSSOProto != "SFTP" {
		t.Fatalf("expected SFTP protocol in SSO calls, got verify=%q sso=%q", seenVerifyProto, seenSSOProto)
	}
	got, err := os.ReadFile(filepath.Join(remoteDir, "uploaded.txt"))
	if err != nil || string(got) != "hello-topsag-sftp" {
		t.Fatalf("uploaded content mismatch: %q %v", got, err)
	}

	// Download the file back via `topsag scp`.
	dstFile := filepath.Join(localDir, "back.txt")
	out, stderr, err = runCLI(
		"--config", cfgPath,
		"--url", api.URL,
		"--username", "alice",
		"--no-store",
		"scp",
		"-P", fmt.Sprint(sftpPort),
		"-q",
		"web-prod:~/uploaded.txt",
		dstFile,
	)
	if err != nil {
		t.Fatalf("scp download failed: %v\nstderr:\n%s", err, stderr)
	}
	if out != "" || stderr != "" {
		t.Fatalf("quiet scp download produced output: out=%q stderr=%q", out, stderr)
	}
	gotBack, err := os.ReadFile(dstFile)
	if err != nil || !bytes.Equal(gotBack, []byte("hello-topsag-sftp")) {
		t.Fatalf("downloaded content mismatch: %q %v", gotBack, err)
	}

	// Fast-fail on missing local file before hitting the bastion.
	if _, _, err := runCLI("--config", cfgPath, "scp", filepath.Join(localDir, "missing.txt"), "web-prod:/tmp/"); err == nil {
		t.Fatal("expected missing local file error")
	}

	// Ensure no secrets leaked into the debug log.
	logBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logBytes)
	for _, secret := range []string{"login-secret-pw", "tok-sftp", expectPass, expectUser, "temp-user-1", "sftp-session-99"} {
		if strings.Contains(logText, secret) {
			t.Fatalf("secret %q leaked into scp log:\n%s", secret, logText)
		}
	}
}
