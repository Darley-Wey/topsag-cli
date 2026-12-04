package topsag

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLegacyTLSIsExplicitAndPreservesCertificateVerification(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"status":200,"data":{"list":[]}}`) }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384}}
	s.StartTLS()
	defer s.Close()
	for _, tc := range []struct{ legacy, insecure, success bool }{{false, true, false}, {true, false, false}, {true, true, true}} {
		var opts []ClientOption
		if tc.legacy {
			opts = append(opts, WithLegacyTLS())
		}
		c := NewClient(s.URL, tc.insecure, time.Second, opts...)
		_, err := c.Assets(context.Background())
		c.Close()
		if (err == nil) != tc.success {
			t.Errorf("legacy=%v insecure=%v: %v", tc.legacy, tc.insecure, err)
		}
	}
}

func TestCryptoLegacyVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/crypto_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct{ Plain, Encoded string }
	if err = json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		if got := Encrypt(v.Plain); got != v.Encoded {
			t.Fatalf("ciphertext mismatch for %q", v.Plain)
		}
		got, err := Decrypt(v.Encoded)
		if err != nil || string(got) != v.Plain {
			t.Fatalf("decrypt: %q %v", got, err)
		}
	}
	for _, bad := range []string{"%", base64.StdEncoding.EncodeToString([]byte("YQ=="))} {
		if _, err := Decrypt(bad); err == nil {
			t.Fatal("accepted malformed ciphertext")
		}
	}
}

func TestLoginPaginationAndConnectionProtocol(t *testing.T) {
	var paths []string
	var token = ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if token != "" && r.Header.Get("token") != token {
			t.Errorf("stale token on %s: %q", r.URL.Path, r.Header.Get("token"))
		}
		w.Header().Set("Content-Type", "application/json")
		write := func(data any) { json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": data}) }
		switch r.URL.Path {
		case "/mgt/login/imgCodeStatus":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "captcha-session"})
			write(true)
		case "/mgt/login/code":
			if c, err := r.Cookie("sid"); err != nil || c.Value != "captcha-session" {
				t.Error("missing captcha cookie")
			}
			w.Write([]byte("image"))
		case "/mgt/login/userNameAndPwdAuth":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			plain, err := Decrypt(body["sCode"])
			if err != nil {
				t.Error(err)
			}
			var fields map[string]string
			json.Unmarshal(plain, &fields)
			password, _ := Decrypt(fields["sCharacter"])
			if fields["sUser"] != "alice@default" || fields["code"] != "1234" || string(password) != "secret-login-pw" {
				t.Error("incorrect login envelope")
			}
			token = "token1"
			w.Header().Set("token", token)
			info, _ := encryptJSON(map[string]any{"userName": "alice", "userId": 17, "companyAlias": "default"})
			write(map[string]any{"userInfo": info})
		case "/mgt/asset/listOfOperational":
			var req struct {
				Page struct{ Limit, CurPage, StartIndex int }
			}
			json.NewDecoder(r.Body).Decode(&req)
			var list []map[string]any
			if req.Page.CurPage == 1 {
				for i := 0; i < 100; i++ {
					list = append(list, map[string]any{"assetName": fmt.Sprintf("host-%d", i)})
				}
				token = "token2"
				w.Header().Set("token", token)
			} else {
				if req.Page.CurPage != 2 || req.Page.StartIndex != 100 || req.Page.Limit != 100 {
					t.Errorf("bad pagination: %+v", req.Page)
				}
				list = []map[string]any{{"_id": "asset101", "assetName": "192e0e2e1-web-prod", "assetIp": "192.0.2.1", "account": []map[string]any{{"_id": "acc1", "account": "ops", "protocol": "SSH", "authType": 0}}, "protocols": []map[string]any{{"name": "SSH", "port": 22}}}}
			}
			write(map[string]any{"list": list})
		case "/mgt/account/insertVerifyPwd":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if body["userId"] != "17" || body["accountId"] != "acc1" || body["operateType"] != "agent" {
				t.Errorf("incorrect verify fields: %#v", body)
			}
			write("temporary-user")
		case "/opt/asset/findUserInfo":
			if r.URL.Query().Get("userName") != "alice" {
				t.Error("bad userName")
			}
			token = "token3"
			w.Header().Set("token", token)
			write("one-time-password")
		case "/config/sso/getServerIp":
			write("ssh.example.com")
		case "/opt/asset/offLine_getSSOStatus":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			plain, _ := Decrypt(body["info"])
			var info map[string]any
			json.Unmarshal(plain, &info)
			if info["userNameId"] != "temporary-user" || info["assetId"] != "asset101" || info["assetName"] != "192e0e2e1-web-prod" || info["loginType"] != "2" {
				t.Error("bad SSO envelope")
			}
			write(map[string]string{"conductAudit": "session-id"})
		case "/mgt/keep/keepAlive":
			write(nil)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := NewClient(server.URL, false, time.Second, WithLogger(logger))
	defer c.Close()
	err := c.Login(context.Background(), "alice@default", "secret-login-pw", "zh-cn", 1, func(b []byte, _ int) (string, error) {
		if string(b) != "image" {
			t.Error("missing image")
		}
		return "1234", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	assets, err := c.Assets(context.Background())
	if err != nil || len(assets) != 101 {
		t.Fatalf("assets %d: %v", len(assets), err)
	}
	target, err := Select(assets, Selector{Target: "web-prod"})
	if err != nil {
		t.Fatal(err)
	}
	info, err := c.ConnectInfo(context.Background(), target, 2222)
	if err != nil {
		t.Fatal(err)
	}
	user, _ := base64.StdEncoding.DecodeString(info.User)
	if string(user) != "default@session-id" || info.Host != "ssh.example.com" || info.Password != "one-time-password" {
		t.Fatal("incorrect SSH connection parameters")
	}
	if err = c.KeepAlive(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.Session().Token != "token3" {
		t.Error("token was not refreshed")
	}
	if len(paths) != 10 {
		t.Errorf("unexpected calls: %v", paths)
	}
	logs := logBuf.String()
	for _, want := range []string{"login succeeded", "fetched assets", "sso connect info ready", "web keepalive ok"} {
		if !strings.Contains(logs, want) {
			t.Errorf("missing expected log %q in:\n%s", want, logs)
		}
	}
	for _, secret := range []string{"secret-login-pw", "token1", "token2", "token3", "one-time-password", "temporary-user", "session-id", "1234", info.User} {
		if strings.Contains(logs, secret) {
			t.Errorf("secret %q leaked into topsag client logs:\n%s", secret, logs)
		}
	}
}

func TestLoginDoesNotRetryPasswordFailure(t *testing.T) {
	for _, status := range []int{5040, 5042, 5043} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "imgCodeStatus") {
					fmt.Fprint(w, `{"status":200,"data":false}`)
					return
				}
				calls++
				fmt.Fprintf(w, `{"status":%d,"msg":"do not echo credentials"}`, status)
			}))
			defer s.Close()
			c := NewClient(s.URL, false, time.Second)
			defer c.Close()
			err := c.Login(context.Background(), "alice@default", "secret", "zh-cn", 5, nil)
			if err == nil || calls != 1 || strings.Contains(err.Error(), "credentials") {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
		})
	}
}

func TestRepeatedPageAndExpiredSession(t *testing.T) {
	for _, status := range []int{200, 5008, 5046, 5047} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				list := make([]Asset, 100)
				json.NewEncoder(w).Encode(map[string]any{"status": status, "data": map[string]any{"list": list}})
			}))
			defer s.Close()
			c := NewClient(s.URL, false, time.Second)
			defer c.Close()
			_, err := c.Assets(context.Background())
			if status == 200 {
				if err == nil || calls != 2 {
					t.Fatalf("repeated page: %v calls=%d", err, calls)
				}
			} else if !errors.Is(err, ErrAuthExpired) || calls != 1 {
				t.Fatalf("expired: %v", err)
			}
		})
	}
}

func TestSelectRejectsAmbiguousTargetsAndHonorsAccount(t *testing.T) {
	a := Asset{ID: "id1", Name: "web", IP: "192.0.2.1", Accounts: []Account{{Name: "root", Protocol: "SSH"}, {Name: "ops", Protocol: "SSH"}}, Protocols: []Protocol{{Name: "SSH", Port: "22"}}}
	if _, err := Select([]Asset{a}, Selector{Target: "web"}); err == nil {
		t.Fatal("ambiguous accounts accepted")
	}
	s, err := Select([]Asset{a}, Selector{Target: "id1", Account: "ops"})
	if err != nil || s.Account.Name != "ops" {
		t.Fatalf("account selection: %v", err)
	}
	if _, err := Select([]Asset{a, a}, Selector{Target: "web", Account: "ops"}); err == nil {
		t.Fatal("ambiguous assets accepted")
	}
	if _, err := Select([]Asset{a}, Selector{Target: "we", Account: "ops"}); err == nil {
		t.Fatal("substring matched")
	}
	a.Accounts[1].AuthType = "1"
	if _, err := Select([]Asset{a}, Selector{Target: "web", Account: "ops"}); err == nil {
		t.Fatal("web-only account accepted")
	}
}

func TestHeartbeatStopsAndAcceptsLegacyStatuses(t *testing.T) {
	for _, status := range []int{200, 5045, 5048, 5008} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, `{"status":%d}`, status) }))
		c := NewClient(s.URL, false, time.Second)
		err := c.KeepAlive(context.Background())
		if (err == nil) != (status != 5008) {
			t.Fatalf("heartbeat status %d: %v", status, err)
		}
		c.Close()
		s.Close()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := NewClient("https://unused.example", false, time.Second)
	defer c.Close()
	done := make(chan struct{})
	go func() { c.Heartbeat(ctx, time.Hour, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("heartbeat did not stop")
	}
}
