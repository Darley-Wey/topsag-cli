package topsag

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Darley-Wey/topsag-ssh/v2/internal/logging"
)

var ErrAuthExpired = errors.New("TopSAG session expired")
var ErrCaptcha = errors.New("captcha rejected")
var ErrInvalidResponse = errors.New("TopSAG returned an invalid JSON response")

// RequestError distinguishes website transport failures from SSH failures.
type RequestError struct{ Err error }

func (e *RequestError) Error() string { return "TopSAG request failed: " + e.Err.Error() }
func (e *RequestError) Unwrap() error { return e.Err }

type HTTPStatusError struct{ Code int }

func (e *HTTPStatusError) Error() string { return fmt.Sprintf("TopSAG HTTP status %d", e.Code) }

type LoginError struct{ Code int }

func (e *LoginError) Error() string {
	if e.Code == 5042 || e.Code == 5043 {
		return fmt.Sprintf("additional web authentication is required (status %d)", e.Code)
	}
	return fmt.Sprintf("TopSAG login failed (status %d)", e.Code)
}

type Client struct {
	baseURL string
	http    *http.Client
	logger  *slog.Logger
	mu      sync.RWMutex
	session Session
}

type clientOptions struct {
	tls    *tls.Config
	logger *slog.Logger
}

type ClientOption func(*clientOptions)

// WithLegacyTLS permits the RSA/AES-GCM suites required by some older TopSAG
// installations. It does not disable certificate verification or enable TLS 1.0/1.1.
func WithLegacyTLS() ClientOption {
	return func(o *clientOptions) {
		o.tls.CipherSuites = []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		}
	}
}

// WithLogger attaches a structured diagnostic logger to the TopSAG client.
func WithLogger(logger *slog.Logger) ClientOption {
	return func(o *clientOptions) {
		if logger != nil {
			o.logger = logger
		}
	}
}

func NewClient(baseURL string, insecure bool, timeout time.Duration, options ...ClientOption) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure} // explicitly configured by the user
	cfg := &clientOptions{tls: transport.TLSClientConfig, logger: logging.Discard()}
	for _, option := range options {
		if option != nil {
			option(cfg)
		}
	}
	jar, _ := cookiejar.New(nil)
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		logger:  cfg.logger,
		http: &http.Client{
			Transport: transport, Jar: jar, Timeout: timeout,
			// Do not forward tokens or encrypted credentials to redirect destinations.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (c *Client) log() *slog.Logger {
	if c == nil || c.logger == nil {
		return logging.Discard()
	}
	return c.logger
}

func cleanPath(path string) string {
	p, _, _ := strings.Cut(path, "?")
	return p
}

func (c *Client) Close()               { c.http.CloseIdleConnections() }
func (c *Client) SetSession(s Session) { c.mu.Lock(); defer c.mu.Unlock(); c.session = s }
func (c *Client) Session() Session     { c.mu.RLock(); defer c.mu.RUnlock(); return c.session }

type response struct {
	Status int             `json:"status"`
	Data   json.RawMessage `json:"data"`
}

func (c *Client) request(ctx context.Context, method, path string, body any) ([]byte, http.Header, error) {
	start := time.Now()
	safePath := cleanPath(path)
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		c.log().Warn("http request build failed", "method", method, "path", safePath)
		return nil, nil, errors.New("invalid TopSAG request URL")
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Origin", c.baseURL)
	req.Header.Set("Referer", c.baseURL+"/")
	req.Header.Set("User-Agent", "topsag-cli/2")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hasToken := false
	if token := c.Session().Token; token != "" {
		req.Header.Set("token", token)
		hasToken = true
	}
	c.log().Debug("http request start", "method", method, "path", safePath, "has_token", hasToken)
	res, err := c.http.Do(req)
	durMs := time.Since(start).Milliseconds()
	if err != nil {
		if ctx.Err() != nil {
			c.log().Debug("http request canceled", "method", method, "path", safePath, "duration_ms", durMs)
			return nil, nil, ctx.Err()
		}
		// Avoid echoing URLs, query values, or response bodies containing credentials.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		c.log().Warn("http request failed", "method", method, "path", safePath, "duration_ms", durMs, "err", err)
		return nil, nil, &RequestError{Err: err}
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized {
		c.log().Warn("http auth expired", "method", method, "path", safePath, "http_status", res.StatusCode, "duration_ms", durMs)
		return nil, nil, ErrAuthExpired
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		c.log().Warn("http unexpected status", "method", method, "path", safePath, "http_status", res.StatusCode, "duration_ms", durMs)
		return nil, nil, &HTTPStatusError{Code: res.StatusCode}
	}
	const limit = 16 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		c.log().Warn("http response read failed", "method", method, "path", safePath, "http_status", res.StatusCode, "duration_ms", time.Since(start).Milliseconds(), "err", err)
		return nil, nil, err
	}
	if len(b) > limit {
		c.log().Warn("http response exceeded limit", "method", method, "path", safePath, "limit_bytes", limit)
		return nil, nil, errors.New("TopSAG response exceeded 16 MiB")
	}
	tokenRotated := false
	if token := res.Header.Get("token"); token != "" {
		c.mu.Lock()
		c.session.Token = token
		c.mu.Unlock()
		tokenRotated = true
	}
	c.log().Debug("http request completed", "method", method, "path", safePath, "http_status", res.StatusCode, "bytes", len(b), "token_rotated", tokenRotated, "duration_ms", time.Since(start).Milliseconds())
	return b, res.Header, nil
}

func (c *Client) call(ctx context.Context, method, path string, body any) (response, http.Header, error) {
	b, headers, err := c.request(ctx, method, path, body)
	if err != nil {
		return response{}, nil, err
	}
	var r response
	if err := json.Unmarshal(b, &r); err != nil {
		c.log().Warn("invalid JSON response", "method", method, "path", cleanPath(path))
		return r, nil, ErrInvalidResponse
	}
	switch r.Status {
	case 5008, 5046, 5047:
		c.log().Warn("session expired", "path", cleanPath(path), "api_status", r.Status)
		return r, headers, ErrAuthExpired
	case 5049:
		c.log().Debug("captcha rejected by server", "path", cleanPath(path), "api_status", r.Status)
		return r, headers, ErrCaptcha
	}
	return r, headers, nil
}

func (c *Client) data(ctx context.Context, method, path string, body, out any) error {
	r, _, err := c.call(ctx, method, path, body)
	if err != nil {
		return err
	}
	if r.Status != 200 {
		return fmt.Errorf("TopSAG %s failed (status %d)", strings.Split(path, "?")[0], r.Status)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(r.Data, out); err != nil {
		return errors.New("unexpected TopSAG response data")
	}
	return nil
}

// Login retries only captcha failures. Password failures and additional authentication steps stop immediately.
// solve receives a newly fetched image for every attempt. No image or credentials are logged here.
func (c *Client) Login(ctx context.Context, username, password, language string, attempts int, solve func([]byte, int) (string, error)) error {
	c.SetSession(Session{})
	var required bool
	if err := c.data(ctx, "GET", "/mgt/login/imgCodeStatus", nil, &required); err != nil {
		return err
	}
	if attempts < 1 {
		attempts = 1
	}
	if !required {
		attempts = 1
	}
	c.log().Info("login start", "username", username, "captcha_required", required, "max_attempts", attempts)
	for i := 0; i < attempts; i++ {
		code := ""
		if required {
			b, _, err := c.request(ctx, "GET", fmt.Sprintf("/mgt/login/code?timestamp=%d", time.Now().UnixMilli()), nil)
			if err != nil {
				return err
			}
			c.log().Debug("captcha image fetched", "attempt", i+1, "captcha_bytes", len(b))
			if solve == nil {
				return errors.New("captcha input is required")
			}
			code, err = solve(b, i)
			if err != nil {
				if errors.Is(err, ErrCaptcha) {
					c.log().Debug("retrying login after captcha solve failure", "attempt", i+1, "max_attempts", attempts)
					continue
				}
				return err
			}
		}
		encoded, err := encryptJSON(map[string]string{"sUser": username, "sCharacter": Encrypt(password), "code": code, "language": language})
		if err != nil {
			return err
		}
		r, headers, err := c.call(ctx, "POST", "/mgt/login/userNameAndPwdAuth", map[string]string{"sCode": encoded})
		if errors.Is(err, ErrCaptcha) {
			c.log().Debug("retrying login after captcha rejection", "attempt", i+1, "max_attempts", attempts)
			continue
		}
		if err != nil {
			return err
		}
		if r.Status != 200 {
			c.log().Warn("login rejected", "username", username, "api_status", r.Status, "attempt", i+1)
			return &LoginError{Code: r.Status}
		}
		var data struct {
			Token    string `json:"token"`
			UserInfo string `json:"userInfo"`
		}
		if err = json.Unmarshal(r.Data, &data); err != nil {
			return errors.New("invalid login response")
		}
		if data.Token == "" {
			data.Token = headers.Get("token")
		}
		if data.Token == "" || data.UserInfo == "" {
			return errors.New("login response is missing token or userInfo")
		}
		b, err := Decrypt(data.UserInfo)
		if err != nil {
			return err
		}
		var info map[string]any
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		if err = dec.Decode(&info); err != nil || info == nil {
			return errors.New("invalid login userInfo")
		}
		alias := field(info, "companyAlias")
		if alias == "" {
			_, alias, _ = strings.Cut(username, "@")
		}
		if alias == "" || field(info, "userId") == "" || field(info, "userName") == "" {
			return errors.New("incomplete login userInfo")
		}
		c.SetSession(Session{data.Token, info, alias})
		c.log().Info("login succeeded", "username", username, "company_alias", alias, "attempts_used", i+1)
		return nil
	}
	c.log().Error("login failed after max attempts", "username", username, "attempts", attempts)
	return fmt.Errorf("captcha recognition/login failed after %d attempts", attempts)
}

func field(m map[string]any, name string) string {
	if m[name] == nil {
		return ""
	}
	return fmt.Sprint(m[name])
}

func (c *Client) Assets(ctx context.Context) ([]Asset, error) {
	start := time.Now()
	assets := []Asset{}
	seen := map[[32]byte]bool{}
	for page := 1; page <= 10000; page++ {
		var data struct {
			List []Asset `json:"list"`
		}
		err := c.data(ctx, "POST", "/mgt/asset/listOfOperational", map[string]any{
			"page": map[string]int{"limit": 100, "curPage": page, "startIndex": len(assets)}, "keyword": "",
		}, &data)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(data.List)
		hash := sha256.Sum256(b)
		if len(data.List) > 0 && seen[hash] {
			c.log().Warn("asset API repeated a page", "page", page, "total", len(assets))
			return nil, errors.New("asset API repeated a page")
		}
		seen[hash] = true
		assets = append(assets, data.List...)
		c.log().Debug("fetched asset page", "page", page, "page_count", len(data.List), "total", len(assets))
		if len(data.List) < 100 {
			c.log().Info("fetched assets", "total_assets", len(assets), "pages", page, "duration_ms", time.Since(start).Milliseconds())
			return assets, nil
		}
	}
	c.log().Warn("asset pagination limit exceeded", "total", len(assets))
	return nil, errors.New("asset pagination limit exceeded")
}

func (c *Client) ConnectInfo(ctx context.Context, t Target, port int) (Connection, error) {
	start := time.Now()
	s := c.Session()
	username, userID := field(s.UserInfo, "userName"), field(s.UserInfo, "userId")
	if username == "" || userID == "" || s.CompanyAlias == "" {
		return Connection{}, errors.New("cached session is incomplete; run topsag login")
	}
	c.log().Debug("sso connect info start",
		"asset_id", string(t.Asset.ID),
		"asset_name", t.Asset.Name,
		"asset_ip", t.Asset.IP,
		"account", t.Account.Name,
		"protocol", t.Account.Protocol,
		"ssh_port", port,
	)
	u, _ := url.Parse(c.baseURL)
	server := u.Hostname()
	ssotype := t.Account.SSOType
	if ssotype == "" {
		ssotype = "0"
	}
	var temporaryUser string
	err := c.data(ctx, "POST", "/mgt/account/insertVerifyPwd", map[string]any{
		"userId": userID, "userName": username, "accountId": t.Account.ID, "accountName": t.Account.Name,
		"accountPwd": "", "ssoType": ssotype, "assetIp": t.Asset.IP, "protocol": t.Account.Protocol,
		"assetPort": json.Number(t.Protocol.Port), "serverIp": server, "operateType": "agent",
	}, &temporaryUser)
	if err != nil {
		return Connection{}, err
	}
	if temporaryUser == "" {
		return Connection{}, errors.New("missing temporary server user")
	}
	c.log().Debug("sso step completed", "step", "insertVerifyPwd")
	var password string
	if err = c.data(ctx, "GET", "/opt/asset/findUserInfo?"+url.Values{"userName": {username}}.Encode(), nil, &password); err != nil {
		return Connection{}, err
	}
	c.log().Debug("sso step completed", "step", "findUserInfo")
	r, _, err := c.call(ctx, "GET", "/config/sso/getServerIp", nil)
	if err != nil {
		return Connection{}, err
	}
	if r.Status == 200 && string(r.Data) != "null" {
		var advertised string
		if err = json.Unmarshal(r.Data, &advertised); err != nil {
			return Connection{}, errors.New("invalid SSO server address")
		}
		if advertised != "" {
			server = advertised
		}
	}
	c.log().Debug("sso step completed", "step", "getServerIp", "ssh_host", server)
	info, err := encryptJSON(map[string]any{
		"companyAlias": s.CompanyAlias, "userId": userID, "userName": username,
		"assetId": t.Asset.ID, "assetIp": t.Asset.IP, "assetName": t.Asset.Name,
		"accountId": t.Account.ID, "accName": t.Account.Name, "protocol": t.Account.Protocol,
		"loginType": "2", "userNameId": temporaryUser, "accessName": "",
	})
	if err != nil {
		return Connection{}, err
	}
	var result struct {
		SessionID Scalar `json:"conductAudit"`
	}
	if err = c.data(ctx, "POST", "/opt/asset/offLine_getSSOStatus", map[string]string{"info": info}, &result); err != nil {
		return Connection{}, err
	}
	if result.SessionID == "" {
		return Connection{}, errors.New("SSO response is missing conductAudit")
	}
	usedFallback := false
	if password == "" || password == "@Encrypted" {
		password = fallbackPassword
		usedFallback = true
	}
	user := base64.StdEncoding.EncodeToString([]byte(s.CompanyAlias + "@" + string(result.SessionID)))
	c.log().Info("sso connect info ready",
		"asset_id", string(t.Asset.ID),
		"asset_name", t.Asset.Name,
		"account", t.Account.Name,
		"protocol", t.Account.Protocol,
		"ssh_host", server,
		"ssh_port", port,
		"fallback_password_used", usedFallback,
		"duration_ms", time.Since(start).Milliseconds(),
	)
	return Connection{server, port, user, password}, nil
}

func (c *Client) KeepAlive(ctx context.Context) error {
	start := time.Now()
	r, _, err := c.call(ctx, "GET", "/mgt/keep/keepAlive", nil)
	if err != nil {
		return err
	}
	if r.Status != 200 && r.Status != 5045 && r.Status != 5048 {
		c.log().Warn("web keepalive rejected", "api_status", r.Status, "duration_ms", time.Since(start).Milliseconds())
		return fmt.Errorf("web keepalive failed (status %d)", r.Status)
	}
	c.log().Debug("web keepalive ok", "api_status", r.Status, "duration_ms", time.Since(start).Milliseconds())
	return nil
}

// Heartbeat runs only for the lifetime of one SSH connection.
func (c *Client) Heartbeat(ctx context.Context, interval time.Duration, warn func(error)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := c.KeepAlive(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil && !failed {
				c.log().Warn("web heartbeat failed", "err", err)
				if warn != nil {
					warn(err)
				}
			} else if err == nil && failed {
				c.log().Info("web heartbeat recovered")
			}
			failed = err != nil
		}
	}
}
