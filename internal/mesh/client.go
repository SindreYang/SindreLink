package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ClientConfig is supplied by the installer, not entered in the join form.
type ClientConfig struct {
	Server  string
	Control string
}

var (
	ErrCode         = errors.New("请输入有效的 6 位入网码")
	ErrPaced        = errors.New("请求过快，请稍后重试")
	ErrDisabled     = errors.New("服务器未启用私有组网")
	ErrLocalService = errors.New("本机组网服务未就绪")
	ErrRegistered   = errors.New("本机已经连接私有网络")
	ErrExchange     = errors.New("无法完成入网，请检查连接或重新获取入网码")
)

func httpsOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.ForceQuery || u.RawPath != "" || u.RawQuery != "" || strings.Contains(raw, "#") ||
		(u.Path != "" && u.Path != "/") {
		return nil, errors.New("无效的预配置组网地址")
	}
	u.Path = ""
	return u, nil
}

func validCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for i := range code {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

func redeemFromServer(ctx context.Context, client *http.Client, origin *url.URL, code string) (string, error) {
	endpoint := *origin
	endpoint.Path = "/api/mesh/join"
	body, _ := json.Marshal(struct {
		Code string `json:"code"`
	}{code})
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return "", ErrExchange
	}
	r.Header.Set("Content-Type", "application/json")
	policy := *client
	policy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := policy.Do(r)
	if err != nil {
		return "", ErrExchange
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusBadRequest:
		return "", ErrCode
	case http.StatusTooManyRequests:
		return "", ErrPaced
	case http.StatusNotFound:
		return "", ErrDisabled
	default:
		return "", ErrExchange
	}
	var out struct{ RegistrationKey string }
	b, err := io.ReadAll(io.LimitReader(res.Body, 4097))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, &out) != nil || !strings.HasPrefix(out.RegistrationKey, "hskey-auth-") ||
		len(out.RegistrationKey) > 256 || strings.ContainsAny(out.RegistrationKey, " \t\r\n*") {
		return "", ErrExchange
	}
	return out.RegistrationKey, nil
}

type localClient interface {
	check(context.Context) error
	join(context.Context, string, string) error
}

func joinClient(ctx context.Context, cfg ClientConfig, client *http.Client, local localClient, code string) error {
	if !validCode(code) {
		return ErrCode
	}
	server, err := httpsOrigin(cfg.Server)
	if err != nil {
		return err
	}
	control, err := httpsOrigin(cfg.Control)
	if err != nil {
		return err
	}
	// Don't consume an invitation if the dedicated local service isn't usable.
	if err := local.check(ctx); err != nil {
		return err
	}
	key, err := redeemFromServer(ctx, client, server, code)
	if err != nil {
		return err
	}
	return local.join(ctx, control.String(), key)
}
