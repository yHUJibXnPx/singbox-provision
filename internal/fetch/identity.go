package fetch

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// ServerIdentity 返回写进客户端节点的服务器地址。SERVER_ADDR 优先；
// 否则只有能解析回公网 IP 的域名才采用，不然直接用 IP。与 shell 版一致。
func ServerIdentity(ctx context.Context) string {
	if addr := os.Getenv("SERVER_ADDR"); addr != "" {
		return addr
	}
	client := &http.Client{Timeout: 6 * time.Second}
	ip := firstPublicIP(ctx, client)
	if ip == "" {
		return "无法获取公网IP"
	}

	var candidates []string
	for _, url := range []string{
		"http://169.254.169.254/latest/meta-data/public-hostname",
		"http://169.254.169.254/2009-04-04/meta-data/hostname",
		"http://169.254.169.254/latest/meta-data/hostname",
	} {
		candidates = append(candidates, fetchMetadata(ctx, client, url))
	}
	if names, err := net.DefaultResolver.LookupAddr(ctx, ip); err == nil && len(names) > 0 {
		candidates = append(candidates, strings.TrimSuffix(names[0], "."))
	}

	for _, domain := range candidates {
		if domain != "" && resolvesTo(ctx, domain, ip) {
			return domain
		}
	}
	return ip
}

func resolvesTo(ctx context.Context, domain, ip string) bool {
	addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", domain)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if a.String() == ip {
			return true
		}
	}
	return false
}

func fetchMetadata(ctx context.Context, client *http.Client, url string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(body))
	if s == "" || s == "404" || strings.Contains(s, "Not Found") {
		return ""
	}
	return s
}

var publicIPServices = []string{
	"https://ifconfig.me",
	"https://icanhazip.com",
	"https://ip.sb",
}

func firstPublicIP(ctx context.Context, client *http.Client) string {
	for _, url := range publicIPServices {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
		resp.Body.Close()
		if err != nil {
			continue
		}
		// 校验返回内容真的是个 IP，不能假设 2xx/看似正常的响应体就一定是
		// 期待的那种格式——这是实测才发现的坑：这类探测服务被网络策略
		// 拦截时，有的网关不是直接拒绝连接，而是照常完成 TLS 握手、返回
		// 一个 200/403 状态码 + 一段人类可读的错误文字当作响应体，如果不
		// 校验就直接把这段文字当成 IP 用，等于把一句错误提示误当成了
		// 服务器的公网地址。
		ip := strings.TrimSpace(string(body))
		if net.ParseIP(ip) == nil {
			continue
		}
		return ip
	}
	return ""
}
