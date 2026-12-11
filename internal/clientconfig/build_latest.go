package clientconfig

import "singboxprovision/internal/sbconfig"

// LatestOptions 控制最新版客户端配置的生成。client.json 和 OpenWrt 的
// 差异（CF 节点、private 规则、TUN 名字、广告、duolingo）全部由 Profile
// 决定，不再各自一个布尔值。
type LatestOptions struct {
	Profile       Profile
	MixedListen   string // client.json/1.11.4 用 "0.0.0.0"；这里两个最新版本都用 "0.0.0.0"
	IncludeAnyTLS bool   // 是否包含 AnyTLS 出站（两个最新版本都是 true）
}

// 抽成包级变量，route 和 dns 共用一份（build_1114.go 也会直接引用它）
var proxyDomainSuffixes = []string{
	"i5stuw.com", "olddriverapp.com", "4listenapp.com", "66img.cc",
	"kandeshu.com", "flurry.com", "umeng.com", "m.taobao.com",
	"xn--tlqu4rt97b3jfmwiqta.com",
}
var proxyDomainSuffixesSteam = []string{
	"steamcontent.com", "steampowered.com", "steamcommunity.com",
    "steamstatic.com", "steamserver.net", "steamchina.com",
    "valvesoftware.com",
}
func adDomainsAny() []string { return sbconfig.AdDomains }

// buildLatestDNS 对应 gen_client() 里 _D_DNS 的"最新版本"分支。
func buildLatestDNS(prof Profile) DNSConfig {
	return DNSConfig{
		Servers: []DNSServer{
			{Type: "hosts", Tag: "解析HOSTS_469138946ba5fa", Predefined: clientDNSHostsPredefined},
			{Type: "https", Tag: "解析ALIDNS_469138946ba5fa", DomainResolver: "解析HOSTS_469138946ba5fa", Server: "dns.alidns.com", Path: "/dns-query"},
			{Type: "https", Tag: "解析DOH_469138946ba5fa", DomainResolver: "解析HOSTS_469138946ba5fa", Server: "doh.pub", Path: "/dns-query"},
			{Type: "https", Tag: "解析CLOUDFLAREDNS_469138946ba5fa", Detour: "代理_469138946ba5fa", DomainResolver: "解析HOSTS_469138946ba5fa", Server: "cloudflare-dns.com", Path: "/dns-query"},
			{Type: "https", Tag: "解析GOOGLE_469138946ba5fa", Detour: "代理_469138946ba5fa", DomainResolver: "解析HOSTS_469138946ba5fa", Server: "dns.google", Path: "/dns-query"},
			{Type: "fakeip", Tag: "解析FAKEIP_469138946ba5fa", Inet4Range: "198.18.0.0/15", Inet6Range: "fc00::/18"},
		},
		Rules: latestDNSRules(prof),
		Final: "解析CLOUDFLAREDNS_469138946ba5fa", Strategy: "prefer_ipv4",
		ReverseMapping: true, CacheCapacity: 4096,
	}
}

// latestDNSRules 按 Profile 拼 DNS 规则：网关版没有广告规则和 duolingo。
func latestDNSRules(prof Profile) []DNSRule {
	rules := []DNSRule{
		{Action: "evaluate", Server: "解析HOSTS_469138946ba5fa"},
		{MatchResponse: true, ResponseRcode: "NOERROR", Action: "respond"},
	}
	if prof.WithAds() {
		rules = append(rules,
			DNSRule{RuleSet: []string{"geosite-category-ads-all", "megamori"}, Action: "predefined", Rcode: "NXDOMAIN"},
			DNSRule{Domain: adDomainsAny(), Action: "predefined", Rcode: "NXDOMAIN"},
		)
	}
	rules = append(rules,
		// 放在 geosite-cn 之前，避免 umeng.com / m.taobao.com 被国内 DNS 抢走
		DNSRule{DomainSuffix: proxyDomainSuffixes, QueryType: []string{"A", "AAAA"}, Server: "解析FAKEIP_469138946ba5fa"},
		DNSRule{RuleSet: []string{"geosite-private", "geosite-cn"}, Server: "解析ALIDNS_469138946ba5fa"},
		DNSRule{DomainSuffix: proxyDomainSuffixesSteam, Server: "解析CLOUDFLAREDNS_469138946ba5fa"},
		DNSRule{QueryType: []string{"A", "AAAA"}, Server: "解析FAKEIP_469138946ba5fa"},
	)
	if prof.WithDuolingo() {
		rules = append(rules, DNSRule{RuleSet: "geosite-duolingo", Server: "解析CLOUDFLAREDNS_469138946ba5fa"})
	}
	rules = append(rules,
		DNSRule{RuleSet: "category-ai-!cn", Server: "解析CLOUDFLAREDNS_469138946ba5fa"},
		DNSRule{RuleSet: "geosite-geolocation-!cn", Server: "解析CLOUDFLAREDNS_469138946ba5fa"},
	)
	return rules
}

func buildLatestInbounds(opt LatestOptions) []any {
	return []any{
		MixedInbound{Type: "mixed", Tag: "混合入站_469138946ba5fa", Listen: "0.0.0.0", ListenPort: 7890},
		TunInbound{
			Type: "tun", Tag: "TUN入站_469138946ba5fa", InterfaceName: opt.Profile.TUNName(),
			AutoRoute: true, StrictRoute: false,
			Address:                []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			Platform:               TunPlatform{HTTPProxy: HTTPProxyPlatform{Enabled: true, Server: "0.0.0.0", ServerPort: 7890}},
			EndpointIndependentNat: true,
		},
	}
}

// buildRouteRules 对应 gen_client() 里 route.rules 数组；latest 和 1.11.4
// 两个变体的路由规则其实是一样的（只有 rule_set schema 版本、DNS、
// experimental 不同），所以两边共用这一个函数，差异全部由 Profile 决定。
func buildRouteRules(prof Profile) []RouteRule {
	rules := []RouteRule{
		// 邮件协议端口（IMAP/POP3/SMTP）走代理，只按端口匹配，不带
		// domain_suffix/ip_cidr——这两个字段以前是 AND 关系强制同时满足：
		// sing-box 对这几个端口天生不做协议嗅探（服务端先说话的协议，
		// 没法从客户端字节里偷看域名），domain_suffix 在这里永远不可能
		// 匹配上，是死代码；ip_cidr 硬编码单个 IP 又跟不上邮件服务商
		// 自己的 IP 池变化（实测：网易邮箱换了一个没在名单里的 IP，
		// 直接判给了 geoip-cn 走直连，超时）。原脚本端口列表里的 994
		// 不是任何标准邮件协议端口，查证据大概率是 587（SMTP 提交端口，
		// 现代邮件客户端发信最常用的端口）的笔误，这里换回了 587。
		{Inbound: []string{"混合入站_469138946ba5fa", "TUN入站_469138946ba5fa"}, Action: "sniff"},
		{Protocol: "dns", Action: "hijack-dns"},
		{Port: 53, Action: "hijack-dns"},
		{DomainSuffix: proxyDomainSuffixes, Outbound: "自动_469138946ba5fa"},
		{Port: []int{25, 110, 143, 465, 587, 993, 994, 995}, Outbound: "自动_469138946ba5fa"},
	}
	if prof.WithDuolingo() {
		rules = append(rules,
			// package_name 只对 Android 客户端有意义，网关版没有
			RouteRule{PackageName: []string{"com.duolingo"}, Outbound: "自动_469138946ba5fa"},
			RouteRule{RuleSet: "geosite-duolingo", Outbound: "自动_469138946ba5fa"},
		)
	}
	rules = append(rules, RouteRule{ProcessName: []string{"sing-box.exe", "sing-box", "io.nekohasekai.sfa"}, Outbound: "直连_469138946ba5fa"})
	if prof.WithAds() {
		rules = append(rules,
			RouteRule{RuleSet: []string{"geosite-category-ads-all", "megamori"}, Action: "reject"},
			RouteRule{Domain: adDomainsAny(), Action: "reject"},
		)
	}
	rules = append(rules, RouteRule{IPIsPrivate: true, Outbound: "直连_469138946ba5fa"})
	if prof.WithPrivateRule() {
		rules = append(rules, RouteRule{RuleSet: "geosite-private", Outbound: "直连_469138946ba5fa"})
	}
	rules = append(rules,
		RouteRule{RuleSet: "geosite-cn", Outbound: "直连_469138946ba5fa"},
		RouteRule{RuleSet: "geoip-cn", Outbound: "直连_469138946ba5fa"},
		RouteRule{IPCidr: []string{"::/0"}, Action: "reject"},
		RouteRule{RuleSet: "category-ai-!cn", Outbound: "智能_469138946ba5fa"},
		RouteRule{RuleSet: "geosite-geolocation-!cn", Outbound: "代理_469138946ba5fa"},
	)
	return rules
}

// groupOutbounds 拼 direct/代理/自动/手动/智能 这几个分组，
// autoManualExtra 是要额外挂进"自动"和"手动"两个组的 tag 列表
// （CF 节点 tag，client.json 才有，OpenWrt/1.11.4 传 nil）。
func groupOutbounds(p Params, includeAnyTLS bool, autoManualExtra []string) []Outbound {
	autoTags := []string{p.Tags.VLESS, p.Tags.Trojan}
	if includeAnyTLS {
		autoTags = append(autoTags, p.Tags.AnyTLS)
	}
	autoTags = append(autoTags, p.Tags.VmessReality, p.Tags.VmessWSTLS, p.Tags.VlessWS)
	autoTags = append(autoTags, autoManualExtra...)

	manualTags := []string{p.Tags.TUIC, p.Tags.Hysteria2, p.Tags.VLESS, p.Tags.Trojan}
	if includeAnyTLS {
		manualTags = append(manualTags, p.Tags.AnyTLS)
	}
	manualTags = append(manualTags, p.Tags.VmessReality, p.Tags.VmessWSTLS, p.Tags.VlessWS)
	manualTags = append(manualTags, autoManualExtra...)

	proxyGroupRefs := selectorGroupTags()

	return []Outbound{
		{Type: "direct", Tag: "直连_469138946ba5fa"},
		{Type: "selector", Tag: "代理_469138946ba5fa", Outbounds: proxyGroupRefs},
		{Type: "urltest", Tag: "自动_469138946ba5fa", Outbounds: autoTags,
			URL: "http://cp.cloudflare.com/generate_204", Interval: "10m0s", Tolerance: 100},
		{Type: "selector", Tag: "手动_469138946ba5fa", Outbounds: manualTags},
		{Type: "selector", Tag: "智能_469138946ba5fa", Outbounds: proxyGroupRefs},
	}
}

// BuildLatest 生成 client.json（IncludeCF=true）或 OpenWrt 版
// （IncludeCF=false，TUNInterfaceName="tun0"）。
func BuildLatest(p Params, opt LatestOptions, randHex func() string) *Config {
	var cfObs []Outbound
	var cfTags []string
	if opt.Profile.WithCF() {
		cfObs, cfTags = cfOutbounds(p, randHex)
	}

	outbounds := groupOutbounds(p, opt.IncludeAnyTLS, cfTags)
	outbounds = append(outbounds, RegionalURLTestOutbounds()...)
	if opt.IncludeAnyTLS {
		outbounds = append(outbounds, anytlsOutbound(p))
	}
	outbounds = append(outbounds, sharedProtocolOutbounds(p)...)
	outbounds = append(outbounds, cfObs...)

	return &Config{
		Log: LogConfig{Level: "warn", Timestamp: true},
		DNS: buildLatestDNS(opt.Profile),
		NTP: NTPConfig{Enabled: true, Interval: "30m0s", Server: "ntp.aliyun.com", ServerPort: 123},
		HTTPClients: []sbconfig.HTTPClient{
			{Tag: "全局HTTP客户端路由DEFAULT"},
			{Tag: "全局HTTP客户端路由DIRECT", Detour: "direct"},
			{Tag: "全局HTTP客户端路由直连", Detour: "直连_469138946ba5fa"},
			{Tag: "全局HTTP客户端路由代理", Detour: "代理_469138946ba5fa"},
		},
		Inbounds:  buildLatestInbounds(opt),
		Outbounds: outbounds,
		Route: RouteConfig{
			Rules:                 buildRouteRules(opt.Profile),
			RuleSet:               latestRouteRuleSets(opt.Profile),
			Final:                 "代理_469138946ba5fa",
			AutoDetectInterface:   true,
			DefaultDomainResolver: "解析ALIDNS_469138946ba5fa",
			DefaultHTTPClient:     "全局HTTP客户端路由代理",
		},
		Experimental: Experimental{
			CacheFile: CacheFile{Enabled: true, Path: "sing-box-cache.db", StoreFakeIP: true, StoreDNS: true},
			ClashAPI: ClashAPI{ExternalController: ":9999", ExternalUI: "ui",
				ExternalUIDownloadURL:    "https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip",
				ExternalUIDownloadDetour: "代理_469138946ba5fa"},
		},
	}
}
