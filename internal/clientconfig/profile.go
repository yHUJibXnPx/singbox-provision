package clientconfig

// Profile 决定一份最新版客户端配置"带多少东西"。它取代了原来
// LatestOptions 里按变体手动拼的 IncludeCF / IncludePrivateRule /
// TUNInterfaceName 三个布尔值，以及"要不要广告规则 / duolingo"这类
// 新增开关——这些开关本来就总是一起变，不该各自独立。
//
//   - ProfileFull：client.json（桌面/手机）和 1.11.4 变体，保持原样。
//   - ProfileGateway：OpenWrt 网关。内存紧张，不要广告规则集（尤其是
//     约 2MB 的 megamori）、不要 duolingo、不要 CF 隧道节点，TUN 固定
//     叫 tun0。
type Profile int

const (
	ProfileFull Profile = iota
	ProfileGateway
)

func (p Profile) WithAds() bool         { return p == ProfileFull }
func (p Profile) WithDuolingo() bool    { return p == ProfileFull }
func (p Profile) WithCF() bool          { return p == ProfileFull }
func (p Profile) WithPrivateRule() bool { return p == ProfileFull }

// TUNName 是 TUN 入站的 interface_name，空字符串表示不写这个字段。
func (p Profile) TUNName() string {
	if p == ProfileGateway {
		return "tun0"
	}
	return ""
}
