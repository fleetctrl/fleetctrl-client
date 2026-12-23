package inventory

import (
	"math"
	"net"
	"net/netip"

	"KiskaLE/RustDesk-ID/internal/models"
	"KiskaLE/RustDesk-ID/internal/utils"

	"golang.org/x/sys/windows"
)

// readAdapters returns physical adapters and connected virtual ones, such as a
// VPN. Windows also registers many disconnected virtual adapters.
func readAdapters() ([]models.Adapter, error) {
	first, err := utils.AdapterAddresses(windows.AF_UNSPEC,
		windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST)
	if err != nil {
		return nil, err
	}
	adapters := []models.Adapter{}
	for item := first; item != nil; item = item.Next {
		if item.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || item.IfType == windows.IF_TYPE_TUNNEL {
			continue
		}
		physical := utils.IsHardwareInterface(item.Luid)
		connected := item.OperStatus == windows.IfOperStatusUp
		if physical || connected {
			adapters = append(adapters, newAdapter(item, physical, connected))
		}
	}
	return adapters, nil
}

func newAdapter(item *windows.IpAdapterAddresses, physical, connected bool) models.Adapter {
	const dhcpEnabled = 0x4 // IP_ADAPTER_DHCP_ENABLED
	adapter := models.Adapter{
		Name:        windows.UTF16PtrToString(item.FriendlyName),
		Description: windows.UTF16PtrToString(item.Description),
		Type:        adapterType(item.IfType),
		Physical:    physical,
		Connected:   connected,
		DHCP:        item.Flags&dhcpEnabled != 0,
	}
	if item.PhysicalAddressLength == 6 {
		adapter.MAC = net.HardwareAddr(item.PhysicalAddress[:6]).String()
	}
	if !connected {
		return adapter
	}
	if item.ReceiveLinkSpeed != math.MaxUint64 { // unknown speed
		adapter.SpeedBPS = item.ReceiveLinkSpeed
	}
	for unicast := item.FirstUnicastAddress; unicast != nil; unicast = unicast.Next {
		// Every adapter has an IPv6 link-local address. An IPv4 one means that DHCP failed.
		if ip, ok := address(unicast.Address); ok && !(ip.Is6() && ip.IsLinkLocalUnicast()) {
			adapter.Addresses = append(adapter.Addresses, netip.PrefixFrom(ip, int(unicast.OnLinkPrefixLength)).String())
		}
	}
	for gateway := item.FirstGatewayAddress; gateway != nil; gateway = gateway.Next {
		if ip, ok := address(gateway.Address); ok {
			adapter.Gateways = append(adapter.Gateways, ip.String())
		}
	}
	for server := item.FirstDnsServerAddress; server != nil; server = server.Next {
		// Windows lists these site-local addresses when no IPv6 server is configured.
		if ip, ok := address(server.Address); ok && !netip.MustParsePrefix("fec0::/10").Contains(ip) {
			adapter.DNSServers = append(adapter.DNSServers, ip.String())
		}
	}
	return adapter
}

func address(socket windows.SocketAddress) (netip.Addr, bool) {
	ip, ok := netip.AddrFromSlice(socket.IP())
	return ip.Unmap(), ok
}

func adapterType(ifType uint32) string {
	const mobileBroadband, mobileBroadband2 = 243, 244 // IF_TYPE_WWANPP, IF_TYPE_WWANPP2
	switch ifType {
	case windows.IF_TYPE_ETHERNET_CSMACD:
		return "ethernet"
	case windows.IF_TYPE_IEEE80211:
		return "wifi"
	case mobileBroadband, mobileBroadband2:
		return "cellular"
	default:
		return "other"
	}
}
