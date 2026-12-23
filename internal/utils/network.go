package utils

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"unsafe"

	"KiskaLE/RustDesk-ID/internal/models"

	"golang.org/x/sys/windows"
)

var procSendARP = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("SendARP")

// adapter is a connected Ethernet or Wi-Fi adapter with an IPv4 default gateway.
type adapter struct {
	mac      net.HardwareAddr
	address  netip.Prefix
	gateway  netip.Addr
	hardware bool
	wifi     bool
	metric   uint32
}

// GetComputerNetwork describes the adapter that connects the computer to its
// local network. It returns nil if there is no such adapter.
func GetComputerNetwork() (*models.Network, error) {
	adapters, err := listAdapters()
	if err != nil || len(adapters) == 0 {
		return nil, err
	}
	best := slices.MinFunc(adapters, compareAdapters)
	network := &models.Network{MAC: best.mac.String(), Subnet: best.address.Masked().String()}
	if gatewayMAC, err := resolveMAC(best.gateway); err != nil {
		// The hub can still match the computer by its subnet.
		Errorf("Failed to resolve gateway %s: %v", best.gateway, err)
	} else {
		network.GatewayMAC = gatewayMAC.String()
	}
	return network, nil
}

// compareAdapters orders physical adapters before virtual ones, such as a VPN,
// and wired adapters before Wi-Fi, which rarely supports Wake-on-LAN. Virtual
// adapters stay in the list because a Hyper-V external switch takes over the
// address of the physical adapter.
func compareAdapters(a, b adapter) int {
	return cmp.Or(
		compareBool(b.hardware, a.hardware),
		compareBool(a.wifi, b.wifi),
		cmp.Compare(a.metric, b.metric),
	)
}

// compareBool orders false before true.
func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	default:
		return 1
	}
}

// AdapterAddresses returns the first item of the linked list of network
// adapters, or nil if there are none.
func AdapterAddresses(family, flags uint32) (*windows.IpAdapterAddresses, error) {
	size := uint32(15 << 10)
	for {
		// uint64 elements keep the structures in the buffer aligned.
		buffer := make([]uint64, (size+7)/8)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		previous := size
		err := windows.GetAdaptersAddresses(family, flags, 0, first, &size)
		if err == nil {
			return first, nil
		}
		if errors.Is(err, windows.ERROR_NO_DATA) {
			return nil, nil
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || size <= previous {
			return nil, fmt.Errorf("list network adapters: %w", err)
		}
	}
}

func listAdapters() ([]adapter, error) {
	first, err := AdapterAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|
		windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER|windows.GAA_FLAG_SKIP_FRIENDLY_NAME)
	if err != nil {
		return nil, err
	}

	var adapters []adapter
	for item := first; item != nil; item = item.Next {
		wifi := item.IfType == windows.IF_TYPE_IEEE80211
		if item.OperStatus != windows.IfOperStatusUp || item.PhysicalAddressLength != 6 ||
			(item.IfType != windows.IF_TYPE_ETHERNET_CSMACD && !wifi) {
			continue
		}
		address, gateway, ok := adapterRoute(item)
		if !ok {
			continue
		}
		adapters = append(adapters, adapter{
			mac:      slices.Clone(net.HardwareAddr(item.PhysicalAddress[:6])),
			address:  address,
			gateway:  gateway,
			hardware: IsHardwareInterface(item.Luid),
			wifi:     wifi,
			metric:   item.Ipv4Metric,
		})
	}
	return adapters, nil
}

// adapterRoute returns the IPv4 address of an adapter that shares a subnet
// with its default gateway.
func adapterRoute(item *windows.IpAdapterAddresses) (netip.Prefix, netip.Addr, bool) {
	for gateway := item.FirstGatewayAddress; gateway != nil; gateway = gateway.Next {
		gatewayIP, ok := netip.AddrFromSlice(gateway.Address.IP())
		if !ok || !gatewayIP.Is4() {
			continue
		}
		for unicast := item.FirstUnicastAddress; unicast != nil; unicast = unicast.Next {
			ip, ok := netip.AddrFromSlice(unicast.Address.IP())
			if !ok {
				continue
			}
			prefix := netip.PrefixFrom(ip, int(unicast.OnLinkPrefixLength))
			if prefix.Contains(gatewayIP) {
				return prefix, gatewayIP, true
			}
		}
	}
	return netip.Prefix{}, netip.Addr{}, false
}

// IsHardwareInterface reports whether an adapter is a physical device.
func IsHardwareInterface(luid uint64) bool {
	const hardwareInterface = 1 // first bit of InterfaceAndOperStatusFlags
	row := windows.MibIfRow2{InterfaceLuid: luid}
	if err := windows.GetIfEntry2Ex(windows.MibIfEntryNormal, &row); err != nil {
		return false
	}
	return row.InterfaceAndOperStatusFlags&hardwareInterface != 0
}

// resolveMAC asks the local network for the MAC address of an IPv4 address.
func resolveMAC(ip netip.Addr) (net.HardwareAddr, error) {
	address := ip.As4()
	var mac [8]byte
	length := uint32(len(mac))
	code, _, _ := procSendARP.Call(
		uintptr(binary.NativeEndian.Uint32(address[:])),
		0,
		uintptr(unsafe.Pointer(&mac[0])),
		uintptr(unsafe.Pointer(&length)),
	)
	if code != 0 {
		return nil, windows.Errno(code)
	}
	if length != 6 {
		return nil, fmt.Errorf("unexpected MAC address length %d", length)
	}
	return net.HardwareAddr(mac[:6]), nil
}
