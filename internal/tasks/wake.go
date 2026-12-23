package tasks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
)

// wakePort is the discard port, the usual destination of magic packets.
const wakePort = 9

// wake broadcasts the magic packet requested by the data of a WAKE task.
func wake(data json.RawMessage) error {
	mac, err := wakeTarget(data)
	if err != nil {
		return err
	}
	return broadcast(magicPacket(mac))
}

func wakeTarget(data json.RawMessage) (net.HardwareAddr, error) {
	var target struct {
		MAC string `json:"mac"`
	}
	if err := json.Unmarshal(data, &target); err != nil {
		return nil, fmt.Errorf("invalid wake request: %w", err)
	}
	mac, err := net.ParseMAC(target.MAC)
	if err != nil || len(mac) != 6 {
		return nil, fmt.Errorf("invalid MAC address %q", target.MAC)
	}
	return mac, nil
}

// magicPacket returns six 0xFF bytes followed by sixteen copies of mac.
func magicPacket(mac net.HardwareAddr) []byte {
	return append(bytes.Repeat([]byte{0xFF}, 6), bytes.Repeat(mac, 16)...)
}

// broadcast sends packet to every IPv4 subnet the computer is connected to.
// The global broadcast address 255.255.255.255 would leave through a single
// interface chosen by Windows, which can be a VPN.
func broadcast(packet []byte) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	sent := false
	var failures []error
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			destination := subnetBroadcast(ipNet)
			if destination == nil {
				continue
			}
			if err := send(packet, ipNet.IP, destination); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", iface.Name, err))
				continue
			}
			sent = true
		}
	}
	if sent {
		return nil
	}
	if len(failures) == 0 {
		return errors.New("no IPv4 network to send the wake-up packet to")
	}
	return errors.Join(failures...)
}

// subnetBroadcast returns the broadcast address of an IPv4 subnet, or nil if
// it has none.
func subnetBroadcast(ipNet *net.IPNet) net.IP {
	ip := ipNet.IP.To4()
	ones, bits := ipNet.Mask.Size()
	if ip == nil || bits != 32 || ones == 0 || ones > 30 {
		return nil
	}
	result := make(net.IP, len(ip))
	for i := range ip {
		result[i] = ip[i] | ^ipNet.Mask[i]
	}
	return result
}

func send(packet []byte, source, destination net.IP) error {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: source})
	if err != nil {
		return err
	}
	defer conn.Close()
	// UDP is not acknowledged, so repeat the packet in case one is lost.
	for range 3 {
		if _, err := conn.WriteToUDP(packet, &net.UDPAddr{IP: destination, Port: wakePort}); err != nil {
			return err
		}
	}
	return nil
}
