/* SPDX-License-Identifier: MIT */

package conn

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

func TestStdNetBindIPv4Address(t *testing.T) {
	bind, err := NewStdNetBindWithIPv4Address(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()

	var nextPort uint16
	for range 2 {
		fns, port, err := bind.Open(nextPort)
		if err != nil {
			t.Fatal(err)
		}
		if nextPort != 0 && port != nextPort {
			t.Fatalf("listener port = %d, want %d", port, nextPort)
		}
		local := bind.(*StdNetBind).ipv4.LocalAddr().(*net.UDPAddr)
		if !local.IP.Equal(net.IPv4(127, 0, 0, 1)) || local.Port != int(port) {
			t.Fatalf("wrong IPv4 listener: %v", local)
		}
		if ipv6 := bind.(*StdNetBind).ipv6; ipv6 != nil {
			local6 := ipv6.LocalAddr().(*net.UDPAddr)
			if !local6.IP.IsUnspecified() || local6.Port != int(port) {
				t.Fatalf("IPv6 listener changed: %v", local6)
			}
		}

		t.Run("other IPv4 address", func(t *testing.T) {
			other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: int(port)})
			if errors.Is(err, syscall.EADDRNOTAVAIL) {
				t.Skip("127.0.0.2 is not assigned locally")
			}
			if err != nil {
				t.Fatalf("listener reserves another IPv4 address: %v", err)
			}
			other.Close()
		})

		duplicate, err := NewStdNetBindWithIPv4Address(netip.MustParseAddr("127.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = duplicate.Open(port)
		duplicate.Close()
		if err == nil {
			t.Fatal("duplicate listener acquired the same address and port")
		}

		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		payload := []byte("IPv4 listener test")
		if _, err := peer.WriteToUDP(payload, local); err != nil {
			t.Fatal(err)
		}
		bind.(*StdNetBind).ipv4.SetReadDeadline(time.Now().Add(time.Second * 5))
		bufs := make([][]byte, bind.BatchSize())
		for i := range bufs {
			bufs[i] = make([]byte, 128)
		}
		sizes := make([]int, len(bufs))
		eps := make([]Endpoint, len(bufs))
		n, err := fns[0](bufs, sizes, eps)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 || !bytes.Equal(bufs[0][:sizes[0]], payload) {
			t.Fatalf("unexpected received datagrams: count %d, sizes %v", n, sizes[:n])
		}
		if err := bind.Send([][]byte{payload}, eps[0]); err != nil {
			t.Fatal(err)
		}
		peer.SetReadDeadline(time.Now().Add(time.Second * 5))
		buf := make([]byte, 128)
		n, source, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf[:n], payload) || !source.IP.Equal(local.IP) || source.Port != int(port) {
			t.Fatalf("unexpected reply: %q from %v", buf[:n], source)
		}
		// Reopen on the peer's port to exercise a listen port change.
		if err := bind.Close(); err != nil {
			t.Fatal(err)
		}
		nextPort = uint16(peer.LocalAddr().(*net.UDPAddr).Port)
		peer.Close()
	}
}

func TestStdNetBindIPv4AddressFailedOpen(t *testing.T) {
	blocker, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	port := uint16(blocker.LocalAddr().(*net.UDPAddr).Port)
	bind, err := NewStdNetBindWithIPv4Address(netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	if _, _, err := bind.Open(port); err == nil {
		t.Fatal("opened an occupied address and port")
	}
	blocker.Close()
	if _, actualPort, err := bind.Open(port); err != nil || actualPort != port {
		t.Fatalf("open after failed attempt: port %d, error %v", actualPort, err)
	}
}

func TestStdNetBindDefaultIPv4Address(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	defer bind.Close()
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if local := bind.ipv4.LocalAddr().(*net.UDPAddr); !local.IP.IsUnspecified() {
		t.Fatalf("default IPv4 listener is not wildcard: %v", local)
	}
}

func TestStdNetBindInvalidIPv4Address(t *testing.T) {
	for _, address := range []netip.Addr{
		{},
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("::1"),
		netip.MustParseAddr("::ffff:127.0.0.1"),
	} {
		t.Run(address.String(), func(t *testing.T) {
			if _, err := NewStdNetBindWithIPv4Address(address); err == nil {
				t.Fatal("invalid IPv4 listener address accepted")
			}
		})
	}
}
