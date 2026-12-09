package device

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestNewIndexForHandshakeAvoidsHandshakeTypes(t *testing.T) {
	d := &Device{}
	var h1, h2, h3 UintRange
	h1.FromUint32(0, 1<<30)
	h2.FromUint32(1<<30+1, 1<<31)
	h3.FromUint32(1<<31+1, 3<<30)
	d.headers.init.Store(h1)
	d.headers.response.Store(h2)
	d.headers.cookie.Store(h3)
	d.indexTable.Init()
	peer := &Peer{device: d}
	for i := 0; i < 1000; i++ {
		index, err := d.indexTable.NewIndexForHandshake(peer, &peer.handshake)
		if err != nil {
			t.Fatal(err)
		}
		if d.isHandshakeType(index) {
			t.Fatalf("index %d reads as a handshake type", index)
		}
	}
}

// S2 = S4 + 4: a 52-byte IPv4 packet is padded to 64 bytes of content, which
// is a response's exact size. H2 covers almost all of uint32, so the index
// draw cannot avoid it; the sender must pad the message off that size.
func TestAWGDataOfResponseSizeArrives(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, false,
		"s1", "40", "s2", "24", "s3", "60", "s4", "20",
		"h1", "1", "h2", "5-4294967295", "h3", "2", "h4", "3",
	)
	pair.Send(t, Ping, nil)

	p0, p1 := pair[0], pair[1]
	ping := tuntest.Ping(p0.ip, p1.ip)
	big := append(append([]byte(nil), ping...), make([]byte, 52-len(ping))...)
	binary.BigEndian.PutUint16(big[2:], 52)
	p1.tun.Outbound <- big

	timer := time.NewTimer(6 * time.Second)
	defer timer.Stop()
	select {
	case got := <-p0.tun.Inbound:
		if !bytes.Equal(got, big) {
			t.Fatal("unexpected packet")
		}
	case <-timer.C:
		t.Fatal("the 52-byte packet was lost")
	}
}
