package device

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"sync/atomic"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

func dataTrailerCfg(extra ...string) []string {
	var key [HeaderCipherKeySize]byte
	rand.Read(key[:])
	return append([]string{
		"s1", "15", "s2", "18", "s3", "20", "s4", "14",
		"h1", "1000000", "h2", "2000000", "h3", "3000000", "h4", "4000000-4002047",
		"header_protection_key", hex.EncodeToString(key[:]),
		"random_trailers", "2",
	}, extra...)
}

type keylessTrailerBind struct {
	conn.Bind
	dev    *Device
	padded atomic.Uint32
}

func (b *keylessTrailerBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	padding := b.dev.paddings.transport.Load()
	header := b.dev.headers.transport.Load()
	for i, packet := range bufs {
		if len(packet) < int(padding)+MessageTransportSize {
			continue
		}
		mask := make([]byte, 4)
		cip, err := b.dev.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
		if err != nil {
			return err
		}
		cip.XORKeyStream(mask, mask)
		field := packet[padding : padding+4]
		msgType := binary.LittleEndian.Uint32(field) ^ binary.LittleEndian.Uint32(mask)
		if msgType != header.Lo() {
			continue
		}
		size := 1 + fastrandn(100)
		trailer := make([]byte, size)
		rand.Read(trailer)
		bufs[i] = append(append([]byte(nil), packet...), trailer...)
		field = bufs[i][padding : padding+4]
		binary.LittleEndian.PutUint32(field, (msgType+size)^binary.LittleEndian.Uint32(mask))
		b.padded.Add(1)
	}
	return b.Bind.Send(bufs, ep)
}

func TestDataTrailersFromKeylessSender(t *testing.T) {
	goroutineLeakCheck(t)
	pair := genTestPair(t, true, dataTrailerCfg("content_padding_addition", "10-100")...)
	dev := pair[1].dev
	bind := &keylessTrailerBind{dev: dev}
	dev.net.Lock()
	bind.Bind = dev.net.bind
	dev.net.bind = bind
	dev.net.Unlock()

	for range 20 {
		pair.Send(t, Ping, nil)
		pair.Send(t, Pong, nil)
	}
	if bind.padded.Load() < 20 {
		t.Fatalf("only %d data packets left with a trailer", bind.padded.Load())
	}
}

func TestDataTrailerSizeNamedByType(t *testing.T) {
	pair := genTestPair(t, false, dataTrailerCfg()...)
	dev := pair[0].dev
	padding := int(dev.paddings.transport.Load())
	for _, tt := range []struct {
		content, trailer, named uint32
		accepted                bool
	}{
		{0, 0, 0, true},
		{64, 0, 0, true},
		{64, 77, 77, true},
		{0, 2000, 2000, true},
		{0, 76, 77, false},
		{64, 0, 65, false},
	} {
		packet := make([]byte, padding+MessageTransportSize+int(tt.content+tt.trailer))
		binary.LittleEndian.PutUint32(packet[padding:], 4000000+tt.named)
		size, msgType, _ := dev.DeterminePacketTypeAndPadding(packet, make([]byte, 4))
		if accepted := msgType == MessageTransportType; accepted != tt.accepted {
			t.Fatalf("%+v: accepted = %v", tt, accepted)
		}
		if tt.accepted && size != MessageTransportSize+int(tt.content) {
			t.Fatalf("%+v: message size = %d", tt, size)
		}
	}
}

func TestDataTrailersRequireHeaderProtection(t *testing.T) {
	pair := genTestPair(t, false)
	if pair[0].dev.IpcSet(uapiCfg("random_trailers", "2")) == nil {
		t.Fatal("trailers on transport packets must need a header protection key")
	}
}
