/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

// errNetDown stands in for an error such as ENETDOWN that a socket can return
// during an interface change: a net.Error that is not Temporary.
var errNetDown = &net.OpError{Op: "read", Net: "udp", Err: errors.New("network is down")}

// failingBind is a bind whose first Open returns a receive function that fails
// once with errNetDown. Receive functions from later Opens block until Close.
type failingBind struct {
	opens  atomic.Int32
	mu     sync.Mutex
	closed chan struct{}
}

func (b *failingBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	closed := make(chan struct{})
	b.closed = closed
	failOnce := b.opens.Add(1) == 1
	recv := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if failOnce {
			failOnce = false
			return 0, errNetDown
		}
		<-closed
		return 0, net.ErrClosed
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (b *failingBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed != nil {
		close(b.closed)
		b.closed = nil
	}
	return nil
}

func (b *failingBind) SetMark(mark uint32) error                     { return nil }
func (b *failingBind) Send(bufs [][]byte, ep conn.Endpoint) error    { return nil }
func (b *failingBind) ParseEndpoint(s string) (conn.Endpoint, error) { return nil, nil }
func (b *failingBind) BatchSize() int                                { return 1 }

// newDeviceDown returns a device that stays down until the test calls Up:
// the channel TUN's initial EventUp is consumed first, so the TUN event
// reader cannot bring the device up behind the test's back.
func newDeviceDown(bind conn.Bind) *Device {
	tunDev := tuntest.NewChannelTUN().TUN()
	<-tunDev.Events()
	return NewDevice(tunDev, bind, NewLogger(LogLevelError, "dev: "))
}

func waitForOpens(b *failingBind, want int32, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if b.opens.Load() >= want {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return b.opens.Load() >= want
}

// A receive routine that stops on a non-temporary error must not leave the
// device without receivers: the device reopens the bind by itself.
func TestReceiveFailureReopensBind(t *testing.T) {
	goroutineLeakCheck(t)
	bind := &failingBind{}
	dev := newDeviceDown(bind)
	defer dev.Close()

	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	if !waitForOpens(bind, 2, 5*time.Second) {
		t.Fatalf("bind opened %d time(s) after the receive failure, want 2", bind.opens.Load())
	}
}

// Once the device is down, a pending recovery must not open the bind again.
func TestReceiveFailureNoRebindWhenDown(t *testing.T) {
	goroutineLeakCheck(t)
	saved := recoveryRebindInterval
	recoveryRebindInterval = 200 * time.Millisecond
	defer func() { recoveryRebindInterval = saved }()

	bind := &failingBind{}
	dev := newDeviceDown(bind)
	defer dev.Close()

	// The first recovery runs at once; make the next one wait.
	dev.net.Lock()
	dev.net.lastRecoveryRebind = time.Now()
	dev.net.Unlock()

	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	if err := dev.Down(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * recoveryRebindInterval)
	if got := bind.opens.Load(); got != 1 {
		t.Fatalf("bind opened %d times after the device went down, want 1", got)
	}
}
