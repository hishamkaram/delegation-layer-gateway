package transport

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/hishamkaram/delegation-layer-gateway/internal/protocol"
)

func TestV3ReceiveBufferChargesGrowthBeforeAllocationAndRetainsOldBufferOnPressure(t *testing.T) {
	b := &budget{}
	reserved := ReceiveBufferBytesV3 - initialReceiveCapacity
	if !b.acquireReceive(reserved) {
		t.Fatal("pressure fixture reservation failed")
	}
	defer b.releaseReceive(reserved)
	buffer := &receiveBuffer{budget: b, limit: protocol.MaxFrameBytesV3}
	defer buffer.close()
	if err := buffer.grow(); err != nil {
		t.Fatal(err)
	}
	buffer.data = append(buffer.data, 'x')
	before := &buffer.data[0]
	if err := buffer.grow(); !errors.Is(err, ErrCapacity) {
		t.Fatal("growth ignored retained old+new capacity", err)
	}
	if cap(buffer.data) != initialReceiveCapacity || &buffer.data[0] != before || buffer.data[0] != 'x' {
		t.Fatal("failed growth allocated/replaced the old buffer")
	}
	buffer.close()
	b.mu.Lock()
	used := b.receiving
	b.mu.Unlock()
	if used != reserved {
		t.Fatal("failed growth or close leaked receive capacity", used)
	}
}

func TestV3ReceiveBufferChecksExactEOFAndReleasesReadFaults(t *testing.T) {
	for _, test := range []struct {
		name string
		size int
		want error
	}{{"exactEOF", 48, nil}, {"overflow", 49, protocol.ErrTooLarge}, {"readerFault", 0, io.ErrUnexpectedEOF}} {
		t.Run(test.name, func(t *testing.T) {
			b := &budget{}
			buffer := &receiveBuffer{budget: b, limit: 48}
			var reader io.Reader = bytes.NewReader(bytes.Repeat([]byte("x"), test.size))
			if errors.Is(test.want, io.ErrUnexpectedEOF) {
				reader = receiveFaultReader{}
			}
			err := buffer.read(reader)
			if !errors.Is(err, test.want) {
				t.Fatal("incorrect range/reader failure", err)
			}
			if test.want == nil && len(buffer.data) != 48 {
				t.Fatal("exact-length frame was cut")
			}
			buffer.close()
			b.mu.Lock()
			remaining := b.receiving
			b.mu.Unlock()
			if remaining != 0 {
				t.Fatal("read failure/EOF leaked byte ownership")
			}
		})
	}
}

type receiveFaultReader struct{}

func (receiveFaultReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestV3ReceiveBudgetIsSharedUnderConcurrentPressure(t *testing.T) {
	var b budget
	start := make(chan struct{})
	release := make(chan struct{})
	attempts := make(chan bool, 96)
	var group sync.WaitGroup
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }); group.Wait() }
	t.Cleanup(finish)
	for range 96 {
		group.Go(func() {
			<-start
			acquired := b.acquireReceive(1 << 20)
			attempts <- acquired
			if acquired {
				<-release
				b.releaseReceive(1 << 20)
			}
		})
	}
	close(start)
	held := 0
	for range 96 {
		select {
		case acquired := <-attempts:
			if acquired {
				held++
			}
		case <-time.After(5 * time.Second):
			t.Fatal("receiver owner attempts did not settle")
		}
	}
	b.mu.Lock()
	used := b.receiving
	b.mu.Unlock()
	if held != 64 || used != ReceiveBufferBytesV3 {
		t.Fatal("shared capacity was exceeded or undercharged", held, used)
	}
	finish()
	b.mu.Lock()
	remaining := b.receiving
	b.mu.Unlock()
	if remaining != 0 {
		t.Fatal("concurrent receiver ownership leaked")
	}
}

func TestVersionedQueueBudgetPreservesLegacySubquotaAndProtectedHeadroom(t *testing.T) {
	var b budget
	legacy := make([]*session, 0, 9)
	for remaining := GlobalQueueBytes - ProtectedGlobalBytes; remaining > 0; {
		s := &session{wireVersion: protocol.WireVersion2}
		legacy = append(legacy, s)
		size := min(remaining, DeviceQueueBytes-ProtectedDeviceBytes)
		if b.acquire(s, size, ordinaryTraffic) != nil {
			t.Fatal("legacy ordinary quota unavailable")
		}
		remaining -= size
	}

	if b.acquire(&session{wireVersion: protocol.WireVersion2}, 1, ordinaryTraffic) == nil {
		t.Fatal("legacy aggregate quota silently grew")
	}
	modern := &session{wireVersion: protocol.WireVersion3}
	if b.acquire(modern, DeviceQueueBytesV3-ProtectedDeviceBytes, ordinaryTraffic) != nil {
		t.Fatal("v3 retained queue quota unavailable")
	}
	if b.acquire(modern, 1, ordinaryTraffic) == nil {
		t.Fatal("v3 ordinary bytes consumed protected reserve")
	}
	for range ProtectedDeviceBytes / MaxProtectedFrameBytes {
		if b.acquire(modern, MaxProtectedFrameBytes, protectedTraffic) != nil {
			t.Fatal("v3 protected reserve unavailable")
		}
	}
	if b.acquire(modern, 1, protectedTraffic) == nil {
		t.Fatal("v3 device cap exceeded")
	}
	for _, s := range legacy {
		b.release(s, s.bytes)
	}
	b.release(modern, modern.bytes)
	if b.used != 0 || b.legacyUsed != 0 {
		t.Fatal("versioned queued bytes leaked")
	}
}
