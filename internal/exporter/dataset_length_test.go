package exporter

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/redborder/redborder-flow-agent/internal/config"
	"github.com/redborder/redborder-flow-agent/internal/flow"
)

func listenUDP(t *testing.T) (*net.UDPConn, net.Conn) {
	t.Helper()
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conn, err := net.Dial("udp", ln.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return ln, conn
}

func testBatch(n int) []*flow.Record {
	now := time.Now()
	batch := make([]*flow.Record, n)
	for i := range batch {
		batch[i] = &flow.Record{
			SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.1"),
			SrcPort: 40000, DstPort: 443, IPProto: 6, StartTime: now, LastSeen: now,
		}
	}
	return batch
}

// The data set length must cover the whole set (header, records and any padding),
// or collectors read fewer bytes than a record and drop it.
func assertDataSetFillsPacket(t *testing.T, ln *net.UDPConn, hdrLen int) {
	t.Helper()
	pkt := make([]byte, 65535)
	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := ln.Read(pkt)
	if err != nil {
		t.Fatal(err)
	}
	setLen := int(binary.BigEndian.Uint16(pkt[hdrLen+2 : hdrLen+4]))
	if setLen != n-hdrLen {
		t.Errorf("data set length %d, packet carries %d bytes after the header", setLen, n-hdrLen)
	}
}

func TestNetFlowV9DataSetLength(t *testing.T) {
	for _, n := range []int{1, 3} {
		ln, conn := listenUDP(t)
		e, _ := NewNetFlowV9Exporter(&config.ExporterConfig{SourceID: 2000})
		e.conn = conn
		e.sendBatch(testBatch(n))
		assertDataSetFillsPacket(t, ln, 20)
	}
}

func TestIPFIXDataSetLength(t *testing.T) {
	for _, n := range []int{1, 3} {
		ln, conn := listenUDP(t)
		e, _ := NewIPFIXExporter(&config.ExporterConfig{SourceID: 2000})
		e.conn = conn
		e.sendBatch(testBatch(n))
		assertDataSetFillsPacket(t, ln, 16)
	}
}
