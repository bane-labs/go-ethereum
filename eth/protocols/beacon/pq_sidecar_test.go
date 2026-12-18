package beacon

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
)

type pqSidecarTestBackend struct {
	announced chan []common.Hash
	received  chan []*PendingPQSidecar
	store     map[common.Hash]*PendingPQSidecar
}

func (b *pqSidecarTestBackend) RunPeer(peer *Peer, handler Handler) error {
	return handler(peer)
}

func (b *pqSidecarTestBackend) PeerInfo(enode.ID) interface{} { return nil }

func (b *pqSidecarTestBackend) Handle(peer *Peer, packet Packet) error {
	switch pkt := packet.(type) {
	case *NewPQSidecarHashesPacket:
		hashes := make([]common.Hash, len(*pkt))
		copy(hashes, *pkt)
		select {
		case b.announced <- hashes:
		default:
		}
		return nil
	case *GetPendingPQSidecarsPacket:
		var out []*PendingPQSidecar
		for _, h := range pkt.GetPendingPQSidecarsRequest {
			if sc, ok := b.store[h]; ok {
				out = append(out, sc)
			}
		}
		return peer.ReplyPendingPQSidecars(pkt.RequestId, out)
	case *PendingPQSidecarsPacket:
		select {
		case b.received <- pkt.PendingPQSidecarsResponse:
		default:
		}
		return nil
	default:
		return fmt.Errorf("unexpected beacon packet type: %T", packet)
	}
}

func TestPQSidecarBeacon4Roundtrip(t *testing.T) {
	t.Parallel()

	sample := &PendingPQSidecar{
		Epoch:   7,
		Context: bytes.Repeat([]byte{0x42}, 68),
		Raw:     []byte("pq-sidecar-wire-payload-test"),
	}
	wantHash := sample.Hash()
	if wantHash != antimev.ComputePQSidecarHash(sample.Raw) {
		t.Fatalf("PendingPQSidecar.Hash mismatch: got %x", wantHash)
	}

	backend := &pqSidecarTestBackend{
		announced: make(chan []common.Hash, 4),
		received:  make(chan []*PendingPQSidecar, 4),
		store:     map[common.Hash]*PendingPQSidecar{wantHash: sample},
	}

	peer, errc := newTestPeer("pq-peer", BEACON4, backend)
	defer peer.close()

	// 1. Announce hash -> backend receives announcement & marks peer known.
	ann := NewPQSidecarHashesPacket{wantHash}
	if err := p2p.Send(peer.app, NewPQSidecarHashesMsg, &ann); err != nil {
		t.Fatalf("send NewPQSidecarHashesMsg: %v", err)
	}
	select {
	case got := <-backend.announced:
		if len(got) != 1 || got[0] != wantHash {
			t.Fatalf("unexpected announced hashes: %v", got)
		}
	case err := <-errc:
		t.Fatalf("peer failed unexpectedly: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for NewPQSidecarHashes")
	}
	if !peer.KnownPQSidecar(wantHash) {
		t.Fatal("expected peer.KnownPQSidecar to be true after announcement")
	}

	// 2. Request pending PQ sidecar -> peer replies with matching RequestId and payload.
	reqID := uint64(99)
	req := &GetPendingPQSidecarsPacket{
		RequestId:                   reqID,
		GetPendingPQSidecarsRequest: GetPendingPQSidecarsRequest{wantHash},
	}
	if err := p2p.Send(peer.app, GetPendingPQSidecarsMsg, req); err != nil {
		t.Fatalf("send GetPendingPQSidecarsMsg: %v", err)
	}
	if err := p2p.ExpectMsg(peer.app, PendingPQSidecarsMsg, &PendingPQSidecarsPacket{
		RequestId:                 reqID,
		PendingPQSidecarsResponse: PendingPQSidecarsResponse{sample},
	}); err != nil {
		t.Fatalf("PendingPQSidecars response mismatch: %v", err)
	}
}

func TestPQSidecarRejectedOnBeacon3(t *testing.T) {
	t.Parallel()

	backend := &pqSidecarTestBackend{
		announced: make(chan []common.Hash, 1),
		received:  make(chan []*PendingPQSidecar, 1),
		store:     map[common.Hash]*PendingPQSidecar{},
	}
	peer, errc := newTestPeer("legacy-beacon3", BEACON3, backend)
	defer peer.close()

	ann := NewPQSidecarHashesPacket{common.HexToHash("0xdeadbeef")}
	_ = p2p.Send(peer.app, NewPQSidecarHashesMsg, &ann)

	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected BEACON3 peer to reject NewPQSidecarHashesMsg")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for BEACON3 peer to reject PQ message")
	}
}
