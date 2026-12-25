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
	witnesses map[common.Hash][]byte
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
	case *GetCommitWitnessPacket:
		return peer.ReplyCommitWitness(pkt.RequestId, b.witnesses[pkt.BlockHash])
	default:
		return fmt.Errorf("unexpected beacon packet type: %T", packet)
	}
}

func TestPQSidecarBeacon4Roundtrip(t *testing.T) {
	t.Parallel()

	sample := &PendingPQSidecar{
		Epoch:   7,
		Context: bytes.Repeat([]byte{0x42}, 68),
		AuthSig: bytes.Repeat([]byte{0x11}, 65),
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

func TestPQSidecarProtocolDiscipline(t *testing.T) {
	t.Parallel()

	// 1. Oversized NewPQSidecarHashesPacket (> 256) must disconnect peer.
	t.Run("oversized announcement", func(t *testing.T) {
		backend := &pqSidecarTestBackend{
			announced: make(chan []common.Hash, 1),
			received:  make(chan []*PendingPQSidecar, 1),
			store:     map[common.Hash]*PendingPQSidecar{},
		}
		peer, errc := newTestPeer("spam-ann", BEACON4, backend)
		defer peer.close()

		ann := make(NewPQSidecarHashesPacket, maxNewPQSidecarHashes+1)
		for i := range ann {
			ann[i] = common.BigToHash(common.Big1)
			ann[i][0] = byte(i)
			ann[i][1] = byte(i >> 8)
		}
		_ = p2p.Send(peer.app, NewPQSidecarHashesMsg, &ann)

		select {
		case err := <-errc:
			if err == nil {
				t.Fatal("expected error for oversized NewPQSidecarHashesPacket")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for oversized NewPQSidecarHashesPacket rejection")
		}
	})

	// 2. Unrequested sidecar hash in PendingPQSidecarsPacket must disconnect peer.
	t.Run("unrequested sidecar hash", func(t *testing.T) {
		backend := &pqSidecarTestBackend{
			announced: make(chan []common.Hash, 1),
			received:  make(chan []*PendingPQSidecar, 1),
			store:     map[common.Hash]*PendingPQSidecar{},
		}
		peer, errc := newTestPeer("unreq-resp", BEACON4, backend)
		defer peer.close()

		wantHash := common.HexToHash("0x1111")
		go func() {
			msg, err := peer.app.ReadMsg()
			if err != nil {
				return
			}
			defer msg.Discard()
			var req GetPendingPQSidecarsPacket
			if err := msg.Decode(&req); err != nil {
				return
			}
			// Reply with a different, unrequested payload hash.
			rogue := &PendingPQSidecar{
				Epoch:   1,
				Context: bytes.Repeat([]byte{0x22}, 68),
				AuthSig: bytes.Repeat([]byte{0x33}, 65),
				Raw:     []byte("unrequested-rogue-sidecar"),
			}
			_ = p2p.Send(peer.app, PendingPQSidecarsMsg, &PendingPQSidecarsPacket{
				RequestId:                 req.RequestId,
				PendingPQSidecarsResponse: PendingPQSidecarsResponse{rogue},
			})
		}()

		if err := peer.Peer.RequestPendingPQSidecars([]common.Hash{wantHash}); err != nil {
			t.Fatalf("RequestPendingPQSidecars: %v", err)
		}
		select {
		case err := <-errc:
			if err == nil {
				t.Fatal("expected error for unrequested sidecar hash")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timeout waiting for unrequested sidecar rejection")
		}
	})
}

func TestCommitWitnessBeacon4Roundtrip(t *testing.T) {
	t.Parallel()

	hashHit := common.HexToHash("0x1111")
	hashMiss := common.HexToHash("0x2222")
	wantWitness := bytes.Repeat([]byte{0xab}, 465)

	backend := &pqSidecarTestBackend{
		announced: make(chan []common.Hash, 1),
		received:  make(chan []*PendingPQSidecar, 1),
		store:     map[common.Hash]*PendingPQSidecar{},
		witnesses: map[common.Hash][]byte{hashHit: wantWitness},
	}

	peer, errc := newTestPeer("cw-peer", BEACON4, backend)
	defer peer.close()

	// 1. Inbound GetCommitWitness -> hit returns witness, miss returns empty slice.
	if err := p2p.Send(peer.app, GetCommitWitnessMsg, &GetCommitWitnessPacket{RequestId: 42, BlockHash: hashHit}); err != nil {
		t.Fatalf("send GetCommitWitnessMsg: %v", err)
	}
	if err := p2p.ExpectMsg(peer.app, CommitWitnessMsg, &CommitWitnessPacket{RequestId: 42, Witness: wantWitness}); err != nil {
		t.Fatalf("CommitWitness hit mismatch: %v", err)
	}
	if err := p2p.Send(peer.app, GetCommitWitnessMsg, &GetCommitWitnessPacket{RequestId: 43, BlockHash: hashMiss}); err != nil {
		t.Fatalf("send GetCommitWitnessMsg miss: %v", err)
	}
	if err := p2p.ExpectMsg(peer.app, CommitWitnessMsg, &CommitWitnessPacket{RequestId: 43}); err != nil {
		t.Fatalf("CommitWitness miss mismatch: %v", err)
	}

	// 2. Outbound RequestCommitWitness -> dispatcher delivers decoded witness bytes.
	go func() {
		msg, err := peer.app.ReadMsg()
		if err != nil {
			return
		}
		defer msg.Discard()
		var pkt GetCommitWitnessPacket
		if err := msg.Decode(&pkt); err != nil {
			return
		}
		_ = p2p.Send(peer.app, CommitWitnessMsg, &CommitWitnessPacket{RequestId: pkt.RequestId, Witness: wantWitness})
	}()

	sink := make(chan *Response, 1)
	req, err := peer.RequestCommitWitness(hashHit, sink)
	if err != nil {
		t.Fatalf("RequestCommitWitness: %v", err)
	}
	defer req.Close()

	select {
	case res := <-sink:
		res.Done <- nil
		got := *res.Res.(*[]byte)
		if !bytes.Equal(got, wantWitness) {
			t.Fatalf("unexpected dispatched witness: len=%d", len(got))
		}
	case err := <-errc:
		t.Fatalf("peer failed unexpectedly: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for CommitWitness response")
	}
}
