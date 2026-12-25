package beacon

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/p2p/tracker"
	"github.com/ethereum/go-ethereum/trie"
)

func handleNewBlockhashes(backend Backend, msg Decoder, peer *Peer) error {
	// A batch of new block announcements just arrived
	ann := new(NewBlockHashesPacket)
	if err := msg.Decode(ann); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}
	// Mark the hashes as present at the remote node
	for _, block := range *ann {
		peer.markBlock(block.Hash)
	}
	// Deliver them all to the backend for queuing
	return backend.Handle(peer, ann)
}

func handleNewBlock(backend Backend, msg Decoder, peer *Peer) error {
	// Retrieve and decode the propagated block
	return handleNewBlockBeacon(backend, msg, peer)
}

func handleNewBlockBeacon(backend Backend, msg Decoder, peer *Peer) error {
	ann := new(NewBlockPacket)
	if err := msg.Decode(ann); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}
	if hash := types.CalcUncleHash(ann.Block.Uncles()); hash != ann.Block.UncleHash() {
		log.Warn("Propagated block has invalid uncles", "have", hash, "exp", ann.Block.UncleHash())
		return nil // TODO(karalabe): return error eventually, but wait a few releases
	}
	if hash := types.DeriveSha(ann.Block.Transactions(), trie.NewStackTrie(nil)); hash != ann.Block.TxHash() {
		log.Warn("Propagated block has invalid body", "have", hash, "exp", ann.Block.TxHash())
		return nil // TODO(karalabe): return error eventually, but wait a few releases
	}
	if ann.Block.Header().BlockAccessListHash != nil {
		if ann.AccessList == nil {
			log.Warn("Propagated block has nil access list", "blockHash", ann.Block.Hash())
			return nil
		}
		if hash := ann.AccessList.Hash(); hash != *ann.Block.Header().BlockAccessListHash {
			log.Warn("Propagated block has invalid access list", "have", hash, "exp", *ann.Block.Header().BlockAccessListHash)
			return nil
		}
	}
	ann.Block.ReceivedAt = msg.Time()
	ann.Block.ReceivedFrom = peer

	// Mark the peer as owning the block
	peer.markBlock(ann.Block.Hash())

	return backend.Handle(peer, ann)
}

func handleNewBlobsRoot(backend Backend, msg Decoder, peer *Peer) error {
	ann := new(NewBlobsRootPacket)
	if err := msg.Decode(ann); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}

	log.Debug("Receive NewBlobsRoot announcement", "from", peer.id, "blockHash", ann.BlockHash)

	peer.markBlockBlobs(ann.BlockHash)
	return backend.Handle(peer, ann)
}

func handleGetBlobs(backend Backend, msg Decoder, peer *Peer) error {
	req := new(GetBlobsPacket)
	if err := msg.Decode(req); err != nil {
		return fmt.Errorf("msg %v, decode err: %v", GetBlobsMsg, err)
	}

	log.Debug("Receive GetBlobs request", "from", peer.id, "req", req)

	if req.Ttl < 1 {
		log.Debug("GetBlobs request reached TTL limit", "from", peer.id, "req", req)
		return fmt.Errorf("invalid GetBlobs request, as the TTL limit has been reached, req block hash %s", req.BlockHash.Hex())
	}

	return backend.Handle(peer, req)
}

func handleBlobs(backend Backend, msg Decoder, peer *Peer) error {
	ann := new(BlobsPacket)
	if err := msg.Decode(ann); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}

	tresp := tracker.Response{ID: ann.RequestId, MsgCode: BlobsMsg, Size: ann.Sidecars.Len()}
	if err := peer.tracker.Fulfil(tresp); err != nil {
		return fmt.Errorf("Blobs: %w", err)
	}

	err := peer.dispatchResponse(&Response{
		id:   ann.RequestId,
		code: BlobsMsg,
		Res:  &ann.Sidecars,
	}, nil)
	log.Debug("Receive Blobs response", "from", peer.id, "requestId", ann.RequestId, "sidecars", len(ann.Sidecars), "err", err)
	return nil
}

func handleGetBatchBlobs(backend Backend, msg Decoder, peer *Peer) error {
	req := new(GetBatchBlobsPacket)
	if err := msg.Decode(req); err != nil {
		return fmt.Errorf("msg %v, decode err: %v", GetBatchBlobsMsg, err)
	}

	log.Debug("Receive GetBatchBlobs request", "from", peer.id, "req", req)

	return backend.Handle(peer, req)
}

func handleBatchBlobs(backend Backend, msg Decoder, peer *Peer) error {
	res := new(BatchBlobsPacket)
	if err := msg.Decode(res); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}

	tresp := tracker.Response{ID: res.RequestId, MsgCode: BatchBlobsMsg, Size: len(res.BatchBlobsResponse)}
	if err := peer.tracker.Fulfil(tresp); err != nil {
		return fmt.Errorf("BatchBlobs: %w", err)
	}

	err := peer.dispatchResponse(&Response{
		id:   res.RequestId,
		code: BatchBlobsMsg,
		Res:  &res.BatchBlobsResponse,
	}, nil)
	log.Debug("Receive BatchBlobs response", "from", peer.id, "requestId", res.RequestId, "batchBlobs", len(res.BatchBlobsResponse), "err", err)
	return nil
}

func handleGetPendingTransactions(backend Backend, msg Decoder, peer *Peer) error {
	req := new(GetPendingTransactionsPacket)
	if err := msg.Decode(req); err != nil {
		return fmt.Errorf("msg %v, decode err: %v", GetPendingTransactionsMsg, err)
	}

	log.Debug("Receive GetPendingTransactions request", "from", peer.id, "req", req)

	return backend.Handle(peer, req)
}

func handlePendingTransactions(backend Backend, msg Decoder, peer *Peer) error {
	res := new(PendingTransactionsPacket)
	if err := msg.Decode(res); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}
	for i, tx := range res.PendingTransactionsResponse {
		// Validate and mark the remote transaction
		if tx == nil {
			return fmt.Errorf("%w: transaction %d is nil", errDecode, i)
		}
	}
	tresp := tracker.Response{
		ID:      res.RequestId,
		MsgCode: PendingTransactionsMsg,
		Size:    len(res.PendingTransactionsResponse),
	}
	if err := peer.tracker.Fulfil(tresp); err != nil {
		return fmt.Errorf("PendingTransactions: %w", err)
	}
	log.Debug("Receive PendingTransactions response", "from", peer.id, "requestId", res.RequestId, "transactions", len(res.PendingTransactionsResponse))
	return backend.Handle(peer, res)
}

func handleGetPendingBlobs(backend Backend, msg Decoder, peer *Peer) error {
	req := new(GetPendingBlobsPacket)
	if err := msg.Decode(req); err != nil {
		return fmt.Errorf("msg %v, decode err: %v", GetPendingBlobsMsg, err)
	}
	log.Debug("Receive GetPendingBlobs request", "from", peer.id, "req", req)
	return backend.Handle(peer, req)
}

func handlePendingBlobs(backend Backend, msg Decoder, peer *Peer) error {
	res := new(PendingBlobsPacket)
	if err := msg.Decode(res); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}
	tresp := tracker.Response{
		ID:      res.RequestId,
		MsgCode: PendingBlobsMsg,
		Size:    len(res.PendingBlobsResponse.Blobs),
	}
	if err := peer.tracker.Fulfil(tresp); err != nil {
		return fmt.Errorf("PendingBlobs: %w", err)
	}
	log.Debug("Receive PendingBlobs response", "from", peer.id, "requestId", res.RequestId, "blobs", len(res.PendingBlobsResponse.Blobs))
	return backend.Handle(peer, res)
}

const maxNewPQSidecarHashes = 256

func handleNewPQSidecarHashes(backend Backend, msg Decoder, peer *Peer) error {
	ann := new(NewPQSidecarHashesPacket)
	if err := msg.Decode(ann); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}
	if len(*ann) > maxNewPQSidecarHashes {
		return fmt.Errorf("%w: too many PQ sidecar hashes announced: %d > %d", errDecode, len(*ann), maxNewPQSidecarHashes)
	}
	for _, h := range *ann {
		peer.markPQSidecar(h)
	}
	return backend.Handle(peer, ann)
}

func handleGetPendingPQSidecars(backend Backend, msg Decoder, peer *Peer) error {
	req := new(GetPendingPQSidecarsPacket)
	if err := msg.Decode(req); err != nil {
		return fmt.Errorf("msg %v, decode err: %v", GetPendingPQSidecarsMsg, err)
	}
	log.Debug("Receive GetPendingPQSidecars request", "from", peer.id, "count", len(req.GetPendingPQSidecarsRequest))
	return backend.Handle(peer, req)
}

func handlePendingPQSidecars(backend Backend, msg Decoder, peer *Peer) error {
	res := new(PendingPQSidecarsPacket)
	if err := msg.Decode(res); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}
	tresp := tracker.Response{
		ID:      res.RequestId,
		MsgCode: PendingPQSidecarsMsg,
		Size:    len(res.PendingPQSidecarsResponse),
	}
	if err := peer.tracker.Fulfil(tresp); err != nil {
		return fmt.Errorf("PendingPQSidecars: %w", err)
	}
	reqSet := peer.consumePQSidecarReq(res.RequestId)
	if len(res.PendingPQSidecarsResponse) > len(reqSet) {
		return fmt.Errorf("%w: unsolicited PQ sidecar count %d > requested %d", errDecode, len(res.PendingPQSidecarsResponse), len(reqSet))
	}
	seen := make(map[common.Hash]struct{}, len(res.PendingPQSidecarsResponse))
	for i, sc := range res.PendingPQSidecarsResponse {
		if sc == nil {
			return fmt.Errorf("%w: pq sidecar %d is nil", errDecode, i)
		}
		h := sc.Hash()
		if _, requested := reqSet[h]; !requested {
			return fmt.Errorf("%w: unrequested PQ sidecar %s", errDecode, h.Hex())
		}
		if _, dup := seen[h]; dup {
			return fmt.Errorf("%w: duplicate PQ sidecar %s", errDecode, h.Hex())
		}
		seen[h] = struct{}{}
		peer.markPQSidecar(h)
	}
	log.Debug("Receive PendingPQSidecars response", "from", peer.id, "requestId", res.RequestId, "sidecars", len(res.PendingPQSidecarsResponse))
	return backend.Handle(peer, res)
}

func handleGetCommitWitness(backend Backend, msg Decoder, peer *Peer) error {
	req := new(GetCommitWitnessPacket)
	if err := msg.Decode(req); err != nil {
		return fmt.Errorf("msg %v, decode err: %v", GetCommitWitnessMsg, err)
	}
	return backend.Handle(peer, req)
}

func handleCommitWitness(backend Backend, msg Decoder, peer *Peer) error {
	res := new(CommitWitnessPacket)
	if err := msg.Decode(res); err != nil {
		return fmt.Errorf("%w: message %v: %v", errDecode, msg, err)
	}
	if err := peer.tracker.Fulfil(tracker.Response{ID: res.RequestId, MsgCode: CommitWitnessMsg, Size: 1}); err != nil {
		return fmt.Errorf("CommitWitness: %w", err)
	}
	_ = peer.dispatchResponse(&Response{
		id:   res.RequestId,
		code: CommitWitnessMsg,
		Res:  &res.Witness,
	}, nil)
	return nil
}
