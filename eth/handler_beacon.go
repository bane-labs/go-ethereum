package eth

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"slices"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/beacon/engine"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/kzg4844"
	"github.com/ethereum/go-ethereum/eth/protocols/beacon"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/rlp"
)

const (
	// blobChanSize is the size of channel listening to NewBlobsEvent.
	blobChanSize = 1024
	// k is the number of peers to request blobs from when handling GetBlobs requests.
	k = 3
	// ttl is the time-to-live for blob requests.
	ttl = 3
	// Maximum allotted time to return an explicitly requested blob
	blobFetchTimeout = 5 * time.Second
	// Maximum allotted time to return a batch of blobs
	batchBlobsFetchTimeout = 3 * time.Second

	// softResponseLimit is the target maximum size of replies to data retrievals.
	softResponseLimit = 5 * 1024 * 1024

	// maxBlocksServe is the maximum number of block blobs to serve. This
	// number is mostly there to limit the number of disk lookups.
	maxBlocksServe = 16

	// maxTxServe is the maximum number of cached transactions to serve.
	maxTxServe = 1024

	// maxBlobsServe is the maximum number of cached blobs to serve.
	maxBlobsServe = 32

	// maxPQSidecarsServe is the maximum number of cached PQ sidecars to serve or
	// request in a single BEACON4 message.
	maxPQSidecarsServe = 16

	// pqFetchInFlightTTL bounds how long a PQ sidecar hash is considered in-flight
	// across peers to deduplicate concurrent announcement fetches.
	pqFetchInFlightTTL = 5 * time.Second

	// maxPQFetchInFlight caps the cross-peer in-flight PQ sidecar fetch table.
	maxPQFetchInFlight = 4096
)

// beaconHandler implements the eth.Backend interface to handle the various network
// packets that are sent as replies or broadcasts.
type beaconHandler handler

func (h *beaconHandler) Chain() *core.BlockChain { return h.chain }

// RunPeer is invoked when a peer joins on the `beacon` protocol.
func (h *beaconHandler) RunPeer(peer *beacon.Peer, hand beacon.Handler) error {
	return (*handler)(h).runBeaconPeer(peer, hand)
}

// PeerInfo retrieves all known `beacon` information about a peer.
func (h *beaconHandler) PeerInfo(id enode.ID) interface{} {
	if p := h.peers.beacon(id.String()); p != nil {
		return p.info()
	}
	return nil
}

// Handle is a callback to be invoked when a data packet is received from
// the remote peer. Only packets not consumed by the protocol handler will
// be forwarded to the backend.
func (h *beaconHandler) Handle(peer *beacon.Peer, packet beacon.Packet) error {
	switch packet := packet.(type) {
	case *beacon.NewBlockHashesPacket:
		hashes, numbers := packet.Unpack()
		return h.handleBlockAnnounces(peer, hashes, numbers)

	case *beacon.NewBlockPacket:
		return h.handleBlockBroadcast(peer, packet)

	case *beacon.GetBlobsPacket:
		return h.handleGetBlobsPacket(peer, packet)

	case *beacon.NewBlobsRootPacket:
		return h.handleBlobsRootAnnounces(peer, packet)

	case *beacon.GetBatchBlobsPacket:
		return h.handleGetBatchBlobsPacket(peer, packet)

	case *beacon.GetPendingTransactionsPacket:
		return h.handleGetPendingTransactionsPacket(peer, packet)

	case *beacon.PendingTransactionsPacket:
		return h.handlePendingTransactions(peer, packet)

	case *beacon.GetPendingBlobsPacket:
		return h.handleGetPendingBlobsPacket(peer, packet)

	case *beacon.PendingBlobsPacket:
		return h.handlePendingBlobs(peer, packet)

	case *beacon.NewPQSidecarHashesPacket:
		return h.handleNewPQSidecarHashes(peer, packet)

	case *beacon.GetPendingPQSidecarsPacket:
		return h.handleGetPendingPQSidecarsPacket(peer, packet)

	case *beacon.PendingPQSidecarsPacket:
		return h.handlePendingPQSidecars(peer, packet)

	case *beacon.GetCommitWitnessPacket:
		return h.handleGetCommitWitnessPacket(peer, packet)

	default:
		return fmt.Errorf("unexpected beacon packet type: %T", packet)
	}
}

// handleBlockAnnounces is invoked from a peer's message handler when it transmits a
// batch of block announcements for the local node to process.
func (h *beaconHandler) handleBlockAnnounces(peer *beacon.Peer, hashes []common.Hash, numbers []uint64) error {
	// Schedule all the unknown hashes for retrieval
	var (
		unknownHashes  = make([]common.Hash, 0, len(hashes))
		unknownNumbers = make([]uint64, 0, len(numbers))
	)
	for i := 0; i < len(hashes); i++ {
		if !h.chain.HasBlock(hashes[i], numbers[i]) {
			unknownHashes = append(unknownHashes, hashes[i])
			unknownNumbers = append(unknownNumbers, numbers[i])
		}
	}
	if h.beacon != nil {
		for i := 0; i < len(unknownHashes); i++ {
			h.beacon.NotifyBlockAnnon(peer.ID(), unknownHashes[i], unknownNumbers[i], time.Now())
		}
	}
	return nil
}

// handleBlockBroadcast is invoked from a peer's message handler when it transmits a
// block broadcast for the local node to process.
func (h *beaconHandler) handleBlockBroadcast(peer *beacon.Peer, packet *beacon.NewBlockPacket) error {
	block := packet.Block
	if block.Header().BlockAccessListHash != nil {
		block = block.WithAccessListUnsafe(packet.AccessList)
	}
	if len(packet.CommitWitness) > 0 {
		block = block.WithCommitWitness(packet.CommitWitness)
	} else if h.chain.Config().IsNeoXPQAMEV(block.Number()) && peer.Version() >= beacon.BEACON4 {
		return fmt.Errorf("missing CommitWitness for ExtraV3 block %d (%s)", block.NumberU64(), block.Hash())
	}
	td := packet.TD

	// Schedule the block for import
	if h.beacon != nil {
		h.beacon.EnqueueBlock(peer.ID(), block)
	}

	// Assuming the block is importable by the peer, but possibly not yet done so,
	// calculate the head hash and TD that the peer truly must have.
	var (
		trueHead = block.ParentHash()
		trueTD   = new(big.Int).Sub(td, block.Difficulty())
		trueNum  = block.NumberU64() - 1
	)
	// Update the peer's total difficulty if better than the previous
	if _, td, _ := peer.Head(); trueTD.Cmp(td) > 0 {
		peer.SetHead(trueHead, trueTD, trueNum)
	}
	return nil
}

func (h *beaconHandler) handleGetBlobsPacket(peer *beacon.Peer, packet *beacon.GetBlobsPacket) error {
	if packet.Ttl > ttl {
		log.Debug("GetBlobs request with invalid TTL", "from", peer.ID(), "req", packet)
		return fmt.Errorf("invalid TTL %d for block hash %s", packet.Ttl, packet.BlockHash.Hex())
	}
	// Check if the block has blob txs
	block := h.chain.GetBlockByHash(packet.BlockHash)
	if block == nil {
		log.Debug("GetBlobs request for unknown block. It might not be synchronized yet.", "from", peer.ID(), "req", packet)
		return nil
	}
	if !block.HasBlobTxs() {
		log.Debug("GetBlobs request for block without blobs", "from", peer.ID(), "req", packet)
		return fmt.Errorf("block %s has no blobs", packet.BlockHash.Hex())
	}

	indices := block.BlobTxIndices()
	// Check if it exists locally
	if h.fs.HasSidecars(packet.BlockHash, indices) {
		sidecars := h.fs.GetSidecarsByRoot(packet.BlockHash)
		log.Debug("Reply GetBlobs msg", "from", peer.ID(), "req block hash", packet.BlockHash, "sidecars", sidecars.Len())
		encoded, err := rlp.EncodeToBytes(sidecars)
		if err != nil {
			log.Error("Failed to encode blobs", "err", err)
			return nil
		}
		return peer.ReplyBlobsRLP(packet.RequestId, encoded)
	}
	if packet.Ttl <= 1 {
		log.Debug("GetBlobs request reached TTL limit", "from", peer.ID(), "req", packet)
		return nil
	}

	targetPeer := peer.ID()
	transfer := h.selectBlobTransferPeers(&targetPeer)
	blobData, err := h.retrieveSidecars(context.Background(), transfer, packet.BlockHash, packet.Ttl-1)
	if err != nil {
		log.Debug("Failed to retrieve blobs for GetBlobs request", "from", peer.ID(), "req", packet, "err", err)
		return nil
	}
	encoded, err := rlp.EncodeToBytes(blobData)
	if err != nil {
		log.Error("Failed to encode blobs", "err", err)
		return nil
	}
	return peer.ReplyBlobsRLP(packet.RequestId, encoded)
}

func (h *beaconHandler) handleGetBatchBlobsPacket(peer *beacon.Peer, packet *beacon.GetBatchBlobsPacket) error {
	// Gather block's blobs until the fetch or network limits is reached
	var (
		bytes     int
		blobsList []rlp.RawValue
	)
	batchBlobsFetchTimer := time.NewTimer(batchBlobsFetchTimeout)
	defer batchBlobsFetchTimer.Stop()
	scChan := make(chan []byte)
	defer close(scChan)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	interrupt := false
	for lookups := range packet.GetBatchBlobsRequest {
		if bytes >= softResponseLimit || len(blobsList) >= maxBlocksServe ||
			lookups >= 2*maxBlocksServe {
			break
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case scChan <- h.getSidecarsRLP(ctx, peer.ID(), packet.GetBatchBlobsRequest[lookups]):
			case <-ctx.Done():
			}
		}()
		select {
		case <-batchBlobsFetchTimer.C:
			interrupt = true
		case data := <-scChan:
			if len(data) != 0 {
				blobsList = append(blobsList, data)
				bytes += len(data)
			} else {
				// If any of the requested blocks is not found, the response will be partial,
				// and the client should try to fetch the missing ones separately.
				interrupt = true
			}
		}
		// If the time limit is exceeded or data cannot be obtained, exit the loop prematurely.
		if interrupt {
			break
		}
	}

	// Notify the fetch goroutine to stop if it's still running
	cancel()
	wg.Wait()

	return peer.ReplyBatchBlobsRLP(packet.RequestId, blobsList)
}

func (h *beaconHandler) getSidecarsRLP(ctx context.Context, targetPeer string, blockHash common.Hash) []byte {
	// Check if the block has blob txs
	block := h.chain.GetBlockByHash(blockHash)
	if block == nil {
		log.Debug("GetBatchBlobs request for unknown block", "req", blockHash)
		return nil
	}
	if !block.HasBlobTxs() {
		log.Debug("GetBatchBlobs request for block without blobs", "req", blockHash)
		return nil
	}

	indices := block.BlobTxIndices()
	// Check if it exists locally
	if h.fs.HasSidecars(blockHash, indices) {
		sidecars := h.fs.GetSidecarsByRoot(blockHash)
		log.Debug("Reply GetBatchBlobs msg", "req block hash", blockHash, "sidecars", sidecars.Len())
		if encoded, err := rlp.EncodeToBytes(sidecars); err == nil {
			return encoded
		} else {
			log.Error("Failed to encode sidecars", "err", err)
		}
		return nil
	}

	// Retrieve all of the blob sync peers
	transfer := h.peers.blobSyncPeers(&targetPeer)
	if len(transfer) == 0 {
		return nil
	}

	sidecars, err := h.retrieveSidecars(ctx, []*beaconPeer{transfer[rand.Intn(len(transfer))]}, blockHash, 1)
	if err != nil {
		log.Debug("Failed to retrieve blobs for GetBatchBlobs request", "req", blockHash, "err", err)
		return nil
	}
	if encoded, err := rlp.EncodeToBytes(sidecars); err == nil {
		return encoded
	} else {
		log.Error("Failed to encode sidecars", "err", err)
	}
	return nil
}

func (h *beaconHandler) handleBlobsRootAnnounces(peer *beacon.Peer, packet *beacon.NewBlobsRootPacket) error {
	if !h.blobSync {
		// Blob sync is disabled, ignore the announcement
		return nil
	}

	return h.sidecarFetcher.Notify(peer.ID(), packet.BlockHash, time.Now())
}

func (h *beaconHandler) retrieveSidecars(ctx context.Context, transfer []*beaconPeer, blockHash common.Hash, ttl uint8) (types.BlobSidecars, error) {
	finishedCh := make(chan struct{})
	retrievedCh := make(chan struct{})
	ctx, cancel := context.WithTimeout(ctx, blobFetchTimeout*time.Duration(ttl))
	defer cancel()
	var wg sync.WaitGroup
	resCh := make(chan *beacon.Response)
	defer close(resCh)
	for _, p := range transfer {
		wg.Add(1)
		go func(p *beacon.Peer) {
			defer wg.Done()
			req, err := p.RequestBlobs(blockHash, resCh, ttl)
			if err != nil {
				log.Debug("Failed to get blob data from peer", "block hash", blockHash, "peer", p.ID(), "err", err)
				return
			}
			defer req.Close()

			select {
			case <-retrievedCh:
				return
			case <-ctx.Done():
				log.Debug("Blob fetch failed", "block hash", blockHash, "peer", p.ID(), "error", ctx.Err())
				return
			}
		}(p.Peer)
	}

	go func() {
		wg.Wait()
		close(finishedCh)
	}()

	select {
	case <-finishedCh:
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		log.Debug("Not found blob data from other peers", "block hash", blockHash)
		return nil, fmt.Errorf("not found blob data for block hash %s", blockHash.Hex())
	case res := <-resCh:
		res.Done <- nil
		blobs := *res.Res.(*types.BlobSidecars)
		// Notify other goroutines to stop
		close(retrievedCh)
		log.Debug("Requested blob data from peer", "block hash", blockHash, "peer", res.Req.Peer, "sidecars", len(blobs))

		// Save blobs to local store
		if err := h.fs.InsertBlobs(blockHash, blobs); err != nil {
			log.Warn("Failed to write blob sidecars", "block hash", blockHash, "err", err)
		}
		return blobs, nil
	}
}

// RetrieveSidecarsByRoot retrieves blob sidecars by block hash.
func (h *beaconHandler) RetrieveSidecarsByRoot(ctx context.Context, blockHash common.Hash) (types.BlobSidecars, error) {
	transfer := h.selectBlobTransferPeers(nil)

	blobData, err := h.retrieveSidecars(ctx, transfer, blockHash, ttl)
	if err != nil {
		log.Debug("Failed to retrieve blobs for GetBlobs request", "blockHash", blockHash, "err", err)
		return nil, err
	}
	return blobData, nil
}

func (h *beaconHandler) selectBlobTransferPeers(excludePeer *string) []*beaconPeer {
	var transfer []*beaconPeer
	blobPeers := h.peers.blobSyncPeers(excludePeer)
	if len(blobPeers) > 0 {
		transfer = []*beaconPeer{blobPeers[rand.Intn(len(blobPeers))]}
	} else {
		peers := h.peers.allBeacons()
		if excludePeer != nil {
			var filter []*beaconPeer
			for _, peer := range peers {
				if peer.ID() == *excludePeer {
					continue
				}
				filter = append(filter, peer)
			}
			peers = filter
		}
		transfer = peers[:min(k, len(peers))]
	}
	return transfer
}

// handleGetPendingTransactionsPacket is CL-level search for transactions by hash.
// This is a placeholder for now, as the CL does not have a transaction pool.
func (h *beaconHandler) handleGetPendingTransactionsPacket(peer *beacon.Peer, packet *beacon.GetPendingTransactionsPacket) error {
	return peer.ReplyPendingTransactionsRLP(packet.RequestId, []common.Hash{}, []rlp.RawValue{})
}

// handlePendingTransactions is CL-level notification of transactions by hash.
// This is a placeholder for now, as the CL does not have a transaction pool.
func (h *beaconHandler) handlePendingTransactions(peer *beacon.Peer, packet *beacon.PendingTransactionsPacket) error {
	return nil
}

func (h *beaconHandler) handleGetPendingBlobsPacket(peer *beacon.Peer, packet *beacon.GetPendingBlobsPacket) error {
	// Try to find the blob sidecar from the CL until the fetch or network limits is reached.
	var (
		bytes   int
		hashes  []common.Hash
		bundle  engine.BlobsBundle
		lookups int
	)
	for _, hash := range packet.GetPendingBlobsRequest {
		if bytes >= softResponseLimit || len(bundle.Blobs) >= maxBlobsServe || lookups >= 2*maxBlobsServe {
			break
		}
		lookups++
		blob, commitment, proofs := h.beacon.GetBlob(hash)
		if blob == nil {
			continue
		}
		hashes = append(hashes, hash)
		bundle.Blobs = append(bundle.Blobs, blob)
		bundle.Commitments = append(bundle.Commitments, commitment)
		bundle.Proofs = append(bundle.Proofs, proofs...)
		bytes += len(blob) + len(commitment)
		for _, proof := range proofs {
			bytes += len(proof)
		}
	}

	return peer.ReplyPendingBlobs(packet.RequestId, hashes, &bundle)
}

func (h *beaconHandler) handlePendingBlobs(peer *beacon.Peer, packet *beacon.PendingBlobsPacket) error {
	// Notify the CL of the received blobs.
	bundle := engine.BlobsBundle{
		Blobs:       packet.PendingBlobsResponse.Blobs,
		Commitments: packet.PendingBlobsResponse.Commitments,
		Proofs:      packet.PendingBlobsResponse.Proofs,
	}
	// Validate the received blobs against the commitments and proofs before notifying the CL.
	if len(bundle.Blobs) != len(bundle.Commitments) {
		return errors.New("mismatched lengths of blobs and commitments")
	}
	expectedCellProofs := len(bundle.Blobs) * kzg4844.CellsPerBlob
	// Only V1 blobs are supported in this protocol, same as the EL blobpool rules.
	if len(bundle.Proofs) != expectedCellProofs {
		return errors.New("mismatched lengths of blobs and proofs")
	}
	// Shortcut if there are no blobs to verify.
	if expectedCellProofs == 0 {
		return nil
	}
	allCells := make([]kzg4844.Cell, 0, expectedCellProofs)
	allCommitments := make([]kzg4844.Commitment, 0, len(bundle.Blobs))
	allProofs := make([]kzg4844.Proof, 0, expectedCellProofs)
	allIndices := make([]uint64, kzg4844.CellsPerBlob)
	for i := range allIndices {
		allIndices[i] = uint64(i)
	}
	for blobIdx := range bundle.Blobs {
		// Check blob size and compute cells.
		if len(bundle.Blobs[blobIdx]) != len(kzg4844.Blob{}) {
			return errors.New("invalid blob size")
		}
		blob := kzg4844.Blob(bundle.Blobs[blobIdx])
		cells, err := kzg4844.ComputeCells([]kzg4844.Blob{blob})
		if err != nil {
			return fmt.Errorf("failed to compute cells for blob %d: %w", blobIdx, err)
		}
		// Check commitment size.
		if len(bundle.Commitments[blobIdx]) != len(kzg4844.Commitment{}) {
			return errors.New("invalid commitment size")
		}
		// Check proof size.
		for cellIdx := 0; cellIdx < kzg4844.CellsPerBlob; cellIdx++ {
			cellProofIdx := blobIdx*kzg4844.CellsPerBlob + cellIdx
			if len(bundle.Proofs[cellProofIdx]) != len(kzg4844.Proof{}) {
				return errors.New("invalid proof size")
			}
			allCells = append(allCells, cells[cellIdx])
			allProofs = append(allProofs, kzg4844.Proof(bundle.Proofs[cellProofIdx]))
		}
		allCommitments = append(allCommitments, kzg4844.Commitment(bundle.Commitments[blobIdx]))
	}
	// Verify the cells against the commitments and proofs.
	if err := kzg4844.VerifyCells(allCells, allCommitments, allProofs, allIndices); err != nil {
		return fmt.Errorf("failed to verify cells for blobs: %w", err)
	}
	h.beacon.NotifyBlobs(&bundle)
	return nil
}

func (h *beaconHandler) claimPQSidecarFetch(hash common.Hash) bool {
	now := time.Now()
	h.pqFetchMu.Lock()
	defer h.pqFetchMu.Unlock()
	if h.pqFetching == nil {
		h.pqFetching = make(map[common.Hash]time.Time)
	}
	if deadline, ok := h.pqFetching[hash]; ok {
		if now.Before(deadline) {
			return false
		}
		delete(h.pqFetching, hash)
	}
	if len(h.pqFetching) >= maxPQFetchInFlight {
		for k, deadline := range h.pqFetching {
			if !now.Before(deadline) {
				delete(h.pqFetching, k)
			}
		}
		if len(h.pqFetching) >= maxPQFetchInFlight {
			return false
		}
	}
	h.pqFetching[hash] = now.Add(pqFetchInFlightTTL)
	return true
}

func (h *beaconHandler) releasePQSidecarFetches(hashes []common.Hash) {
	if len(hashes) == 0 {
		return
	}
	h.pqFetchMu.Lock()
	defer h.pqFetchMu.Unlock()
	for _, hash := range hashes {
		delete(h.pqFetching, hash)
	}
}

func (h *beaconHandler) handleNewPQSidecarHashes(peer *beacon.Peer, packet *beacon.NewPQSidecarHashesPacket) error {
	if h.beacon == nil || len(*packet) == 0 {
		return nil
	}
	missing := make([]common.Hash, 0, min(len(*packet), maxPQSidecarsServe))
	seen := make(map[common.Hash]struct{}, min(len(*packet), maxPQSidecarsServe))
	for _, hash := range *packet {
		if len(missing) >= maxPQSidecarsServe {
			break
		}
		if _, dup := seen[hash]; dup {
			continue
		}
		seen[hash] = struct{}{}
		if !h.beacon.HasPQSidecar(hash) && h.claimPQSidecarFetch(hash) {
			missing = append(missing, hash)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if err := peer.RequestPendingPQSidecars(missing); err != nil {
		h.releasePQSidecarFetches(missing)
		return err
	}
	return nil
}

func (h *beaconHandler) handleGetPendingPQSidecarsPacket(peer *beacon.Peer, packet *beacon.GetPendingPQSidecarsPacket) error {
	var (
		bytes    int
		lookups  int
		sidecars []*beacon.PendingPQSidecar
		seen     = make(map[common.Hash]struct{}, min(len(packet.GetPendingPQSidecarsRequest), maxPQSidecarsServe))
	)
	if h.beacon != nil {
		for _, hash := range packet.GetPendingPQSidecarsRequest {
			if bytes >= softResponseLimit || len(sidecars) >= maxPQSidecarsServe || lookups >= 2*maxPQSidecarsServe {
				break
			}
			if _, dup := seen[hash]; dup {
				continue
			}
			seen[hash] = struct{}{}
			lookups++
			entry, ok := h.beacon.GetPQSidecar(hash)
			if !ok || entry == nil {
				continue
			}
			ctxBytes := entry.Context.Bytes()
			sidecars = append(sidecars, &beacon.PendingPQSidecar{
				Epoch:   entry.Epoch,
				Context: ctxBytes[:],
				AuthSig: entry.AuthSig,
				Raw:     entry.Raw,
			})
			bytes += len(entry.Raw) + len(ctxBytes) + len(entry.AuthSig)
		}
	}
	return peer.ReplyPendingPQSidecars(packet.RequestId, sidecars)
}

func (h *beaconHandler) handlePendingPQSidecars(peer *beacon.Peer, packet *beacon.PendingPQSidecarsPacket) error {
	if h.beacon == nil || h.verifyPQSidecar == nil || len(packet.PendingPQSidecarsResponse) == 0 {
		return nil
	}
	if len(packet.PendingPQSidecarsResponse) > maxPQSidecarsServe {
		return fmt.Errorf("too many pending PQ sidecars in response: %d > %d", len(packet.PendingPQSidecarsResponse), maxPQSidecarsServe)
	}
	receivedHashes := make([]common.Hash, 0, len(packet.PendingPQSidecarsResponse))
	for _, sc := range packet.PendingPQSidecarsResponse {
		if sc != nil {
			receivedHashes = append(receivedHashes, sc.Hash())
		}
	}
	defer h.releasePQSidecarFetches(receivedHashes)

	verified := make([]*antimev.PQSidecarEntry, 0, len(packet.PendingPQSidecarsResponse))
	for _, sc := range packet.PendingPQSidecarsResponse {
		if sc == nil {
			continue
		}
		if h.beacon.HasPQSidecar(sc.Hash()) {
			continue
		}
		entry, err := h.verifyPQSidecar(sc)
		if err != nil {
			if errors.Is(err, errPQPeerMisbehavior) {
				log.Warn("Disconnecting peer after malicious PQ sidecar", "peer", peer.ID(), "hash", sc.Hash(), "err", err)
				return err
			}
			log.Debug("Rejected inbound PQ sidecar", "peer", peer.ID(), "hash", sc.Hash(), "err", err)
			continue
		}
		verified = append(verified, entry)
	}
	if len(verified) == 0 {
		return nil
	}
	added := h.beacon.NotifyPQSidecars(verified)
	for _, hash := range added {
		(*handler)(h).AnnouncePQSidecar(hash)
	}
	if replay := (*handler)(h).popDeferredPQTxs(added); len(replay) > 0 && h.txpool != nil {
		go h.txpool.Add(replay, false)
	}
	return nil
}

func (h *beaconHandler) handleGetCommitWitnessPacket(peer *beacon.Peer, packet *beacon.GetCommitWitnessPacket) error {
	var w []byte
	if eng, ok := h.chain.Engine().(interface{ GetCommitWitness(common.Hash) []byte }); ok {
		w = eng.GetCommitWitness(packet.BlockHash)
	}
	// Fallback (analogous to Tendermint LoadBlockCommit): read H's LastCommit from child block H+1.
	if len(w) == 0 {
		if hdr := h.chain.GetHeaderByHash(packet.BlockHash); hdr != nil {
			if next := h.chain.GetHeaderByNumber(hdr.Number.Uint64() + 1); next != nil && next.ParentHash == packet.BlockHash &&
				dbftutil.IsExtraV3(next.Extra) && len(next.Extra) > dbftutil.HashableExtraV3Len {
				w = slices.Clone(next.Extra[dbftutil.HashableExtraV3Len:])
			}
		}
	}
	return peer.ReplyCommitWitness(packet.RequestId, w)
}
