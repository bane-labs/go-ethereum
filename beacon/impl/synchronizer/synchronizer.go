package synchronizer

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethdb"
	"github.com/ethereum/go-ethereum/log"
)

const (
	maxPendingChain    = 128 // Max number of pending header chains to keep in memory
	maxExtraV3Tips     = 32  // Max same-height ExtraV3 tip candidates kept until H+1 certifies the real tip
	ExpectedHeadersNum = 512 // The expected number of headers in extending
	ScratchSpaceLen    = 128 // The length of the scratch space for light sync
)

var (
	errInvalidLightHeader  = errors.New("invalid light header")
	errExtendStartMismatch = errors.New("extend start mismatch")
)

// LightVerifyFn is a callback type for light protocal verification.
type LightVerifyFn func(headers []*types.Header) bool

// LightSyncFn is a callback type for finding the latest trusted header with dBFT light client rules.
// Methods implement this should properly return after the start channel is closed.
type LightSyncFn func(extend BeaconExtendFn, complete func(), start chan *types.Header) error

// BeaconExtendFn is a callback type for extending the trusted header chain with headers received from the network.
// It will stop the synchronizer and try to start EL sync if there's a link between pending chains and the trusted chain,
// or if a force signal is received.
type BeaconExtendFn func(verifiedHeaders []*types.Header, finalized *types.Block, latest *types.Block, complete bool) (linked bool, err error)

// completeFn is a callback type for synchronizer is synced but still receiving notifications.
type completeFn func(block *types.Block) error

// Choice is a struct to keep track of pending trustful remote heads as potential sync targets.
type Choice struct {
	first     *types.Block // The earliest block in this pending chain (its parent hash is the map key).
	second    *types.Block // The second block in this pending chain (nil if len == 1); required to certify ExtraV3 first.
	finalized *types.Block // We suppose n-1 as the finalized block, as we've defined in block insertion.
	latest    *types.Block // The latest received block, but may get reorged by the network.
	seq       uint64       // Monotonic local insertion order for FIFO eviction (immune to forged timestamps).
}

// Synchronizer is responsible for synchronizing the beacon chain with the network.
// Different from the EL downloader, the beacon synchronizer is only resiponsible
// for finding the latest and trusted chain head and announceing it to the EL API,
// to trigger the EL synchronization on the canonical chain.
// NOTE: This implementation only supports one-block reorg.
type Synchronizer struct {
	trustedHead     *types.Block                 // The block believed to be the latest finalized block
	latestHead      *types.Block                 // The block believed to be the latest block
	pendingChains   map[common.Hash]Choice       // map of pending sync targets, key is the earliest header
	pendingSeq      uint64                       // monotonic sequence counter for pendingChains FIFO eviction
	extraV3Tips     map[common.Hash]*types.Block // alternative same-height ExtraV3 tip candidates awaiting H+1 LastCommit
	extraV3TipOrder []common.Hash                // FIFO order for bounding extraV3Tips
	lock            sync.RWMutex                 // Mutex to protect the synchronizer state
	syncing         atomic.Bool                  // Whether the synchronizer is syncing
	initialSynced   atomic.Bool                  // Whether the synchronizer has ever been synced
	closed          atomic.Bool                  // Whether the synchronizer has been closed
	db              ethdb.KeyValueStore          // The database to store the latest trusted head for beacon sync

	startCh chan *types.Header // Channel to signal the synchronizer to start

	lightVerify LightVerifyFn // The verification rule of light protocol
	lightSync   LightSyncFn   // Find the latest header on the trusted chain
	complete    completeFn    // The callback function to use when synchronizer is synced but still receiving notifications
}

// New creates a new synchronizer with the given local head as the trusted header.
func New(localFinalized *types.Block, lightVerify LightVerifyFn, lightSync LightSyncFn, complete completeFn, db ethdb.KeyValueStore) *Synchronizer {
	s := &Synchronizer{
		trustedHead:   localFinalized,
		latestHead:    localFinalized,
		pendingChains: make(map[common.Hash]Choice),
		extraV3Tips:   make(map[common.Hash]*types.Block),
		startCh:       make(chan *types.Header, 1),
		lightVerify:   lightVerify,
		lightSync:     lightSync,
		complete:      complete,
		db:            db,
	}
	// Try to load the latest trusted head for beacon sync from database, in case of restart.
	if trustedHead := rawdb.ReadBeaconSyncTrustedHead(s.db); trustedHead != nil {
		if localFinalized == nil || trustedHead.Number().Cmp(localFinalized.Number()) > 0 {
			s.trustedHead = trustedHead
			s.latestHead = trustedHead
			log.Info("Loaded trusted head from database", "hash", trustedHead.Hash(), "number", trustedHead.NumberU64())
		}
	}
	go s.lightSync(s.BeaconExtend, s.Stop, s.startCh)
	return s
}

// Start starts the initial sync
func (s *Synchronizer) Start() {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.closed.Load() || s.trustedHead == nil {
		return
	}
	select {
	case s.startCh <- s.trustedHead.Header():
		s.syncing.Store(true)
	default:
	}
}

// Update updates the trusted header, without any verification.
func (s *Synchronizer) Update(newFinalized *types.Block, newLatest *types.Block) {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.trustedHead = newFinalized
	s.latestHead = newLatest
	s.clearExtraV3Tips()
	s.finalize()
}

func (s *Synchronizer) clearExtraV3Tips() {
	clear(s.extraV3Tips)
	s.extraV3TipOrder = s.extraV3TipOrder[:0]
}

func (s *Synchronizer) recordExtraV3Tip(block *types.Block) {
	h := block.Hash()
	if _, exists := s.extraV3Tips[h]; exists {
		return
	}
	if len(s.extraV3TipOrder) >= maxExtraV3Tips {
		oldest := s.extraV3TipOrder[0]
		s.extraV3TipOrder = s.extraV3TipOrder[1:]
		delete(s.extraV3Tips, oldest)
	}
	s.extraV3Tips[h] = block
	s.extraV3TipOrder = append(s.extraV3TipOrder, h)
}

// verifyExtension verifies current extending parent, including grandparent when
// available so ExtraV3 LastCommit can be checked against grandparent's NextConsensus.
func (s *Synchronizer) verifyExtension(grandparent, parent, current *types.Header) bool {
	if grandparent != nil && grandparent.Hash() != parent.Hash() && parent.ParentHash == grandparent.Hash() {
		return s.lightVerify([]*types.Header{grandparent, parent, current})
	}
	return s.lightVerify([]*types.Header{parent, current})
}

// verifyChainExtension verifies a pending chain (starting at first, with optional second)
// extending parent (with optional grandparent). Including second guarantees that for ExtraV3,
// second's LastCommit(first) is verified against parent's committed ECDSA NextConsensus.
func (s *Synchronizer) verifyChainExtension(grandparent, parent, first, second *types.Header) bool {
	if second == nil {
		return s.verifyExtension(grandparent, parent, first)
	}
	if grandparent != nil && grandparent.Hash() != parent.Hash() && parent.ParentHash == grandparent.Hash() {
		return s.lightVerify([]*types.Header{grandparent, parent, first, second})
	}
	return s.lightVerify([]*types.Header{parent, first, second})
}

// validPendingExtraV3Link checks structural validity when extending an unanchored
// 1-block pending chain to 2 blocks before its parent anchor is known. Such chains
// are never promoted to trustedHead/latestHead until verified against a trusted anchor.
func validPendingExtraV3Link(parent, current *types.Header) bool {
	if current.ParentHash != parent.Hash() ||
		current.Number.Uint64() != parent.Number.Uint64()+1 ||
		current.Time < parent.Time {
		return false
	}
	extra := dbftutil.Extra(current.Extra)
	v, err := extra.ParseVersion()
	if err != nil || v != dbftutil.ExtraV3 || extra.SignatureScheme() != dbftutil.ExtraV3ECDSAScheme {
		return false
	}
	extraNC := common.BytesToHash(extra[dbftutil.ExtraVersionLen+dbftutil.ExtraV3SignatureSchemeLen : dbftutil.HashableExtraV3Len])
	return current.MixDigest != (common.Hash{}) && extraNC == current.MixDigest
}

// NotifyNewHead adds a new head to the untrusted chain map, and tries to extend
// the header chain if possible. If the new head block extends the trusted header
// chain, then send it to the EL as sync target.
func (s *Synchronizer) NotifyNewHead(block *types.Block) error {
	// Strip any unverified peer-supplied CommitWitness; Synchronizer only
	// attaches cryptographically verified witnesses derived from H+1 LastCommit.
	if len(block.CommitWitness()) > 0 {
		block = block.WithCommitWitness(nil)
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	// Shortcut for an old block.
	if block.NumberU64() < s.latestHead.NumberU64() {
		return nil
	}
	// The new head can interact with the light chain, but not verifiable by EL.
	// Then we extend the light chain and anounce safe head to EL.
	if block.NumberU64() == s.latestHead.NumberU64() {
		// Shortcut for an old block.
		if s.latestHead.Hash() == s.trustedHead.Hash() {
			return nil
		}
		// Shortcut for the same block.
		if block.Hash() == s.latestHead.Hash() {
			return nil
		}
		// ExtraV3 tips do not carry their own Commit signatures, so a spoofed tip
		// could arrive before the real tip and occupy latestHead. Never overwrite
		// latestHead directly, but retain valid same-height ExtraV3 alternatives so
		// H+1's LastCommit can cryptographically certify and promote the real tip.
		if dbftutil.IsExtraV3(block.Extra()) || dbftutil.IsExtraV3(s.latestHead.Extra()) {
			if dbftutil.IsExtraV3(block.Extra()) && dbftutil.IsExtraV3(s.latestHead.Extra()) && block.ParentHash() == s.trustedHead.Hash() {
				// If a child already arrived out of order, verify and promote immediately.
				if choice, ok := s.pendingChains[block.Hash()]; ok {
					if s.verifyExtension(s.trustedHead.Header(), block.Header(), choice.first.Header()) {
						delete(s.pendingChains, block.Hash())
						if choice.latest.NumberU64() > choice.finalized.NumberU64() {
							s.trustedHead = choice.finalized
							s.latestHead = choice.latest
						} else {
							s.trustedHead = block
							s.latestHead = choice.first
						}
						s.clearExtraV3Tips()
						s.finalize()
						return s.complete(s.trustedHeadWithWitness())
					}
				}
				s.recordExtraV3Tip(block)
			}
			return nil
		}
		// If the new block reorgs the latest head, then update.
		if !s.lightVerify([]*types.Header{s.trustedHead.Header(), block.Header()}) {
			return errInvalidLightHeader
		}
		if block.Difficulty().Cmp(s.latestHead.Difficulty()) > 0 {
			s.latestHead = block
		}
		return nil
	}
	if block.NumberU64() == s.latestHead.NumberU64()+1 {
		// If the new head extends the light chain, then update the trusted header.
		if block.ParentHash() == s.latestHead.Hash() {
			// A single ExtraV3 block cannot be certified without its child's LastCommit when
			// trustedHead == latestHead (startup/genesis) or on the pre-V3 -> ExtraV3 transition;
			// buffer it in pendingChains until the next ExtraV3 block arrives.
			isTransitionV3 := dbftutil.IsExtraV3(block.Extra()) && !dbftutil.IsExtraV3(s.latestHead.Extra())
			if (s.trustedHead.Hash() != s.latestHead.Hash() || !dbftutil.IsExtraV3(block.Extra())) && !isTransitionV3 {
				if !s.verifyExtension(s.trustedHead.Header(), s.latestHead.Header(), block.Header()) {
					return errInvalidLightHeader
				}
				s.trustedHead = s.latestHead
				s.latestHead = block
				s.clearExtraV3Tips()
				s.finalize()
				return s.complete(s.trustedHeadWithWitness())
			}
		} else if dbftutil.IsExtraV3(block.Extra()) {
			// Check whether block certifies an alternative same-height ExtraV3 tip
			// (defeating uncertified tip lock-out when a spoofed tip arrived first).
			if altParent, ok := s.extraV3Tips[block.ParentHash()]; ok {
				if !s.verifyExtension(s.trustedHead.Header(), altParent.Header(), block.Header()) {
					return errInvalidLightHeader
				}
				s.trustedHead = altParent
				s.latestHead = block
				s.clearExtraV3Tips()
				s.finalize()
				return s.complete(s.trustedHeadWithWitness())
			}
		}
	}
	// The new head is also not verifiable by the light chain, then cache it to
	// pending chain choices, and wait for connection when light chain is synced.
	for h, choice := range s.pendingChains {
		// First see if extend, since for a new pending chain, finalize is the latest.
		if block.ParentHash() == choice.latest.Hash() {
			if choice.second == nil && dbftutil.IsExtraV3(block.Extra()) {
				if h == s.latestHead.Hash() {
					// Anchored directly on latestHead: verify [trustedHead?, latestHead, first, block]
					// so block's LastCommit(first) is checked against latestHead's NextConsensus.
					if !s.verifyChainExtension(s.trustedHead.Header(), s.latestHead.Header(), choice.first.Header(), block.Header()) {
						delete(s.pendingChains, h)
						return errInvalidLightHeader
					}
					delete(s.pendingChains, h)
					s.trustedHead = choice.first
					s.latestHead = block
					s.clearExtraV3Tips()
					s.finalize()
					return s.complete(s.trustedHeadWithWitness())
				}
				if !validPendingExtraV3Link(choice.latest.Header(), block.Header()) {
					return errInvalidLightHeader
				}
			} else if !s.verifyExtension(choice.finalized.Header(), choice.latest.Header(), block.Header()) {
				return errInvalidLightHeader
			}
			if choice.second == nil {
				choice.second = block
			}
			choice.finalized = choice.latest
			choice.latest = block
			s.pendingChains[h] = choice
			s.merge(h)
			return nil
		}
		// Then check if there is reorg or extend on cached chain choices.
		if block.ParentHash() == choice.finalized.Hash() {
			if dbftutil.IsExtraV3(block.Extra()) || dbftutil.IsExtraV3(choice.latest.Extra()) {
				return nil
			}
			if !s.lightVerify([]*types.Header{choice.finalized.Header(), block.Header()}) {
				return errInvalidLightHeader
			}
			if block.Difficulty().Cmp(choice.latest.Difficulty()) > 0 {
				choice.latest = block
				s.pendingChains[h] = choice
			}
			s.merge(h)
			return nil
		}
	}
	// If not found, then try add.
	if len(s.pendingChains) >= maxPendingChain {
		var oldestIdx common.Hash
		var oldestSeq uint64
		for h, choice := range s.pendingChains {
			if oldestIdx == (common.Hash{}) || choice.seq < oldestSeq {
				oldestIdx = h
				oldestSeq = choice.seq
			}
		}
		delete(s.pendingChains, oldestIdx)
	}
	// Suppose the new block is finalized, if a reorg happen, then there will be another new chain.
	s.pendingSeq++
	s.pendingChains[block.ParentHash()] = Choice{
		first:     block,
		finalized: block,
		latest:    block,
		seq:       s.pendingSeq,
	}
	s.merge(block.ParentHash())
	// If there's no light syncing trying to connect the pending chains, then start one.
	if !s.syncing.Load() && !s.closed.Load() && s.trustedHead != nil {
		select {
		case s.startCh <- s.trustedHead.Header():
			s.syncing.Store(true)
		default:
		}
	}
	return nil
}

// BeaconExtend tries to extend the trusted header chain with the untrusted but verified
// headers received from the network, and returns the new latest trusted header.
func (s *Synchronizer) BeaconExtend(verifiedHeaders []*types.Header, finalized *types.Block, latest *types.Block, complete bool) (linked bool, err error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	if len(verifiedHeaders) == 0 || verifiedHeaders[0].Hash() != s.trustedHead.Hash() {
		return false, errExtendStartMismatch
	}
	headerByHash := make(map[common.Hash]*types.Header, len(verifiedHeaders))
	for _, header := range verifiedHeaders {
		headerByHash[header.Hash()] = header
	}
	// Try to connect pending chains after verifying the link against the matched verified header.
	connected := false
	for h, choice := range s.pendingChains {
		parentHeader, ok := headerByHash[h]
		if !ok {
			continue
		}
		if dbftutil.IsExtraV3(choice.first.Extra()) {
			// ExtraV3 requires choice.second so LastCommit(choice.first) is verified
			// against parentHeader's committed ECDSA NextConsensus.
			if choice.second == nil {
				if h != latest.Hash() {
					delete(s.pendingChains, h)
				}
				continue
			}
			if !s.verifyChainExtension(headerByHash[parentHeader.ParentHash], parentHeader, choice.first.Header(), choice.second.Header()) {
				delete(s.pendingChains, h)
				continue
			}
		} else if !s.verifyExtension(headerByHash[parentHeader.ParentHash], parentHeader, choice.first.Header()) {
			delete(s.pendingChains, h)
			continue
		}
		if choice.latest.NumberU64() > choice.finalized.NumberU64() {
			if choice.finalized.NumberU64() > finalized.NumberU64() {
				finalized = choice.finalized
				latest = choice.latest
				connected = true
			}
			delete(s.pendingChains, h)
		} else if h == latest.Hash() {
			finalized = latest
			latest = choice.latest
			delete(s.pendingChains, h)
			connected = true
		} else {
			delete(s.pendingChains, h)
		}
	}
	s.trustedHead = finalized
	s.latestHead = latest
	s.clearExtraV3Tips()
	s.finalize()
	log.Info("Beacon trust successfully extended", "head", s.trustedHead.Hash(), "number", s.trustedHead.NumberU64())
	// If the trust is extended to the latest, or a force signal is received, send the first head signal.
	if connected || complete {
		// ExtraV3 headers do not carry their own Commit signatures (only LastCommit
		// for their parent), so s.latestHead is uncertified until its child arrives.
		// Dispatch only the certified s.trustedHead to ForceBlock for ExtraV3.
		if dbftutil.IsExtraV3(s.latestHead.Extra()) {
			err = s.complete(s.trustedHeadWithWitness())
		} else {
			// Here we send the latest head, so that the EL can sync to the latest height instead of n-1.
			// But when updating, we only send the finalized head, because there're new blocks
			// and we need to prevent reorg signals. The current EL will restart sync if there's a reorg.
			// TODO: Use the latest head in all of the signals, and let the EL handle reorgs when it's supported.
			err = s.complete(s.latestHead)
		}
	}
	// The light sync using this callback should stop depends on the connected result,
	// but should wait for the close signal to close, so that can be restarted when necessary.
	return connected, err
}

// trustedHeadWithWitness returns s.trustedHead with its verified ExtraV3
// CommitWitness attached from s.latestHead's LastCommit when available, so
// ForceBlock persists the witness locally without requiring a later peer fetch
// in dBFT Prepare.
func (s *Synchronizer) trustedHeadWithWitness() *types.Block {
	if s.trustedHead != nil && s.latestHead != nil &&
		dbftutil.IsExtraV3(s.trustedHead.Extra()) &&
		dbftutil.IsExtraV3(s.latestHead.Extra()) &&
		s.latestHead.ParentHash() == s.trustedHead.Hash() &&
		len(s.latestHead.Extra()) > dbftutil.HashableExtraV3Len {
		return s.trustedHead.WithCommitWitness(s.latestHead.Extra()[dbftutil.HashableExtraV3Len:])
	}
	return s.trustedHead
}

// Stop marks the synchronizer as stopped, and the next notification will trigger
// the sync process again.
func (s *Synchronizer) Stop() {
	s.syncing.Store(false)
	s.initialSynced.Store(true)
}

// Close closes the synchronizer.
func (s *Synchronizer) Close() {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.closed.CompareAndSwap(false, true) {
		close(s.startCh)
	}
}

// Syncing returns whether the synchronizer is currently syncing.
func (s *Synchronizer) Syncing() bool {
	return s.syncing.Load()
}

// InitialSynced returns whether the synchronizer has ever been synced, which means a round of light sync has been completed.
func (s *Synchronizer) InitialSynced() bool {
	return s.initialSynced.Load()
}

// merge connects pending chain choices when a latest block changes.
func (s *Synchronizer) merge(key common.Hash) {
	base, ok := s.pendingChains[key]
	if !ok {
		return
	}
	for {
		latestHash := base.latest.Hash()
		choice, ok := s.pendingChains[latestHash]
		if !ok {
			return
		}
		delete(s.pendingChains, latestHash)
		var secondHdr *types.Header
		if choice.second != nil {
			secondHdr = choice.second.Header()
		}
		if base.second == nil && choice.second == nil && dbftutil.IsExtraV3(choice.first.Extra()) {
			if !validPendingExtraV3Link(base.latest.Header(), choice.first.Header()) {
				return
			}
		} else if !s.verifyChainExtension(base.finalized.Header(), base.latest.Header(), choice.first.Header(), secondHdr) {
			return
		}
		// Prevent any decreasing.
		if choice.finalized.NumberU64() <= base.finalized.NumberU64() {
			return
		}
		if base.second == nil {
			base.second = choice.first
		}
		if choice.latest.NumberU64() > choice.finalized.NumberU64() {
			// If the choice has more than 1 blocks.
			base.finalized = choice.finalized
			base.latest = choice.latest
		} else {
			// If the choice has only 1 block.
			base.finalized = base.latest
			base.latest = choice.latest
		}
		s.pendingChains[key] = base
	}
}

// finalize cleans the pending chain choices that are proved invalid,
// and try to connect pending chains when the trust head changes.
func (s *Synchronizer) finalize() {
	for {
		latestHash := s.latestHead.Hash()
		choice, ok := s.pendingChains[latestHash]
		if !ok {
			break
		}
		if dbftutil.IsExtraV3(choice.first.Extra()) {
			if choice.second == nil && (s.trustedHead.Hash() == s.latestHead.Hash() || !dbftutil.IsExtraV3(s.latestHead.Extra())) {
				break
			}
			var secondHdr *types.Header
			if choice.second != nil {
				secondHdr = choice.second.Header()
			}
			delete(s.pendingChains, latestHash)
			if !s.verifyChainExtension(s.trustedHead.Header(), s.latestHead.Header(), choice.first.Header(), secondHdr) {
				break
			}
		} else {
			delete(s.pendingChains, latestHash)
			if !s.verifyExtension(s.trustedHead.Header(), s.latestHead.Header(), choice.first.Header()) {
				break
			}
		}
		if choice.latest.NumberU64() > choice.finalized.NumberU64() {
			// If the choice has more than 1 blocks.
			s.trustedHead = choice.finalized
			s.latestHead = choice.latest
		} else {
			// If the choice has only 1 block.
			s.trustedHead = s.latestHead
			s.latestHead = choice.latest
		}
	}
	for h, choice := range s.pendingChains {
		// If the pending chain's latest block is finalized.
		if choice.latest.Number().Cmp(s.trustedHead.Number()) <= 0 {
			delete(s.pendingChains, h)
		}
	}
	rawdb.WriteBeaconSyncTrustedHead(s.db, s.trustedHead)
}
