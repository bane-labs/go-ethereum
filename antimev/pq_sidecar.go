package antimev

import (
	"container/list"
	"errors"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
)

const (
	// DefaultPQSidecarMaxEntries caps global memory usage (~2048 * 234 KB ≈ 480 MB max).
	DefaultPQSidecarMaxEntries = 2048
	// DefaultPQSidecarTTL bounds how long unmined PQ sidecars stay cached.
	DefaultPQSidecarTTL = 5 * time.Minute
	// DefaultPQSidecarMaxPerAccount limits unmined sidecars per sender to resist cache eviction attacks.
	DefaultPQSidecarMaxPerAccount = 4
	// MaxPQSidecarSize bounds pre-parse raw PQSidecar upload/P2P payload size (9 MB),
	// covering committee sizes up to n=255 while staying under the 10 MB P2P message cap.
	// Per-committee exact bounds are enforced dynamically in PQVerifySidecar.
	MaxPQSidecarSize = 9 * 1024 * 1024
)

var (
	ErrPQSidecarAccountQuotaExceeded = errors.New("PQ sidecar per-account quota exceeded")
	ErrPQSidecarPoolFull             = errors.New("PQ sidecar pool is full")
	ErrPQSidecarNotFound             = errors.New("PQ sidecar not found")
	ErrPQSidecarContextMismatch      = errors.New("PQ sidecar context mismatch")
)

// PQSidecarEntry stores a verified post-quantum VerifiableEnvelope together with
// its canonical bytes, EnvelopeContext, sender upload AuthSig, and pre-verified MPCitH cache.
type PQSidecarEntry struct {
	Hash     common.Hash
	Epoch    uint32
	Sender   common.Address
	Context  pqtpke.EnvelopeContext
	AuthSig  []byte
	Raw      []byte
	Envelope *pqtpke.VerifiableEnvelope
	Cache    *pqtpke.VerifiedEnvelopeCache
	AddedAt  time.Time
}

// PQSidecarPool is a bounded, TTL-expiring, per-account-quota-enforced cache of
// verified PQSidecar payloads shared between RPC upload, P2P sync, TxPool, and dBFT.
type PQSidecarPool struct {
	mu            sync.RWMutex
	maxEntries    int
	maxPerAccount int
	ttl           time.Duration
	entries       map[common.Hash]*list.Element
	lru           *list.List
	bySender      map[common.Address]map[common.Hash]struct{}
	inFlight      map[common.Address]int
	pinned        map[common.Hash]struct{}
	now           func() time.Time
}

// NewPQSidecarPool constructs a PQSidecarPool with sensible defaults for zero arguments.
func NewPQSidecarPool(maxEntries, maxPerAccount int, ttl time.Duration) *PQSidecarPool {
	if maxEntries <= 0 {
		maxEntries = DefaultPQSidecarMaxEntries
	}
	if maxPerAccount <= 0 {
		maxPerAccount = DefaultPQSidecarMaxPerAccount
	}
	if ttl <= 0 {
		ttl = DefaultPQSidecarTTL
	}
	return &PQSidecarPool{
		maxEntries:    maxEntries,
		maxPerAccount: maxPerAccount,
		ttl:           ttl,
		entries:       make(map[common.Hash]*list.Element),
		lru:           list.New(),
		bySender:      make(map[common.Address]map[common.Hash]struct{}),
		inFlight:      make(map[common.Address]int),
		pinned:        make(map[common.Hash]struct{}),
		now:           time.Now,
	}
}

// CanAcceptAccount checks whether sender still has spare unmined sidecar quota
// (counting both cached and in-flight entries).
// Zero address is always rejected so attackers cannot bypass per-account quotas.
func (p *PQSidecarPool) CanAcceptAccount(sender common.Address) bool {
	if sender == (common.Address{}) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.purgeExpiredLocked(p.now())
	if p.maxPerAccount <= 0 {
		return true
	}
	return len(p.bySender[sender])+p.inFlight[sender] < p.maxPerAccount
}

// ReserveAccount atomically reserves one per-account sidecar quota slot before
// expensive MPCitH-VE proof verification, closing the concurrent TOCTOU window.
// Callers MUST invoke the returned release function once verification completes.
func (p *PQSidecarPool) ReserveAccount(sender common.Address) (func(), bool) {
	if sender == (common.Address{}) {
		return nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.purgeExpiredLocked(p.now())
	if p.maxPerAccount > 0 && len(p.bySender[sender])+p.inFlight[sender] >= p.maxPerAccount {
		return nil, false
	}
	p.inFlight[sender]++
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.inFlight[sender] <= 1 {
				delete(p.inFlight, sender)
			} else {
				p.inFlight[sender]--
			}
		})
	}, true
}

// SetPinned replaces the set of consensus-pinned sidecar hashes that are exempt
// from TTL expiration and LRU eviction while referenced by an active proposal.
func (p *PQSidecarPool) SetPinned(hashes []common.Hash) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(hashes) == 0 {
		clear(p.pinned)
		return
	}
	next := make(map[common.Hash]struct{}, len(hashes))
	for _, h := range hashes {
		if h != (common.Hash{}) {
			next[h] = struct{}{}
		}
	}
	p.pinned = next
}

func (p *PQSidecarPool) isPinnedLocked(hash common.Hash) bool {
	_, ok := p.pinned[hash]
	return ok
}

// Has returns true if hash is present in the pool and not expired (or pinned).
func (p *PQSidecarPool) Has(hash common.Hash) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	el, ok := p.entries[hash]
	if !ok {
		return false
	}
	if p.isPinnedLocked(hash) {
		return true
	}
	entry := el.Value.(*PQSidecarEntry)
	return p.now().Sub(entry.AddedAt) <= p.ttl
}

// Get retrieves a non-expired (or pinned) PQSidecarEntry by hash and marks it recently used.
func (p *PQSidecarPool) Get(hash common.Hash) (*PQSidecarEntry, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	el, ok := p.entries[hash]
	if !ok {
		return nil, false
	}
	entry := el.Value.(*PQSidecarEntry)
	if !p.isPinnedLocked(hash) && p.now().Sub(entry.AddedAt) > p.ttl {
		p.removeElementLocked(el)
		return nil, false
	}
	p.lru.MoveToFront(el)
	return entry, true
}

// Add inserts a verified PQSidecarEntry into the pool, enforcing per-account quota
// and global LRU capacity. Inserting an already-present hash is an idempotent no-op.
func (p *PQSidecarPool) Add(entry *PQSidecarEntry) error {
	if entry == nil || entry.Envelope == nil || len(entry.Raw) == 0 || entry.Sender == (common.Address{}) {
		return ErrInvalidPQEnvelope
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	now := p.now()
	p.purgeExpiredLocked(now)

	if el, exists := p.entries[entry.Hash]; exists {
		p.lru.MoveToFront(el)
		return nil
	}
	if p.maxPerAccount > 0 {
		if len(p.bySender[entry.Sender]) >= p.maxPerAccount {
			return ErrPQSidecarAccountQuotaExceeded
		}
	}
	for len(p.entries) >= p.maxEntries {
		evicted := false
		for el := p.lru.Back(); el != nil; el = el.Prev() {
			if !p.isPinnedLocked(el.Value.(*PQSidecarEntry).Hash) {
				p.removeElementLocked(el)
				evicted = true
				break
			}
		}
		if !evicted {
			return ErrPQSidecarPoolFull
		}
	}

	cp := *entry
	if len(entry.AuthSig) > 0 {
		cp.AuthSig = make([]byte, len(entry.AuthSig))
		copy(cp.AuthSig, entry.AuthSig)
	}
	if cp.AddedAt.IsZero() {
		cp.AddedAt = now
	}
	el := p.lru.PushFront(&cp)
	p.entries[cp.Hash] = el
	set, ok := p.bySender[cp.Sender]
	if !ok {
		set = make(map[common.Hash]struct{})
		p.bySender[cp.Sender] = set
	}
	set[cp.Hash] = struct{}{}
	return nil
}

// Remove deletes a sidecar by hash (e.g. after block confirmation).
func (p *PQSidecarPool) Remove(hash common.Hash) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if el, ok := p.entries[hash]; ok {
		p.removeElementLocked(el)
	}
}

// RemoveBatch deletes multiple sidecars by hash.
func (p *PQSidecarPool) RemoveBatch(hashes []common.Hash) {
	if len(hashes) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range hashes {
		if el, ok := p.entries[h]; ok {
			p.removeElementLocked(el)
		}
	}
}

// RemoveConfirmed evicts sidecars whose corresponding V2 envelope or decrypted
// inner transaction was confirmed in txs, releasing per-account quota on all
// nodes (including non-consensus RPC nodes) via ChainHeadEvent.
func (p *PQSidecarPool) RemoveConfirmed(txs types.Transactions, signer types.Signer) {
	if len(txs) == 0 {
		return
	}
	p.mu.RLock()
	if len(p.entries) == 0 {
		p.mu.RUnlock()
		return
	}
	p.mu.RUnlock()

	var (
		sidecarHashes = make(map[common.Hash]struct{})
		innerHashes   = make(map[common.Hash]struct{}, len(txs))
		maxNonce      = make(map[common.Address]uint64)
	)
	for _, tx := range txs {
		if tx == nil {
			continue
		}
		innerHashes[tx.Hash()] = struct{}{}
		if hdr, err := DecodeEnvelopeV2(tx); err == nil {
			sidecarHashes[hdr.SidecarHash] = struct{}{}
		}
		if signer != nil {
			if sender, err := types.Sender(signer, tx); err == nil {
				if prev, ok := maxNonce[sender]; !ok || tx.Nonce() > prev {
					maxNonce[sender] = tx.Nonce()
				}
			}
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for h := range sidecarHashes {
		if el, ok := p.entries[h]; ok {
			p.removeElementLocked(el)
		}
	}
	for el := p.lru.Back(); el != nil; {
		prev := el.Prev()
		entry := el.Value.(*PQSidecarEntry)
		if _, ok := innerHashes[common.Hash(entry.Context.InnerTxHash)]; ok {
			p.removeElementLocked(el)
		} else if confirmedNonce, ok := maxNonce[entry.Sender]; ok && entry.Context.TxNonce <= confirmedNonce {
			p.removeElementLocked(el)
		}
		el = prev
	}
}

// PurgeExpired removes all entries older than TTL and returns the count removed.
func (p *PQSidecarPool) PurgeExpired() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.purgeExpiredLocked(p.now())
}

// Len returns the number of currently stored entries.
func (p *PQSidecarPool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.entries)
}

// AccountCount returns the number of active unmined sidecars for sender.
func (p *PQSidecarPool) AccountCount(sender common.Address) int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.bySender[sender])
}

func (p *PQSidecarPool) purgeExpiredLocked(now time.Time) int {
	removed := 0
	for el := p.lru.Back(); el != nil; {
		prev := el.Prev()
		entry := el.Value.(*PQSidecarEntry)
		if !p.isPinnedLocked(entry.Hash) && now.Sub(entry.AddedAt) > p.ttl {
			p.removeElementLocked(el)
			removed++
		}
		el = prev
	}
	return removed
}

func (p *PQSidecarPool) removeElementLocked(el *list.Element) {
	entry := el.Value.(*PQSidecarEntry)
	p.lru.Remove(el)
	delete(p.entries, entry.Hash)
	delete(p.pinned, entry.Hash)
	if entry.Sender != (common.Address{}) {
		if set, ok := p.bySender[entry.Sender]; ok {
			delete(set, entry.Hash)
			if len(set) == 0 {
				delete(p.bySender, entry.Sender)
			}
		}
	}
}
