package fetcher

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/prque"
	"github.com/ethereum/go-ethereum/consensus"
	"github.com/ethereum/go-ethereum/consensus/dbft/dbftutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/types/bal"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/metrics"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie"
)

const (
	lightTimeout        = time.Millisecond       // Time allowance before an announced header is explicitly requested
	arriveTimeout       = 500 * time.Millisecond // Time allowance before an announced block/transaction is explicitly requested
	gatherSlack         = 100 * time.Millisecond // Interval used to collate almost-expired announces with fetches
	fetchTimeout        = 5 * time.Second        // Maximum allotted time to return an explicitly requested block/transaction
	reQueueBlockTimeout = 500 * time.Millisecond // Time allowance before blocks are requeued for import

)

const (
	maxUncleDist = 7   // Maximum allowed backward distance from the chain head
	maxQueueDist = 32  // Maximum allowed distance from the chain head to queue
	hashLimit    = 256 // Maximum number of unique blocks or headers a peer may have announced
	blockLimit   = 64  // Maximum number of unique blocks a peer may have delivered
)

var (
	blockAnnounceInMeter   = metrics.NewRegisteredMeter("beacon/fetcher/block/announces/in", nil)
	blockAnnounceOutTimer  = metrics.NewRegisteredTimer("beacon/fetcher/block/announces/out", nil)
	blockAnnounceDropMeter = metrics.NewRegisteredMeter("beacon/fetcher/block/announces/drop", nil)
	blockAnnounceDOSMeter  = metrics.NewRegisteredMeter("beacon/fetcher/block/announces/dos", nil)

	blockBroadcastInMeter   = metrics.NewRegisteredMeter("beacon/fetcher/block/broadcasts/in", nil)
	blockBroadcastOutTimer  = metrics.NewRegisteredTimer("beacon/fetcher/block/broadcasts/out", nil)
	blockBroadcastDropMeter = metrics.NewRegisteredMeter("beacon/fetcher/block/broadcasts/drop", nil)
	blockBroadcastDOSMeter  = metrics.NewRegisteredMeter("beacon/fetcher/block/broadcasts/dos", nil)

	headerFetchMeter = metrics.NewRegisteredMeter("beacon/fetcher/block/headers", nil)
	bodyFetchMeter   = metrics.NewRegisteredMeter("beacon/fetcher/block/bodies", nil)

	headerFilterInMeter  = metrics.NewRegisteredMeter("beacon/fetcher/block/filter/headers/in", nil)
	headerFilterOutMeter = metrics.NewRegisteredMeter("beacon/fetcher/block/filter/headers/out", nil)
	bodyFilterInMeter    = metrics.NewRegisteredMeter("beacon/fetcher/block/filter/bodies/in", nil)
	bodyFilterOutMeter   = metrics.NewRegisteredMeter("beacon/fetcher/block/filter/bodies/out", nil)

	blockInsertFailRecords      = mapset.NewSet[common.Hash]()
	blockInsertFailRecordslimit = 1000
	blockInsertFailGauge        = metrics.NewRegisteredGauge("chain/insert/failed", nil)
)

var errTerminated = errors.New("terminated")
var errBALFetchCanceled = errors.New("block access list fetch canceled")
var errInvalidBody = errors.New("retrieved block body is invalid")
var errInvalidBAL = errors.New("retrieved block access list is invalid")

// blockRetrievalFn is a callback type for retrieving a block from the local chain.
type blockRetrievalFn func(common.Hash) *types.Block

// HeaderRequesterFn is a callback type for sending a header retrieval request.
type HeaderRequesterFn func(string, common.Hash, chan *eth.Response) (*eth.Request, error)

// RequesterFn is a callback type for sending a retrieval request.
type RequesterFn func(string, []common.Hash, chan *eth.Response) (*eth.Request, error)

// CommitWitnessFetcherFn retrieves the ExtraV3 off-header commit witness for a block hash from a peer.
type CommitWitnessFetcherFn func(peer string, hash common.Hash) ([]byte, error)

// Fetcher is a collection of fetcher functions for retrieving block data from peers.
type Fetcher struct {
	FetchHeader        HeaderRequesterFn      // Fetcher function to retrieve the header of an announced block
	FetchBodies        RequesterFn            // Fetcher function to retrieve the body of an announced block
	FetchBALs          RequesterFn            // Fetcher function to retrieve the block access list of an announced block
	FetchCommitWitness CommitWitnessFetcherFn // Optional fetcher function to retrieve ExtraV3 commit witnesses
}

// headerVerifierFn is a callback type to verify a block's header for fast propagation.
type headerVerifierFn func(header *types.Header) error

// commitWitnessVerifierFn is an optional callback to verify an ExtraV3 block's
// off-header CommitWitness and return the block with the verified witness attached.
type commitWitnessVerifierFn func(block *types.Block) (*types.Block, error)

// BlockBroadcasterFn is a callback type for broadcasting a block to connected peers.
type BlockBroadcasterFn func(block *types.Block, propagate bool)

// chainHeightFn is a callback type to retrieve the current chain height.
type chainHeightFn func() uint64

// chainFinalizedHeightFn is a callback type to retrieve the current chain finalized height.
type chainFinalizedHeightFn func() uint64

// chainInsertFn is a callback type to insert a block into the local chain.
type chainInsertFn func(*types.Block) error

// downloadInformFn is a callback type to announce a block to the local downloader.
type downloadInformFn func(*types.Block) error

// PeerDropFn is a callback type for dropping a peer detected as malicious.
type PeerDropFn func(id string)

// blockAnnounce is the hash notification of the availability of a new block in the
// network.
type blockAnnounce struct {
	hash   common.Hash   // Hash of the block being announced
	number uint64        // Number of the block being announced (0 = unknown | old protocol)
	header *types.Header // Header of the block partially reassembled (new protocol)
	time   time.Time     // Timestamp of the announcement

	origin string // Identifier of the peer originating the notification
}

// headerFilterTask represents a batch of headers needing fetcher filtering.
type headerFilterTask struct {
	peer    string          // The source peer of block headers
	headers []*types.Header // Collection of headers to filter
	time    time.Time       // Arrival time of the headers
}

// bodyFilterTask represents a batch of block bodies (transactions and uncles)
// needing fetcher filtering.
type bodyFilterTask struct {
	peer   string                               // The source peer of block bodies
	bodies []types.Body                         // Collection of block body per block
	balMap map[common.Hash]*bal.BlockAccessList // Collection of non-empty BALs per block, the key is the block access list hash
	time   time.Time                            // Arrival time of the blocks' contents
}

// blockOrHeaderInject represents a schedules import operation.
type blockOrHeaderInject struct {
	origin string

	header *types.Header // Used for light mode fetcher which only cares about header.
	block  *types.Block  // Used for normal mode fetcher which imports full block.
}

// number returns the block number of the injected object.
func (inject *blockOrHeaderInject) number() uint64 {
	if inject.header != nil {
		return inject.header.Number.Uint64()
	}
	return inject.block.NumberU64()
}

// number returns the block hash of the injected object.
func (inject *blockOrHeaderInject) hash() common.Hash {
	if inject.header != nil {
		return inject.header.Hash()
	}
	return inject.block.Hash()
}

// ChainReader is a simple collection of block retrieval functions.
type ChainReader struct {
	GetBlock             blockRetrievalFn
	VerifyHeader         headerVerifierFn
	VerifyCommitWitness  commitWitnessVerifierFn
	ChainHeight          chainHeightFn
	ChainFinalizedHeight chainFinalizedHeightFn
}

// BlockFetcher is responsible for accumulating block announcements from various peers
// and scheduling them for retrieval.
type BlockFetcher struct {
	// Various event channels
	notify chan *blockAnnounce
	inject chan *blockOrHeaderInject

	headerFilter chan chan *headerFilterTask
	bodyFilter   chan chan *bodyFilterTask

	done chan common.Hash
	quit chan struct{}

	requeue chan *blockOrHeaderInject

	// Announce states
	announces  map[string]int                   // Per peer blockAnnounce counts to prevent memory exhaustion
	announced  map[common.Hash][]*blockAnnounce // Announced blocks, scheduled for fetching
	fetching   map[common.Hash]*blockAnnounce   // Announced blocks, currently fetching
	fetched    map[common.Hash][]*blockAnnounce // Blocks with headers fetched, scheduled for body retrieval
	completing map[common.Hash]*blockAnnounce   // Blocks with headers, currently body-completing

	// Block cache
	queue  *prque.Prque[int64, *blockOrHeaderInject] // Queue containing the import operations (block number sorted)
	queues map[string]int                            // Per peer block counts to prevent memory exhaustion
	queued map[common.Hash]*blockOrHeaderInject      // Set of already queued blocks (to dedup imports)

	// Callbacks
	getBlock             blockRetrievalFn        // Retrieves a block from the local chain
	verifyHeader         headerVerifierFn        // Checks if a block's headers have a valid proof of work
	verifyCommitWitness  commitWitnessVerifierFn // Checks an ExtraV3 block's off-header CommitWitness
	broadcastBlock       BlockBroadcasterFn      // Broadcasts a block to connected peers
	chainHeight          chainHeightFn           // Retrieves the current chain's height
	chainFinalizedHeight chainFinalizedHeightFn  // Retrieves the current chain's finalized height
	insertChain          chainInsertFn           // Injects a block into the chain
	informDownload       downloadInformFn        // Informs a block to the downloader
	dropPeer             PeerDropFn              // Drops a peer for misbehaving

	fetcher Fetcher // Fetcher functions to retrieve block data from peers

	// Testing hooks
	announceChangeHook func(common.Hash, bool)           // Method to call upon adding or deleting a hash from the blockAnnounce list
	queueChangeHook    func(common.Hash, bool)           // Method to call upon adding or deleting a block from the import queue
	fetchingHook       func([]common.Hash)               // Method to call upon starting a block (eth/61) or header (eth/62) fetch
	completingHook     func([]common.Hash)               // Method to call upon starting a block body fetch (eth/62)
	importedHook       func(*types.Header, *types.Block) // Method to call upon successful header or block import (both eth/61 and eth/62)
}

// NewBlockFetcher creates a block fetcher to retrieve blocks based on hash announcements.
func NewBlockFetcher(chainReader ChainReader, broadcastBlock BlockBroadcasterFn,
	insertChain chainInsertFn, informDownload downloadInformFn, dropPeer PeerDropFn,
	fetcher Fetcher,
) *BlockFetcher {
	return &BlockFetcher{
		notify:               make(chan *blockAnnounce),
		inject:               make(chan *blockOrHeaderInject),
		headerFilter:         make(chan chan *headerFilterTask),
		bodyFilter:           make(chan chan *bodyFilterTask),
		done:                 make(chan common.Hash),
		quit:                 make(chan struct{}),
		requeue:              make(chan *blockOrHeaderInject),
		announces:            make(map[string]int),
		announced:            make(map[common.Hash][]*blockAnnounce),
		fetching:             make(map[common.Hash]*blockAnnounce),
		fetched:              make(map[common.Hash][]*blockAnnounce),
		completing:           make(map[common.Hash]*blockAnnounce),
		queue:                prque.New[int64, *blockOrHeaderInject](nil),
		queues:               make(map[string]int),
		queued:               make(map[common.Hash]*blockOrHeaderInject),
		getBlock:             chainReader.GetBlock,
		verifyHeader:         chainReader.VerifyHeader,
		verifyCommitWitness:  chainReader.VerifyCommitWitness,
		broadcastBlock:       broadcastBlock,
		chainHeight:          chainReader.ChainHeight,
		chainFinalizedHeight: chainReader.ChainFinalizedHeight,
		insertChain:          insertChain,
		informDownload:       informDownload,
		dropPeer:             dropPeer,
		fetcher:              fetcher,
	}
}

// Start boots up the announcement based synchroniser, accepting and processing
// hash notifications and block fetches until termination requested.
func (f *BlockFetcher) Start() {
	go f.loop()
}

// Stop terminates the announcement based synchroniser, canceling all pending
// operations.
func (f *BlockFetcher) Stop() {
	close(f.quit)
}

// Notify announces the fetcher of the potential availability of a new block in
// the network.
func (f *BlockFetcher) Notify(peer string, hash common.Hash, number uint64, time time.Time) error {
	block := &blockAnnounce{
		hash:   hash,
		number: number,
		time:   time,
		origin: peer,
	}
	select {
	case f.notify <- block:
		return nil
	case <-f.quit:
		return errTerminated
	}
}

// Enqueue tries to fill gaps the fetcher's future import queue.
func (f *BlockFetcher) Enqueue(peer string, block *types.Block) error {
	op := &blockOrHeaderInject{
		origin: peer,
		block:  block,
	}
	select {
	case f.inject <- op:
		return nil
	case <-f.quit:
		return errTerminated
	}
}

// FilterHeaders extracts all the headers that were explicitly requested by the fetcher,
// returning those that should be handled differently.
func (f *BlockFetcher) FilterHeaders(peer string, headers []*types.Header, time time.Time) []*types.Header {
	log.Trace("Filtering headers", "peer", peer, "headers", len(headers))

	// Send the filter channel to the fetcher
	filter := make(chan *headerFilterTask)

	select {
	case f.headerFilter <- filter:
	case <-f.quit:
		return nil
	}
	// Request the filtering of the header list
	select {
	case filter <- &headerFilterTask{peer: peer, headers: headers, time: time}:
	case <-f.quit:
		return nil
	}
	// Retrieve the headers remaining after filtering
	select {
	case task := <-filter:
		return task.headers
	case <-f.quit:
		return nil
	}
}

// FilterBodies extracts all the block bodies that were explicitly requested by
// the fetcher, returning those that should be handled differently.
func (f *BlockFetcher) FilterBodies(peer string, bodies []types.Body, balMap map[common.Hash]*bal.BlockAccessList, time time.Time) ([]types.Body, map[common.Hash]*bal.BlockAccessList) {
	log.Trace("Filtering bodies", "peer", peer, "bodies", len(bodies), "fetched bals", len(balMap))

	// Send the filter channel to the fetcher
	filter := make(chan *bodyFilterTask)

	select {
	case f.bodyFilter <- filter:
	case <-f.quit:
		return nil, nil
	}
	// Request the filtering of the body list
	select {
	case filter <- &bodyFilterTask{peer: peer, bodies: bodies, balMap: balMap, time: time}:
	case <-f.quit:
		return nil, nil
	}
	// Retrieve the bodies remaining after filtering
	select {
	case task := <-filter:
		return task.bodies, task.balMap
	case <-f.quit:
		return nil, nil
	}
}

// Loop is the main fetcher loop, checking and processing various notification
// events.
func (f *BlockFetcher) loop() {
	// Iterate the block fetching until a quit is requested
	var (
		fetchTimer    = time.NewTimer(0)
		completeTimer = time.NewTimer(0)
	)
	<-fetchTimer.C // clear out the channel
	<-completeTimer.C
	defer fetchTimer.Stop()
	defer completeTimer.Stop()

	for {
		// Clean up any expired block fetches
		for hash, announce := range f.fetching {
			if time.Since(announce.time) > fetchTimeout {
				f.forgetHash(hash)
			}
		}
		for hash, announce := range f.completing {
			if time.Since(announce.time) > 2*fetchTimeout {
				f.forgetHash(hash)
			}
		}
		// Import any queued blocks that could potentially fit
		height := f.chainHeight()
		for !f.queue.Empty() {
			op := f.queue.PopItem()
			hash := op.hash()
			if f.queueChangeHook != nil {
				f.queueChangeHook(hash, false)
			}
			number := op.number()
			// Otherwise if fresh and still unknown, try and import
			finalizedHeight := f.chainFinalizedHeight()
			if (number+maxUncleDist < height) || number <= finalizedHeight || f.getBlock(hash) != nil {
				f.forgetBlock(hash)
				continue
			}
			f.importBlocks(op)
		}
		// Wait for an outside event to occur
		select {
		case <-f.quit:
			// BlockFetcher terminating, abort all operations
			return

		case notification := <-f.notify:
			// A block was announced, make sure the peer isn't DOSing us
			blockAnnounceInMeter.Mark(1)

			count := f.announces[notification.origin] + 1
			if count > hashLimit {
				log.Debug("Peer exceeded outstanding announces", "peer", notification.origin, "limit", hashLimit)
				blockAnnounceDOSMeter.Mark(1)
				break
			}
			if notification.number == 0 {
				break
			}
			// If we have a valid block number, check that it's potentially useful
			if dist := int64(notification.number) - int64(f.chainHeight()); dist < -maxUncleDist {
				log.Debug("Peer discarded announcement by distance", "peer", notification.origin, "number", notification.number, "hash", notification.hash, "distance", dist)
				blockAnnounceDropMeter.Mark(1)
				break
			}
			finalized := f.chainFinalizedHeight()
			if notification.number <= finalized {
				log.Debug("Peer discarded announcement by finality", "peer", notification.origin, "number", notification.number, "hash", notification.hash, "finalized", finalized)
				blockAnnounceDropMeter.Mark(1)
				break
			}
			// All is well, schedule the announce if block's not yet downloading
			if _, ok := f.fetching[notification.hash]; ok {
				break
			}
			if _, ok := f.completing[notification.hash]; ok {
				break
			}
			f.announces[notification.origin] = count
			f.announced[notification.hash] = append(f.announced[notification.hash], notification)
			if f.announceChangeHook != nil && len(f.announced[notification.hash]) == 1 {
				f.announceChangeHook(notification.hash, true)
			}
			if len(f.announced) == 1 {
				f.rescheduleFetch(fetchTimer)
			}

		case op := <-f.requeue:
			// Re-queue blocks that have not been written due to fork block competition
			number := int64(0)
			hash := ""
			if op.header != nil {
				number = op.header.Number.Int64()
				hash = op.header.Hash().String()
			} else if op.block != nil {
				number = op.block.Number().Int64()
				hash = op.block.Hash().String()
			}

			log.Info("Re-queue blocks", "number", number, "hash", hash)
			f.enqueue(op.origin, op.header, op.block)

		case op := <-f.inject:
			// A direct block insertion was requested, try and fill any pending gaps
			blockBroadcastInMeter.Mark(1)
			f.enqueue(op.origin, nil, op.block)

		case hash := <-f.done:
			// A pending import finished, remove all traces of the notification
			f.forgetHash(hash)
			f.forgetBlock(hash)

		case <-fetchTimer.C:
			// At least one block's timer ran out, check for needing retrieval
			request := make(map[string][]common.Hash)

			for hash, announces := range f.announced {
				// In current LES protocol(les2/les3), only header announce is
				// available, no need to wait too much time for header broadcast.
				timeout := arriveTimeout - gatherSlack
				if time.Since(announces[0].time) > timeout {
					// Pick a random peer to retrieve from, reset all others
					announce := announces[rand.Intn(len(announces))]
					f.forgetHash(hash)

					// If the block still didn't arrive, queue for fetching
					if f.getBlock(hash) == nil {
						request[announce.origin] = append(request[announce.origin], hash)
						f.fetching[hash] = announce
					}
				}
			}
			// Send out all block header requests
			for peer, hashes := range request {
				log.Trace("Fetching scheduled headers", "peer", peer, "list", hashes)

				go func(peer string, hashes []common.Hash) {
					if f.fetchingHook != nil {
						f.fetchingHook(hashes)
					}
					for _, hash := range hashes {
						headerFetchMeter.Mark(1)
						go func(hash common.Hash) {
							resCh := make(chan *eth.Response)

							req, err := f.fetcher.FetchHeader(peer, hash, resCh)
							if err != nil {
								return // Legacy code, yolo
							}
							defer req.Close()

							timeout := time.NewTimer(2 * fetchTimeout) // 2x leeway before dropping the peer
							defer timeout.Stop()

							select {
							case res := <-resCh:
								res.Done <- nil
								f.FilterHeaders(peer, *res.Res.(*eth.BlockHeadersRequest), time.Now())

							case <-timeout.C:
								// The peer didn't respond in time. The request
								// was already rescheduled at this point, we were
								// waiting for a catchup. With an unresponsive
								// peer however, it's a protocol violation.
								f.dropPeer(peer)
							}
						}(hash)
					}
				}(peer, hashes)
			}
			// Schedule the next fetch if blocks are still pending
			f.rescheduleFetch(fetchTimer)

		case <-completeTimer.C:
			// At least one header's timer ran out, retrieve everything
			request := make(map[string][]common.Hash)

			for hash, announces := range f.fetched {
				// Pick a random peer to retrieve from, reset all others
				announce := announces[rand.Intn(len(announces))]
				f.forgetHash(hash)

				// If the block still didn't arrive, queue for completion
				if f.getBlock(hash) == nil {
					announce.time = time.Now()
					request[announce.origin] = append(request[announce.origin], hash)
					f.completing[hash] = announce
				}
			}
			// Send out all block body requests
			for peer, hashes := range request {
				log.Trace("Fetching scheduled bodies", "peer", peer, "list", hashes)

				// Create a closure of the fetch and schedule in on a new thread
				if f.completingHook != nil {
					f.completingHook(hashes)
				}
				bodyFetchMeter.Mark(int64(len(hashes)))

				// toFetchBals is set if any of the blocks have a non-empty access list hash
				toFetchBals := false
				toFetchHashes := make([]common.Hash, 0, len(hashes))
				expectedBALs := make(map[common.Hash]common.Hash, len(hashes))
				for _, hash := range hashes {
					header := f.completing[hash].header
					if header.BlockAccessListHash != nil && !header.EmptyBlockAccessListHash() {
						toFetchBals = true
						toFetchHashes = append(toFetchHashes, hash)
						expectedBALs[hash] = *header.BlockAccessListHash
					}
				}

				go func(peer string, hashes []common.Hash) {
					resCh := make(chan *eth.Response)

					req, err := f.fetcher.FetchBodies(peer, hashes, resCh)
					if err != nil {
						return // Legacy code, yolo
					}
					defer req.Close()

					timeout := time.NewTimer(2 * fetchTimeout) // 2x leeway before dropping the peer
					defer timeout.Stop()

					// Fetch the access lists in parallel with the bodies, since they are independent and can be retrieved concurrently
					balsCh := make(chan map[common.Hash]*bal.BlockAccessList)
					balsCancel := make(chan struct{})
					defer close(balsCancel)
					if toFetchBals {
						go func(peer string, hashes []common.Hash) {
							defer close(balsCh)

							balHashes, balList, err := f.fetchBals(peer, hashes, balsCancel)
							if err != nil {
								if !errors.Is(err, errBALFetchCanceled) {
									log.Debug("Failed to fetch BALs", "peer", peer, "err", err)
								}
								return
							}
							result := make(map[common.Hash]*bal.BlockAccessList)
							for i, hash := range balHashes {
								if i < len(balList) && balList[i] != nil {
									result[hash] = balList[i]
								}
							}
							select {
							case <-balsCancel:
								return
							case balsCh <- result:
							}
						}(peer, toFetchHashes)
					}

					select {
					case res := <-resCh:
						res.Done <- nil
						bodies := *res.Res.(*eth.BlockBodiesResponse)
						bodyList := make([]types.Body, 0, len(bodies))
						// Decode
						for index := 0; index < len(bodies); index++ {
							txs, err := bodies[index].Transactions.Items()
							if err != nil {
								log.Debug(fmt.Errorf("%w: bad transactions: %v", errInvalidBody, err).Error())
								return
							}
							uncles, err := bodies[index].Uncles.Items()
							if err != nil {
								log.Debug(fmt.Errorf("%w: bad uncles: %v", errInvalidBody, err).Error())
								return
							}
							var withdrawals []*types.Withdrawal
							if bodies[index].Withdrawals != nil {
								withdrawals, err = bodies[index].Withdrawals.Items()
								if err != nil {
									log.Debug(fmt.Errorf("%w: bad withdrawals: %v", errInvalidBody, err).Error())
									return
								}
							}
							bodyList = append(bodyList, types.Body{
								Transactions: txs,
								Uncles:       uncles,
								Withdrawals:  withdrawals,
							})
						}

						// If we need to fetch BALs, wait for them to arrive.
						balMap := make(map[common.Hash]*bal.BlockAccessList)
						if toFetchBals {
							select {
							case <-timeout.C:
								f.dropPeer(peer)
								return
							case fetched := <-balsCh:
								if fetched != nil {
									balMap = fetched
								}
							}
						}

						f.FilterBodies(peer, bodyList, balMap, time.Now())
						// A peer may legally report that it doesn't have a BAL.
						// Release those completions so a later announcement can retry
						// from another peer instead of leaving them stuck indefinitely.
						for hash, balHash := range expectedBALs {
							if _, ok := balMap[balHash]; !ok {
								select {
								case f.done <- hash:
								case <-f.quit:
									return
								}
							}
						}

					case <-timeout.C:
						// The peer didn't respond in time. The request
						// was already rescheduled at this point, we were
						// waiting for a catchup. With an unresponsive
						// peer however, it's a protocol violation.
						f.dropPeer(peer)
					}
				}(peer, hashes)
			}
			// Schedule the next fetch if blocks are still pending
			f.rescheduleComplete(completeTimer)

		case filter := <-f.headerFilter:
			// Headers arrived from a remote peer. Extract those that were explicitly
			// requested by the fetcher, and return everything else so it's delivered
			// to other parts of the system.
			var task *headerFilterTask
			select {
			case task = <-filter:
			case <-f.quit:
				return
			}
			headerFilterInMeter.Mark(int64(len(task.headers)))

			// Split the batch of headers into unknown ones (to return to the caller),
			// known incomplete ones (requiring body retrievals) and completed blocks.
			unknown, incomplete, complete, lightHeaders := []*types.Header{}, []*blockAnnounce{}, []*types.Block{}, []*blockAnnounce{}
			for _, header := range task.headers {
				hash := header.Hash()

				// Filter fetcher-requested headers from other synchronisation algorithms
				if announce := f.fetching[hash]; announce != nil && announce.origin == task.peer && f.fetched[hash] == nil && f.completing[hash] == nil && f.queued[hash] == nil {
					// If the delivered header does not match the promised number, drop the announcer
					if header.Number.Uint64() != announce.number {
						log.Trace("Invalid block number fetched", "peer", announce.origin, "hash", header.Hash(), "announced", announce.number, "provided", header.Number)
						f.dropPeer(announce.origin)
						f.forgetHash(hash)
						continue
					}
					// Only keep if not imported by other means
					if f.getBlock(hash) == nil {
						announce.header = header
						announce.time = task.time

						// If the block is empty (header only), short circuit into the final import queue
						if header.TxHash == types.EmptyTxsHash && header.UncleHash == types.EmptyUncleHash {
							log.Trace("Block empty, skipping body retrieval", "peer", announce.origin, "number", header.Number, "hash", header.Hash())

							block := types.NewBlockWithHeader(header)
							if block.Header().EmptyWithdrawalsHash() {
								block = block.WithWithdrawals(make([]*types.Withdrawal, 0))
							}
							if block.Header().EmptyBlockAccessListHash() {
								block = block.WithAccessListUnsafe(new(bal.BlockAccessList))
							} else if block.Header().BlockAccessListHash != nil {
								log.Debug("Need to fetch block access list", "BlockAccessListHash", block.Header().BlockAccessListHash)
								incomplete = append(incomplete, announce)
								continue
							}
							block.ReceivedAt = task.time

							complete = append(complete, block)
							f.completing[hash] = announce
							continue
						}
						// Otherwise add to the list of blocks needing completion
						incomplete = append(incomplete, announce)
					} else {
						log.Trace("Block already imported, discarding header", "peer", announce.origin, "number", header.Number, "hash", header.Hash())
						f.forgetHash(hash)
					}
				} else {
					// BlockFetcher doesn't know about it, add to the return list
					unknown = append(unknown, header)
				}
			}
			headerFilterOutMeter.Mark(int64(len(unknown)))
			select {
			case filter <- &headerFilterTask{headers: unknown, time: task.time}:
			case <-f.quit:
				return
			}
			// Schedule the retrieved headers for body completion
			for _, announce := range incomplete {
				hash := announce.header.Hash()
				if _, ok := f.completing[hash]; ok {
					continue
				}
				f.fetched[hash] = append(f.fetched[hash], announce)
				if len(f.fetched) == 1 {
					f.rescheduleComplete(completeTimer)
				}
			}
			// Schedule the header for light fetcher import
			for _, announce := range lightHeaders {
				f.enqueue(announce.origin, announce.header, nil)
			}
			// Schedule the header-only blocks for import
			for _, block := range complete {
				if announce := f.completing[block.Hash()]; announce != nil {
					f.enqueue(announce.origin, nil, block)
				}
			}

		case filter := <-f.bodyFilter:
			// Block bodies arrived, extract any explicitly requested blocks, return the rest
			var task *bodyFilterTask
			select {
			case task = <-filter:
			case <-f.quit:
				return
			}
			bodyFilterInMeter.Mark(int64(len(task.bodies)))
			blocks := []*types.Block{}
			// Abort early if there's nothing explicitly requested
			if len(f.completing) > 0 {
				for i := 0; i < len(task.bodies); i++ {
					// Match up a body to any possible completion request
					var (
						matched         = false
						uncleHash       common.Hash // calculated lazily and reused
						txnHash         common.Hash // calculated lazily and reused
						withdrawalsHash common.Hash // calculated lazily and reused
						balHash         common.Hash
						accessList      *bal.BlockAccessList
					)
					for hash, announce := range f.completing {
						if f.queued[hash] != nil || announce.origin != task.peer {
							continue
						}
						if uncleHash == (common.Hash{}) {
							uncleHash = types.CalcUncleHash(task.bodies[i].Uncles)
						}
						if uncleHash != announce.header.UncleHash {
							continue
						}
						if txnHash == (common.Hash{}) {
							txnHash = types.DeriveSha(types.Transactions(task.bodies[i].Transactions), trie.NewStackTrie(nil))
						}
						if txnHash != announce.header.TxHash {
							continue
						}
						if task.bodies[i].Withdrawals == nil {
							if announce.header.WithdrawalsHash != nil {
								continue
							}
						} else {
							if announce.header.WithdrawalsHash == nil {
								continue
							}
							if withdrawalsHash == (common.Hash{}) {
								withdrawalsHash = types.DeriveSha(types.Withdrawals(task.bodies[i].Withdrawals), trie.NewStackTrie(nil))
							}
							if withdrawalsHash != *announce.header.WithdrawalsHash {
								continue
							}
						}

						// If the block has a non-empty access list hash, check if we have the corresponding access list
						if announce.header.BlockAccessListHash != nil {
							balHash = *announce.header.BlockAccessListHash
							if announce.header.EmptyBlockAccessListHash() {
								accessList = new(bal.BlockAccessList)
							} else {
								if bal, ok := task.balMap[balHash]; ok {
									accessList = bal
								} else {
									continue
								}
							}
						}

						// Mark the body matched, reassemble if still unknown
						matched = true
						if f.getBlock(hash) == nil {
							block := types.NewBlockWithHeader(announce.header).WithBody(task.bodies[i])
							if announce.header.BlockAccessListHash != nil {
								block = block.WithAccessListUnsafe(accessList)
							}
							block.ReceivedAt = task.time
							blocks = append(blocks, block)
						} else {
							f.forgetHash(hash)
						}
					}
					if matched {
						task.bodies = append(task.bodies[:i], task.bodies[i+1:]...)
						i--
						continue
					}
				}
			}
			bodyFilterOutMeter.Mark(int64(len(task.bodies)))
			select {
			case filter <- task:
			case <-f.quit:
				return
			}
			// Schedule the retrieved blocks for ordered import
			for _, block := range blocks {
				if announce := f.completing[block.Hash()]; announce != nil {
					f.enqueue(announce.origin, nil, block)
				}
			}
		}
	}
}

// rescheduleFetch resets the specified fetch timer to the next blockAnnounce timeout.
func (f *BlockFetcher) rescheduleFetch(fetch *time.Timer) {
	// Short circuit if no blocks are announced
	if len(f.announced) == 0 {
		return
	}
	// Otherwise find the earliest expiring announcement
	earliest := time.Now()
	for _, announces := range f.announced {
		if earliest.After(announces[0].time) {
			earliest = announces[0].time
		}
	}
	fetch.Reset(arriveTimeout - time.Since(earliest))
}

// rescheduleComplete resets the specified completion timer to the next fetch timeout.
func (f *BlockFetcher) rescheduleComplete(complete *time.Timer) {
	// Short circuit if no headers are fetched
	if len(f.fetched) == 0 {
		return
	}
	// Otherwise find the earliest expiring announcement
	earliest := time.Now()
	for _, announces := range f.fetched {
		if earliest.After(announces[0].time) {
			earliest = announces[0].time
		}
	}
	complete.Reset(gatherSlack - time.Since(earliest))
}

// enqueue schedules a new header or block import operation, if the component
// to be imported has not yet been seen.
func (f *BlockFetcher) enqueue(peer string, header *types.Header, block *types.Block) {
	var (
		hash   common.Hash
		number uint64
	)
	if header != nil {
		hash, number = header.Hash(), header.Number.Uint64()
	} else {
		hash, number = block.Hash(), block.NumberU64()
	}
	// Ensure the peer isn't DOSing us
	count := f.queues[peer] + 1
	if count > blockLimit {
		log.Debug("Discarded delivered header or block, exceeded allowance", "peer", peer, "number", number, "hash", hash, "limit", blockLimit)
		blockBroadcastDOSMeter.Mark(1)
		f.forgetHash(hash)
		return
	}
	// Discard any past or too distant blocks
	if dist := int64(number) - int64(f.chainHeight()); dist < -maxUncleDist {
		log.Debug("Discarded delivered header or block, too far away", "peer", peer, "number", number, "hash", hash, "distance", dist)
		blockBroadcastDropMeter.Mark(1)
		f.forgetHash(hash)
		return
	}
	// Discard any block that is below the current finalized height
	finalizedHeight := f.chainFinalizedHeight()
	if number <= finalizedHeight {
		log.Debug("Discarded delivered header or block, below or equal to finalized", "peer", peer, "number", number, "hash", hash, "finalized", finalizedHeight)
		blockBroadcastDropMeter.Mark(1)
		f.forgetHash(hash)
		return
	}
	// Schedule the block for future importing
	if _, ok := f.queued[hash]; !ok {
		op := &blockOrHeaderInject{origin: peer}
		if header != nil {
			op.header = header
		} else {
			op.block = block
		}
		f.queues[peer] = count
		f.queued[hash] = op
		f.queue.Push(op, -int64(number))
		if f.queueChangeHook != nil {
			f.queueChangeHook(hash, true)
		}
		log.Debug("Queued delivered header or block", "peer", peer, "number", number, "hash", hash, "queued", f.queue.Size())
	}
}

// importBlocks spawns a new goroutine to run a block insertion into the chain. If the
// block's number is at the same height as the current import phase, it updates
// the phase states accordingly.
func (f *BlockFetcher) importBlocks(op *blockOrHeaderInject) {
	if op.block == nil {
		f.forgetBlock(op.hash())
		return
	}
	peer := op.origin
	block := op.block
	hash := block.Hash()

	// Run the import on a new thread
	log.Debug("Importing propagated block", "peer", peer, "number", block.Number(), "hash", hash)
	go func() {
		defer func() {
			select {
			case f.done <- hash:
			case <-f.quit:
			}
		}()
		// Quickly validate the header and propagate the block if it passes
		switch err := f.verifyHeader(block.Header()); err {
		case nil:
			if dbftutil.IsExtraV3(block.Header().Extra) {
				if len(block.CommitWitness()) == 0 && f.fetcher.FetchCommitWitness != nil {
					if w, err := f.fetcher.FetchCommitWitness(peer, hash); err == nil && len(w) > 0 {
						block = block.WithCommitWitness(w)
					}
				}
				if f.verifyCommitWitness != nil {
					verifiedBlock, err := f.verifyCommitWitness(block)
					if err != nil {
						log.Error("Propagated block commit witness verification failed", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
						f.dropPeer(peer)
						return
					}
					block = verifiedBlock
				}
			}
			// All ok, quickly propagate to our peers
			blockBroadcastOutTimer.UpdateSince(block.ReceivedAt)
			go f.broadcastBlock(block, true)

		case consensus.ErrUnknownAncestor:
			// The header parent is unknown, we may need this to start syncing
			if err := f.informDownload(block); err != nil {
				log.Error("Received untrusted block", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
				f.dropPeer(peer)
			}
			return

		case consensus.ErrFutureBlock:
			log.Error("Received future block", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
			f.dropPeer(peer)
			return

		default:
			// Something went very wrong, drop the peer
			log.Error("Propagated block verification failed", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
			f.dropPeer(peer)
			return
		}
		// Run the actual import and log any issues
		if err := f.insertChain(block); err != nil {
			if blockInsertFailRecords.Cardinality() < blockInsertFailRecordslimit {
				blockInsertFailRecords.Add(block.Hash())
				blockInsertFailGauge.Update(int64(blockInsertFailRecords.Cardinality()))
			}
			log.Debug("Propagated block import failed", "peer", peer, "number", block.Number(), "hash", hash, "err", err)
			return
		}
		// If import succeeded, broadcast the block
		blockAnnounceOutTimer.UpdateSince(block.ReceivedAt)
		go f.broadcastBlock(block, false)

		// Invoke the testing hook if needed
		if f.importedHook != nil {
			f.importedHook(nil, block)
		}
	}()
}

// forgetHash removes all traces of a block announcement from the fetcher's
// internal state.
func (f *BlockFetcher) forgetHash(hash common.Hash) {
	// Remove all pending announces and decrement DOS counters
	if announceMap, ok := f.announced[hash]; ok {
		for _, announce := range announceMap {
			f.announces[announce.origin]--
			if f.announces[announce.origin] <= 0 {
				delete(f.announces, announce.origin)
			}
		}
		delete(f.announced, hash)
		if f.announceChangeHook != nil {
			f.announceChangeHook(hash, false)
		}
	}
	// Remove any pending fetches and decrement the DOS counters
	if announce := f.fetching[hash]; announce != nil {
		f.announces[announce.origin]--
		if f.announces[announce.origin] <= 0 {
			delete(f.announces, announce.origin)
		}
		delete(f.fetching, hash)
	}

	// Remove any pending completion requests and decrement the DOS counters
	for _, announce := range f.fetched[hash] {
		f.announces[announce.origin]--
		if f.announces[announce.origin] <= 0 {
			delete(f.announces, announce.origin)
		}
	}
	delete(f.fetched, hash)

	// Remove any pending completions and decrement the DOS counters
	if announce := f.completing[hash]; announce != nil {
		f.announces[announce.origin]--
		if f.announces[announce.origin] <= 0 {
			delete(f.announces, announce.origin)
		}
		delete(f.completing, hash)
	}
}

// forgetBlock removes all traces of a queued block from the fetcher's internal
// state.
func (f *BlockFetcher) forgetBlock(hash common.Hash) {
	if insert := f.queued[hash]; insert != nil {
		f.queues[insert.origin]--
		if f.queues[insert.origin] == 0 {
			delete(f.queues, insert.origin)
		}
		delete(f.queued, hash)
	}
}

func (f *BlockFetcher) fetchBals(peer string, hashes []common.Hash, cancel <-chan struct{}) ([]common.Hash, []*bal.BlockAccessList, error) {
	resCh := make(chan *eth.Response)

	req, err := f.fetcher.FetchBALs(peer, hashes, resCh)
	if err != nil {
		return nil, nil, err
	}
	defer req.Close()

	timeout := time.NewTimer(2 * fetchTimeout) // 2x leeway before dropping the peer
	defer timeout.Stop()

	select {
	case <-cancel:
		return nil, nil, errBALFetchCanceled

	case res := <-resCh:
		res.Done <- nil
		bals := *res.Res.(*eth.BlockAccessListResponse)
		balHashes := res.Meta.([]common.Hash) // {keccak256 hash per entry, zero hash if unavailable}
		// Decode
		balList := make([]*bal.BlockAccessList, 0, len(bals))
		for index := 0; index < len(bals); index++ {
			if bytes.Equal(bals[index], rlp.EmptyString) {
				balList = append(balList, nil)
				continue
			}
			accessList := new(bal.BlockAccessList)
			if err := rlp.DecodeBytes(bals[index], accessList); err != nil {
				return nil, nil, fmt.Errorf("%w: %v", errInvalidBAL, err)
			}
			balList = append(balList, accessList)
		}
		return balHashes, balList, nil
	case <-timeout.C:
		// The peer didn't respond in time.
		// It's possible that the peer has not upgraded yet, so no action is taken here.
	}
	return nil, nil, fmt.Errorf("failed to fetch BALs from peer: %s", peer)
}
