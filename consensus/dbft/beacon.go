package dbft

import (
	"github.com/ethereum/go-ethereum/antimev"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/event"
)

// Beacon is a CL API abstraction needed for proper dBFT work.
type Beacon interface {
	RefreshPendingPayload() error
	BlockBroadcaster() chan<- *types.Block
	SubscribeSyncingEvents(ch chan<- bool) event.Subscription
	SubscribeBlobEvents(ch chan<- []common.Hash) event.Subscription
	SubscribePQSidecarEvents(ch chan<- []common.Hash) event.Subscription
	HasBlobs(hashes []common.Hash) bool
	HasPQSidecars(hashes []common.Hash) bool
	GetPQSidecar(hash common.Hash) (*antimev.PQSidecarEntry, bool)
	RemovePQSidecars(hashes []common.Hash)
	PinPQSidecars(hashes []common.Hash)
}

type beaconCache interface {
	HasBlobs(hashes []common.Hash) bool
	HasPQSidecars(hashes []common.Hash) bool
	GetPQSidecar(hash common.Hash) (*antimev.PQSidecarEntry, bool)
	RemovePQSidecars(hashes []common.Hash)
	PinPQSidecars(hashes []common.Hash)
}
