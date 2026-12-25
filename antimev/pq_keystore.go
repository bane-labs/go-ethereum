package antimev

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/pqtpke"
	"github.com/google/uuid"
	keystorev4 "github.com/wealdtech/go-eth2-wallet-encryptor-keystorev4"
)

// PQKeyStore stores a post-quantum ML-KEM-768 keypair in a dedicated EIP-2334
// encrypted file, independent of both the legacy BLS DKG keystore and any
// secp256k1 account address so it remains forward-compatible with future
// post-quantum account identity migrations.
type PQKeyStore struct {
	path     string
	password string

	masterSeed [pqtpke.MasterSeedSize]byte
	kemPK      *mlkem768.PublicKey
	kemSK      *mlkem768.PrivateKey
}

type pqKeyStoreAux struct {
	PQMasterSeed string `json:"pq_master_seed"`
}

// NewPQKeyStore creates a PQKeyStore bound to filepath.
func NewPQKeyStore(path string) *PQKeyStore {
	return &PQKeyStore{path: path}
}

// Init initializes a new PQKeyStore with a fresh cryptographically random
// 32-byte ML-KEM-768 master seed and derives its keypair.
func (ks *PQKeyStore) Init(password string) error {
	seed, err := pqtpke.GenerateMasterSeed()
	if err != nil {
		return err
	}
	ks.password = password
	ks.setMasterSeed(seed)
	return nil
}

// SetMasterSeed overrides the 32-byte ML-KEM-768 master seed (primarily for testing).
func (ks *PQKeyStore) SetMasterSeed(seed [pqtpke.MasterSeedSize]byte) {
	ks.setMasterSeed(seed)
}

func (ks *PQKeyStore) setMasterSeed(seed [pqtpke.MasterSeedSize]byte) {
	ks.masterSeed = seed
	ks.kemPK, ks.kemSK = pqtpke.DeriveKeypair(seed)
}

// UpdatePassword updates the encryption passphrase used by Persist.
func (ks *PQKeyStore) UpdatePassword(password string) {
	ks.password = password
}

// IsLoaded reports whether this PQKeyStore has an unlocked ML-KEM-768 keypair.
func (ks *PQKeyStore) IsLoaded() bool {
	return ks != nil && ks.kemPK != nil && ks.kemSK != nil
}

// Path returns the absolute path of the keystore file.
func (ks *PQKeyStore) Path() (string, error) {
	if ks == nil {
		return "", nil
	}
	return filepath.Abs(ks.path)
}

// RawPath returns the configured (unexpanded) keystore file path.
func (ks *PQKeyStore) RawPath() string {
	if ks == nil {
		return ""
	}
	return ks.path
}

// Copy returns a shallow-safe copy of PQKeyStore (ML-KEM keys are immutable).
func (ks *PQKeyStore) Copy() *PQKeyStore {
	if ks == nil {
		return nil
	}
	cp := *ks
	return &cp
}

// PQKemPubKey returns the canonical 1,184-byte ML-KEM-768 encapsulation key.
func (ks *PQKeyStore) PQKemPubKey() ([]byte, error) {
	if ks == nil || ks.kemPK == nil {
		return nil, ErrNoPubKey
	}
	packed := pqtpke.PackPublicKey(ks.kemPK)
	out := make([]byte, len(packed))
	copy(out, packed[:])
	return out, nil
}

// PQKemPubKeyHash returns keccak256(PQKemPubKey()), matching KeyManagementV2.pqKemKeyHashes.
func (ks *PQKeyStore) PQKemPubKeyHash() (common.Hash, error) {
	pk, err := ks.PQKemPubKey()
	if err != nil {
		return common.Hash{}, err
	}
	return crypto.Keccak256Hash(pk), nil
}

// PQDecryptShare computes this validator's 896-byte verifiable decryption share
// for a PQ VerifiableEnvelope using its local ML-KEM-768 private key.
func (ks *PQKeyStore) PQDecryptShare(nodeID int, committee *pqtpke.CommitteePublicKey, txCtx pqtpke.EnvelopeContext, env *pqtpke.VerifiableEnvelope) (*pqtpke.VerifiableDecryptionShare, error) {
	if ks == nil || ks.kemSK == nil {
		return nil, ErrNoPrvKey
	}
	return pqtpke.PartialDecryptVerifiable(ks.kemSK, nodeID, committee, txCtx, env)
}

// Load decrypts and loads the PQKeyStore from disk using password.
func (ks *PQKeyStore) Load(password string) error {
	encoded, err := readFileAtPath(filepath.Dir(ks.path), filepath.Base(ks.path))
	if err != nil {
		return err
	}
	keystoreFile := &keystoreRepresentation{}
	if err := json.Unmarshal(encoded, keystoreFile); err != nil {
		return err
	}
	decryptor := keystorev4.New()
	enc, err := decryptor.Decrypt(keystoreFile.Crypto, password)
	if err != nil {
		return ErrKeystoreDecryption
	}
	aux := &pqKeyStoreAux{}
	if err := json.Unmarshal(enc, aux); err != nil {
		return err
	}
	seedBytes, err := hex.DecodeString(aux.PQMasterSeed)
	if err != nil {
		return err
	}
	if len(seedBytes) != pqtpke.MasterSeedSize {
		return ErrLengthMismatch
	}
	var seed [pqtpke.MasterSeedSize]byte
	copy(seed[:], seedBytes)
	ks.password = password
	ks.setMasterSeed(seed)
	return nil
}

// Persist encrypts and atomically writes the PQKeyStore to disk in EIP-2334 format.
func (ks *PQKeyStore) Persist() error {
	if ks.kemSK == nil {
		return ErrNoPrvKey
	}
	aux := &pqKeyStoreAux{
		PQMasterSeed: hex.EncodeToString(ks.masterSeed[:]),
	}
	encryptor := keystorev4.New()
	id, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	encodedStore, err := json.MarshalIndent(aux, "", "\t")
	if err != nil {
		return err
	}
	cryptoFields, err := encryptor.Encrypt(encodedStore, ks.password)
	if err != nil {
		return ErrKeystoreEncryption
	}
	repr := &keystoreRepresentation{
		Crypto:  cryptoFields,
		ID:      id.String(),
		Version: encryptor.Version(),
		Name:    encryptor.Name(),
	}
	encodedData, err := json.MarshalIndent(repr, "", "\t")
	if err != nil {
		return err
	}
	dir := filepath.Dir(ks.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pq-keystore-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(encodedData); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, ks.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
