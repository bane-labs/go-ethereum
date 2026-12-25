package pqtpke

import (
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

func setupCommittee(t *testing.T) ([]*mlkem768.PrivateKey, *CommitteePublicKey) {
	t.Helper()
	sks := make([]*mlkem768.PrivateKey, DefaultTotal)
	pubs := make([]NodePublicKey, DefaultTotal)
	for i := 0; i < DefaultTotal; i++ {
		var seed [MasterSeedSize]byte
		seed[0] = byte(i + 1)
		seed[1] = 0x42
		pk, sk := DeriveKeypair(seed)
		sks[i] = sk
		pubs[i] = NodePublicKey{ID: i + 1, KEMPK: PackPublicKey(pk)}
	}
	committee, err := NewCommitteePublicKey(DefaultThreshold, pubs)
	if err != nil {
		t.Fatalf("NewCommitteePublicKey: %v", err)
	}
	return sks, committee
}

func sampleContext() EnvelopeContext {
	return EnvelopeContext{
		Epoch:       3,
		GasLimit:    21000,
		InnerTxHash: [32]byte{0x10, 0x20, 0x30, 0x40},
		Sender:      [20]byte{0xde, 0xad, 0xbe, 0xef},
		TxNonce:     7,
	}
}

func TestShamirAll5Of7Subsets(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	shares, err := SplitShamir(secret, DefaultThreshold, DefaultTotal)
	if err != nil {
		t.Fatalf("SplitShamir: %v", err)
	}
	if _, err := CombineShamir(shares[:4], DefaultThreshold); err == nil {
		t.Fatal("expected error with only 4 shares")
	}
	count := 0
	for a := 0; a < 7; a++ {
		for b := a + 1; b < 7; b++ {
			for c := b + 1; c < 7; c++ {
				for d := c + 1; d < 7; d++ {
					for e := d + 1; e < 7; e++ {
						sub := []Share{shares[a], shares[b], shares[c], shares[d], shares[e]}
						got, err := CombineShamir(sub, DefaultThreshold)
						if err != nil {
							t.Fatalf("CombineShamir failed: %v", err)
						}
						if string(got) != string(secret) {
							t.Fatalf("mismatch: got %x, want %x", got, secret)
						}
						count++
					}
				}
			}
		}
	}
	if count != 21 {
		t.Fatalf("expected 21 subsets, got %d", count)
	}
}

func TestMPCitHVE_FullLifecycleAndAntiReplay(t *testing.T) {
	sks, committee := setupCommittee(t)
	txCtx := sampleContext()
	plaintext := []byte("Neo X PQ Anti-MEV transaction payload")

	bundle := committee.PackKEMBundle()
	if len(bundle) != DefaultTotal*KEMPublicKeySize {
		t.Fatalf("unexpected bundle size: %d", len(bundle))
	}
	rebuilt, err := CommitteePublicKeyFromKEMBundle(committee.Threshold, bundle)
	if err != nil {
		t.Fatalf("CommitteePublicKeyFromKEMBundle: %v", err)
	}
	if rebuilt.KEMCommitteeID() != committee.KEMCommitteeID() {
		t.Fatal("KEMCommitteeID mismatch")
	}

	env, nonce, ciphertext, err := EncryptVerifiable(rebuilt, txCtx, plaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}
	raw, err := env.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	decoded, err := UnmarshalVerifiableEnvelope(raw, rebuilt.Threshold, rebuilt.Total)
	if err != nil {
		t.Fatalf("UnmarshalVerifiableEnvelope: %v", err)
	}

	cache, err := VerifyEnvelopeProof(rebuilt, txCtx, decoded)
	if err != nil {
		t.Fatalf("VerifyEnvelopeProof: %v", err)
	}

	// Context replay must fail immediately.
	wrongCtx := txCtx
	wrongCtx.Sender[0] ^= 0xff
	if _, err := VerifyEnvelopeProof(rebuilt, wrongCtx, decoded); err == nil {
		t.Fatal("expected rejection on mismatched sender")
	}

	// Tampered KEMCT must fail early-abort verification.
	badCT := *decoded
	badCT.RepProofs = decoded.RepProofs
	badCT.RepProofs[0].UnopenedPackages = append([]VerifiableNodePackage(nil), decoded.RepProofs[0].UnopenedPackages...)
	badCT.RepProofs[0].UnopenedPackages[1].KEMCT[0] ^= 0xff
	if _, err := VerifyEnvelopeProof(rebuilt, txCtx, &badCT); err == nil {
		t.Fatal("expected rejection on tampered KEMCT")
	}

	// Forged share from node 2 + 5 honest shares.
	forged, err := PartialDecryptVerifiable(sks[1], 2, rebuilt, txCtx, decoded)
	if err != nil {
		t.Fatalf("PartialDecryptVerifiable: %v", err)
	}
	for j := range forged.Shares {
		forged.Shares[j][0] ^= 0xaa
	}

	shares := []VerifiableDecryptionShare{*forged}
	for _, idx := range []int{0, 2, 4, 5, 6} {
		ds, err := PartialDecryptVerifiable(sks[idx], idx+1, rebuilt, txCtx, decoded)
		if err != nil {
			t.Fatalf("PartialDecryptVerifiable node %d: %v", idx+1, err)
		}
		payload := ds.MarshalSharePayload()
		ds2, err := UnmarshalSharePayload(ds.NodeID, payload[:])
		if err != nil {
			t.Fatalf("UnmarshalSharePayload: %v", err)
		}
		shares = append(shares, *ds2)
	}

	recovered, rejected, err := AggregateDecryptWithCache(rebuilt, txCtx, decoded, cache, nonce, ciphertext, shares)
	if err != nil {
		t.Fatalf("AggregateDecryptWithCache: %v", err)
	}
	if len(rejected) != 1 || rejected[0] != 2 {
		t.Fatalf("expected node 2 rejected, got %v", rejected)
	}
	if string(recovered) != string(plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", recovered, plaintext)
	}

	// Tampered inline ciphertext must be rejected via CiphertextHash mismatch.
	badCipher := append([]byte(nil), ciphertext...)
	badCipher[0] ^= 0xff
	if _, _, err := AggregateDecryptWithCache(rebuilt, txCtx, decoded, cache, nonce, badCipher, shares); !errors.Is(err, ErrCiphertextHashMismatch) {
		t.Fatalf("expected ErrCiphertextHashMismatch, got %v", err)
	}
}

func TestMPCitHVE_SurvivesSingleRepGrinding(t *testing.T) {
	sks, committee := setupCommittee(t)
	txCtx := sampleContext()
	plaintext := []byte("grinding survival test")

	env, nonce, ciphertext, err := EncryptVerifiable(committee, txCtx, plaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}

	var shares []VerifiableDecryptionShare
	for _, idx := range []int{0, 2, 4, 5, 6} {
		ds, err := PartialDecryptVerifiable(sks[idx], idx+1, committee, txCtx, env)
		if err != nil {
			t.Fatalf("PartialDecryptVerifiable: %v", err)
		}
		ds.Shares[0][0] ^= 0x01
		shares = append(shares, *ds)
	}

	recovered, rejected, err := AggregateDecryptVerifiable(committee, txCtx, env, nonce, ciphertext, shares)
	if err != nil {
		t.Fatalf("AggregateDecryptVerifiable: %v", err)
	}
	if len(rejected) != 0 || string(recovered) != string(plaintext) {
		t.Fatalf("unexpected result: rejected=%v recovered=%q", rejected, recovered)
	}
}

func TestMPCitHVE_SingleAndFourCommittees(t *testing.T) {
	for _, n := range []int{1, 4} {
		threshold, err := ThresholdForSize(n)
		if err != nil {
			t.Fatalf("ThresholdForSize(%d): %v", n, err)
		}
		sks := make([]*mlkem768.PrivateKey, n)
		pubs := make([]NodePublicKey, n)
		for i := 0; i < n; i++ {
			var seed [MasterSeedSize]byte
			seed[0] = byte(100 + n*10 + i)
			pk, sk := DeriveKeypair(seed)
			sks[i] = sk
			pubs[i] = NodePublicKey{ID: i + 1, KEMPK: PackPublicKey(pk)}
		}
		committee, err := NewCommitteePublicKey(threshold, pubs)
		if err != nil {
			t.Fatalf("NewCommitteePublicKey(%d,%d): %v", threshold, n, err)
		}
		txCtx := sampleContext()
		plaintext := []byte("privnet committee test")
		env, nonce, ciphertext, err := EncryptVerifiable(committee, txCtx, plaintext)
		if err != nil {
			t.Fatalf("n=%d EncryptVerifiable: %v", n, err)
		}
		raw, err := env.MarshalBinary()
		if err != nil {
			t.Fatalf("n=%d MarshalBinary: %v", n, err)
		}
		decoded, err := UnmarshalVerifiableEnvelope(raw, threshold, n)
		if err != nil {
			t.Fatalf("n=%d UnmarshalVerifiableEnvelope: %v", n, err)
		}
		cache, err := VerifyEnvelopeProof(committee, txCtx, decoded)
		if err != nil {
			t.Fatalf("n=%d VerifyEnvelopeProof: %v", n, err)
		}
		shares := make([]VerifiableDecryptionShare, 0, threshold)
		for i := 0; i < threshold; i++ {
			ds, err := PartialDecryptVerifiable(sks[i], i+1, committee, txCtx, decoded)
			if err != nil {
				t.Fatalf("n=%d PartialDecryptVerifiable: %v", n, err)
			}
			shares = append(shares, *ds)
		}
		recovered, rejected, err := AggregateDecryptWithCache(committee, txCtx, decoded, cache, nonce, ciphertext, shares)
		if err != nil || len(rejected) != 0 || string(recovered) != string(plaintext) {
			t.Fatalf("n=%d AggregateDecryptWithCache failed: err=%v rejected=%v got=%q", n, err, rejected, recovered)
		}
	}
}

func TestMPCitHVE_RejectsCCAKEMCTReplay(t *testing.T) {
	sks, committee := setupCommittee(t)
	aliceCtx := sampleContext()
	alicePlaintext := []byte("Alice secret swap")

	aliceEnv, _, _, err := EncryptVerifiable(committee, aliceCtx, alicePlaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable(alice): %v", err)
	}
	aliceShare, err := PartialDecryptVerifiable(sks[0], 1, committee, aliceCtx, aliceEnv)
	if err != nil {
		t.Fatalf("PartialDecryptVerifiable(alice): %v", err)
	}

	// Eve creates her own envelope under a different sender context and grafts
	// Alice's rep-0 UnopenedPackages into Eve's rep-0 (simulating a CCA oracle attack).
	eveCtx := aliceCtx
	eveCtx.Sender[0] ^= 0x01
	eveEnv, _, _, err := EncryptVerifiable(committee, eveCtx, []byte("Eve decoy tx"))
	if err != nil {
		t.Fatalf("EncryptVerifiable(eve): %v", err)
	}
	grafted := *eveEnv
	grafted.RepProofs = eveEnv.RepProofs
	grafted.RepProofs[0].HiddenParty = aliceEnv.RepProofs[0].HiddenParty
	grafted.RepProofs[0].UnopenedPackages = append([]VerifiableNodePackage(nil), aliceEnv.RepProofs[0].UnopenedPackages...)

	// Even if Eve somehow passed verification on rep 0, PartialDecryptVerifiable must
	// derive an independent context-bound mask and suppress the mismatched share via
	// the local Commit pre-check (zeroing rep 0 without aborting honest reps 1..27).
	eveShare, err := PartialDecryptVerifiable(sks[0], 1, committee, eveCtx, &grafted)
	if err != nil {
		t.Fatalf("PartialDecryptVerifiable(grafted): %v", err)
	}
	var zero [AESKeySize]byte
	if eveShare.Shares[0] != zero {
		t.Fatalf("expected zeroed share on CCA grafted rep 0, got %x", eveShare.Shares[0])
	}
	if eveShare.Shares[0] == aliceShare.Shares[0] {
		t.Fatal("CCA oracle leak: Eve received Alice's hidden share")
	}
	// Honest rep 1 must still decrypt normally and match its commitment.
	rep1 := &grafted.RepProofs[1]
	wantCom := computeMPCShareCommit(grafted.CommitteeID, eveCtx, grafted.CiphertextHash, 1, int(rep1.HiddenParty), 1, eveShare.Shares[1][:])
	if wantCom != rep1.UnopenedPackages[0].Commit {
		t.Fatal("expected honest rep 1 to remain intact")
	}
}

func TestRain8FieldAndCipher(t *testing.T) {
	// 1. Prove P(x) = x^256 + x^10 + x^5 + x^2 + 1 is irreducible over F_2:
	//    Since 256 = 2^8, P is irreducible iff x^{2^256} == x (mod P) and
	//    x^{2^128} != x (mod P) and gcd(x^{2^128} + x, P) == 1.
	x := gf256Elem{2, 0, 0, 0}
	cur := x
	var xPow128 gf256Elem
	for i := 1; i <= 256; i++ {
		cur = gf256Mul(cur, cur)
		if i == 128 {
			xPow128 = cur
		}
	}
	if cur != x {
		t.Fatalf("x^(2^256) != x mod P: got %x", cur)
	}
	diff128 := gf256Add(xPow128, x)
	if gf256IsZero(diff128) {
		t.Fatal("x^(2^128) == x mod P: polynomial is reducible")
	}
	// If diff128 has a multiplicative inverse mod P, then gcd(diff128, P) == 1.
	if gf256Mul(diff128, gf256Inv(diff128)) != gf256One {
		t.Fatal("gcd(x^(2^128)+x, P) != 1: polynomial is reducible")
	}

	// 2. Field axioms and inversion on random elements.
	if !gf256IsZero(gf256Inv(gf256Elem{})) {
		t.Fatal("expected 0^-1 == 0")
	}
	for i := 0; i < 16; i++ {
		var ab, bb, cb [32]byte
		_, _ = io.ReadFull(rand.Reader, ab[:])
		_, _ = io.ReadFull(rand.Reader, bb[:])
		_, _ = io.ReadFull(rand.Reader, cb[:])
		a, b, c := gf256FromBytes(ab), gf256FromBytes(bb), gf256FromBytes(cb)
		if gf256Mul(a, b) != gf256Mul(b, a) {
			t.Fatal("multiplication not commutative")
		}
		if gf256Mul(a, gf256Add(b, c)) != gf256Add(gf256Mul(a, b), gf256Mul(a, c)) {
			t.Fatal("multiplication not distributive")
		}
		if !gf256IsZero(a) && gf256Mul(a, gf256Inv(a)) != gf256One {
			t.Fatalf("a * a^-1 != 1 for %x", a)
		}
	}

	// 3. Matrix linearity and full rank.
	var ub, vb [32]byte
	_, _ = io.ReadFull(rand.Reader, ub[:])
	_, _ = io.ReadFull(rand.Reader, vb[:])
	u, v := gf256FromBytes(ub), gf256FromBytes(vb)
	for r := 0; r < rainRounds-1; r++ {
		if !rainMatrixFullRank(&rainMatrices[r]) {
			t.Fatalf("rainMatrices[%d] is not full rank", r)
		}
		lhs := rainMatVec(&rainMatrices[r], gf256Add(u, v))
		rhs := gf256Add(rainMatVec(&rainMatrices[r], u), rainMatVec(&rainMatrices[r], v))
		if lhs != rhs {
			t.Fatalf("rainMatrices[%d] is not F_2-linear", r)
		}
	}

	// 4. Rain-8 witness consistency and sensitivity.
	var key [32]byte
	_, _ = io.ReadFull(rand.Reader, key[:])
	ctx := sampleContext()
	commID := [32]byte{0x42}
	xs, zs, tag1, ok := rainEvalWitness(key, commID, ctx)
	if !ok {
		t.Fatal("rainEvalWitness unexpectedly hit zero")
	}
	for r := 0; r < rainRounds; r++ {
		if gf256Mul(xs[r], zs[r]) != gf256One {
			t.Fatalf("round %d: x_r * z_r != 1", r)
		}
	}
	tag2, ok := rainEvalTag(key, commID, ctx)
	if !ok || tag1 != tag2 {
		t.Fatal("rainEvalTag not deterministic")
	}
	keyFlip := key
	keyFlip[0] ^= 0x01
	tagFlip, ok := rainEvalTag(keyFlip, commID, ctx)
	if !ok || tagFlip == tag1 {
		t.Fatal("rainEvalTag did not change on 1-bit key flip")
	}
	ctxFlip := ctx
	ctxFlip.TxNonce++
	tagCtxFlip, ok := rainEvalTag(key, commID, ctxFlip)
	if !ok || tagCtxFlip == tag1 {
		t.Fatal("rainEvalTag did not change on context flip")
	}
}

func TestMPCitHVE_Rain8RejectsTamperedProofFields(t *testing.T) {
	_, committee := setupCommittee(t)
	txCtx := sampleContext()
	env, _, _, err := EncryptVerifiable(committee, txCtx, []byte("rain8 tamper test"))
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(e *VerifiableEnvelope)
	}{
		{"KeyTag", func(e *VerifiableEnvelope) { e.KeyTag[0] ^= 0x01 }},
		{"DeltaZ", func(e *VerifiableEnvelope) { e.RepProofs[0].DeltaZ[0][0] ^= 0x01 }},
		{"DeltaC", func(e *VerifiableEnvelope) { e.RepProofs[0].DeltaC[0] ^= 0x01 }},
		{"Alpha", func(e *VerifiableEnvelope) { e.RepProofs[0].Alpha[0][0] ^= 0x01 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := *env
			cp.RepProofs = env.RepProofs
			tc.mutate(&cp)
			if _, err := VerifyEnvelopeProof(committee, txCtx, &cp); err == nil {
				t.Fatalf("expected VerifyEnvelopeProof to reject tampered %s", tc.name)
			}
		})
	}
}

func TestMPCitHVE_SchrodingerEnvelopeConsistentAcrossAllSubsets(t *testing.T) {
	sks, committee := setupCommittee(t)
	txCtx := sampleContext()
	plaintext := []byte("deterministic consensus decryption across all 5-of-7 subsets")

	env, nonce, ciphertext, err := EncryptVerifiable(committee, txCtx, plaintext)
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}
	cache, err := VerifyEnvelopeProof(committee, txCtx, env)
	if err != nil {
		t.Fatalf("VerifyEnvelopeProof: %v", err)
	}

	// Collect all 7 honest validator shares.
	allShares := make([]VerifiableDecryptionShare, DefaultTotal)
	for i := 0; i < DefaultTotal; i++ {
		ds, err := PartialDecryptVerifiable(sks[i], i+1, committee, txCtx, env)
		if err != nil {
			t.Fatalf("PartialDecryptVerifiable node %d: %v", i+1, err)
		}
		allShares[i] = *ds
	}

	// Simulate a single-rep grinded Schrödinger's Envelope on rep 0:
	// Give nodes 1..7 shares of a degree-6 polynomial (inconsistent across 5-of-7 subsets)
	// with matching Commitments so every share passes Commit verification on rep 0,
	// while reps 1..27 remain honest.
	schrodinger := *env
	schrodinger.RepProofs = env.RepProofs
	schrodinger.RepProofs[0].UnopenedPackages = append([]VerifiableNodePackage(nil), env.RepProofs[0].UnopenedPackages...)
	for i := 0; i < DefaultTotal; i++ {
		if i >= 4 {
			// Perturb nodes 5..7 on rep 0 so different 5-of-7 subsets interpolate different keys.
			allShares[i].Shares[0][0] ^= byte(0x50 + i)
		} else {
			// Also perturb nodes 1..4 on rep 0 to a different fake secret (fails Rain-8 KeyTag).
			allShares[i].Shares[0][1] ^= 0x77
		}
		schrodinger.RepProofs[0].UnopenedPackages[i].Commit = computeMPCShareCommit(
			schrodinger.CommitteeID,
			txCtx,
			schrodinger.CiphertextHash,
			0,
			int(schrodinger.RepProofs[0].HiddenParty),
			i+1,
			allShares[i].Shares[0][:],
		)
	}

	// Every single one of the C(7,5) = 21 5-of-7 subsets must skip forged rep 0
	// via Rain-8 KeyTag verification and deterministically recover plaintext via rep 1.
	subsets := 0
	for a := 0; a < 7; a++ {
		for b := a + 1; b < 7; b++ {
			for c := b + 1; c < 7; c++ {
				for d := c + 1; d < 7; d++ {
					for e := d + 1; e < 7; e++ {
						sub := []VerifiableDecryptionShare{allShares[a], allShares[b], allShares[c], allShares[d], allShares[e]}
						recovered, rejected, err := AggregateDecryptWithCache(committee, txCtx, &schrodinger, cache, nonce, ciphertext, sub)
						if err != nil {
							t.Fatalf("subset {%d,%d,%d,%d,%d} failed: %v", a+1, b+1, c+1, d+1, e+1, err)
						}
						if len(rejected) != 0 || string(recovered) != string(plaintext) {
							t.Fatalf("subset {%d,%d,%d,%d,%d} mismatch: rejected=%v got=%q", a+1, b+1, c+1, d+1, e+1, rejected, recovered)
						}
						subsets++
					}
				}
			}
		}
	}
	if subsets != 21 {
		t.Fatalf("expected 21 subsets, got %d", subsets)
	}

	// Also verify 6-of-7 and 7-of-7 subsets (triggers Shamir polynomial consistency pruning).
	recovered, rejected, err := AggregateDecryptWithCache(committee, txCtx, &schrodinger, cache, nonce, ciphertext, allShares)
	if err != nil || len(rejected) != 0 || string(recovered) != string(plaintext) {
		t.Fatalf("7-of-7 decryption failed: err=%v rejected=%v got=%q", err, rejected, recovered)
	}
}

func TestMPCitHVE_GarbageCiphertextDeterministicFallback(t *testing.T) {
	sks, committee := setupCommittee(t)
	txCtx := sampleContext()

	env, nonce, ciphertext, err := EncryptVerifiable(committee, txCtx, []byte("original payload"))
	if err != nil {
		t.Fatalf("EncryptVerifiable: %v", err)
	}
	cache, err := VerifyEnvelopeProof(committee, txCtx, env)
	if err != nil {
		t.Fatalf("VerifyEnvelopeProof: %v", err)
	}

	// Replace ciphertext with garbage and update CiphertextHash + commitments as a malicious
	// sender who encrypts junk ciphertext under a valid Rain-8 KeyTag.
	badCipher := append([]byte(nil), ciphertext...)
	badCipher[len(badCipher)-1] ^= 0xff
	allShares := make([]VerifiableDecryptionShare, DefaultTotal)
	for i := 0; i < DefaultTotal; i++ {
		ds, err := PartialDecryptVerifiable(sks[i], i+1, committee, txCtx, env)
		if err != nil {
			t.Fatalf("PartialDecryptVerifiable node %d: %v", i+1, err)
		}
		allShares[i] = *ds
	}
	junkEnv := *env
	junkEnv.CiphertextHash = ComputeCiphertextHash(nonce, badCipher)
	junkEnv.RepProofs = env.RepProofs
	for j := 0; j < MPCRepetitions; j++ {
		junkEnv.RepProofs[j].UnopenedPackages = append([]VerifiableNodePackage(nil), env.RepProofs[j].UnopenedPackages...)
		for i := 0; i < DefaultTotal; i++ {
			junkEnv.RepProofs[j].UnopenedPackages[i].Commit = computeMPCShareCommit(
				junkEnv.CommitteeID, txCtx, junkEnv.CiphertextHash, j, int(junkEnv.RepProofs[j].HiddenParty), i+1, allShares[i].Shares[j][:],
			)
		}
	}

	for _, subIdx := range [][]int{{0, 1, 2, 3, 4}, {2, 3, 4, 5, 6}, {0, 2, 4, 5, 6}} {
		sub := make([]VerifiableDecryptionShare, len(subIdx))
		for k, idx := range subIdx {
			sub[k] = allShares[idx]
		}
		if _, _, err := AggregateDecryptWithCache(committee, txCtx, &junkEnv, cache, nonce, badCipher, sub); !errors.Is(err, ErrCiphertextAuthFailed) {
			t.Fatalf("subset %v expected ErrCiphertextAuthFailed, got %v", subIdx, err)
		}
	}
}
