# Changelog

This document outlines major changes between releases.

## 0.7.1 "Vibration" (31 Dec 2026)

This version updates the base Geth to v1.17.12, introduces post-quantum
Anti-MEV (`NeoXPQAMEV`) with `ExtraV3` headers and `BEACON/4`, removes legacy
pre-extension `PrepareRequest` support, and delivers extensive consensus layer
and Anti-MEV hardening.

Follow the instructions below to upgrade your node from v0.7.0 to v0.7.1:

1. Download new binary file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. For consensus nodes only (execute in a safe environment): generate the
   standalone post-quantum ML-KEM-768 anti-MEV keystore (stored by default at
   `<DATADIR>/pq-antimev-keystore`, independent of the legacy BLS keystore):
   ```
   ./geth --datadir ./node-datadir antimev pq-init
   ```
   You will be prompted for a password (or pass `--antimev.pqpassword` for
   non-interactive use, and optionally `--antimev.pqkeystore` for a custom
   path). Back up the keystore file and remember the password. You can inspect
   the generated ML-KEM-768 public key and hash anytime via:
   ```
   ./geth --datadir ./node-datadir antimev pq-status
   ```
5. For consensus nodes only: adjust your node's runner script to unlock the
   post-quantum anti-MEV keystore using `--antimev.pqpassword ./pq-password.txt`
   (and `--antimev.pqkeystore <path>` if stored outside the default path):
   * Keep the legacy BLS `antimev-keystore` and `--antimev.password` flag until
     after `NeoXPQAMEV` activates; the node needs both during the transition
     period.
   * Once `NeoXPQAMEVBlock` is scheduled and `KeyManagement` is upgraded to
     `KeyManagementV2`, the node will automatically submit `registerPQKemKey`
     on-chain using its validator signer account (ensure the validator account
     is funded with GAS).
   * After `NeoXPQAMEV` activates, the legacy BLS `antimev-keystore`,
     `--antimev.password`, and `--dkg.*` flags are no longer required.
6. Start the node.

New features:
 * Add post-quantum Anti-MEV (`NeoXPQAMEV`) powered by ML-KEM-768 MPCitH-VE,
   including V2 encrypted envelopes, standalone `PQKeyStore`, `PQSidecarPool`,
   `KeyManagementV2` / `GovReward` contract support, and `BEACON/4` sidecar
   propagation (#710, #714, #715, #719, #721, #723)
 * Add deterministic `ExtraV3` block headers (`LastCommit` and off-header
   commit witness persistence/sync) to eliminate ECDSA-induced reorgs after
   `NeoXPQAMEV` (#710, #715, #719)
 * Allow `CommitteeMultiSig` to replace a `standByValidator` 1-to-1 (#710)
 * Add dBFT protocol status and node info reporting (#691)

Behaviour changes:
 * Base Geth source code is updated to v1.17.12 (#681, #702)
 * Remove `NeoXPrepareRequestExtensionBlock`, `BEACON/2`, and legacy
   pre-extension `PrepareRequest` support, and add `BEACON/4` (#698)
 * Enforce strictly increasing block timestamps from Amsterdam (#703)
 * Bound future timestamps in proposals and header verification (#708)

Improvements:
 * Verify pending chains before promoting `trustedHead` and enforce monotonic
   Extra versions in beacon light sync (#704, #710, #715)
 * Harden dBFT payload bounds, recovery messages, `Start`/`Close` lifecycle,
   and BLS DKG state machine (#714)
 * Write anti-MEV keystores atomically and prevent accidental overwrite on
   `antimev init` (#715)
 * Guard `GovReward` fallback calldata length and patch PrivNet UUPS
   implementation bytecode (#715)

Bugs fixed:
 * Fix a panic in eth handler unit tests (#692)
 * Fix nil pointer panic in txpool transaction filtering (#696)
 * Fix bugs, potential panics, data races, and deadlocks across dBFT, DKG,
   beacon fetcher, miner, and synchronizer (#700, #704, #714)
 * Fix TPKE ciphertext commitment verification, blob tx preservation, and
   final tx index tracking in `processPreBlockCb` (#704)
 * Fix consensus deadlock on `PutBlock` failure, validator difficulty
   assignment in `Prepare`, and decrypted tx `BaseFee` validation (#714)
 * Retry sealing when local clock lags head timestamp and wait for deferred
   block writes before forkchoice reorg checks in beacon miner (#719)
 * Fix `BeaconExtend` marking covered pending chains as connected and
   propagate completion callback errors (#720)

## 0.7.0 "Undulation" (25 Nov 2026)

This version introduces the support for Geth v1.17.10, and the dBFT
migration to extend the `PrepareRequest` payload.

Follow the instructions below to upgrade your node from v0.6.2 to v0.7.0:

1. Download new binary file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. Execute offline PebbleDB migration with the following command:
   ```
   ./geth db pebble-upgrade --datadir ./node-datadir
   ```
5. Don't remove DB; reinitialize DB using new binary and
   new genesis configuration file with the following command:
   ```
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
6. Start the node.

Behaviour changes:
 * Base Geth source code is updated to v1.17.10 (#651, #667)
 * Extend dBFT PrepareRequest to broadcast the full bytes of transactions (#655)
 * Remove BEACON/1 and add BEACON/3 protocol for blob bundle message (#664)
 * Deploy the same system contracts as Ethereum (#666)
 * Enable `NeoXPrepareRequestExtensionBlock` at height `11388000` on TestNet (#686)
 * Enable `NeoXPrepareRequestExtensionBlock` at height `8530000` on MainNet (#690)

Improvements:
 * Simplify the interface integration of dBFT library (#665)
 * Add Ethereum system contract allocation for PrivNets (#668)
 * Optimize local blob search to reduce network fetch (#675)
 * Extend EVM execution blacklist to code delegation (#678)
 * Remove unused V0 sidecar from blob persistence (#685) 

Bugs fixed:
 * Fix failed block fetcher UTs (#654)
 * Fix an incorrect DB close that caused "missing trie node" after initialization (#657)
 * Fix compilation errors of the keeper cmd (#660)
 * Fix the EL/CL shutdown order and enforce keystore round number check (#673)
 * Fix misleading block beacon root value (#675)
 * Fix incorrect requests hash enforcements (#683)

## 0.6.2 "Transduction" (28 July 2026)

This patch-release introduces several improvements for v0.6.1, and brings
the new GovPaymaster system contract for better ERC-4337 UX. It's highly
recommended to upgrade from v0.6.1, especially on MainNet.

Follow the instructions below to upgrade your node from v0.6.1 to v0.6.2:

1. Download new binary file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. Start the node.

New features:
 * Add GovPaymaster system contract and related policy (#646)

Behaviour changes:
 * Prevent the reward sending to validator with EIP-7702 delegation (#644)
 * Extend the Policy blacklist to EVM execution (#648)

Improvements:
 * Improve the hardfork listing in node log (#640)
 * Detach the dBFT extensible payload verifier from dBFT engine (#469)
 * Support optional rewind in genesis initialization (#641)
 * Add necessary network configurations to Hardhat (#644, #650)

## 0.6.1 "Sedimentation" (24 June 2026)

This patch-release introduces several improvements and fixes for v0.6.0, and
schedules the `Osaka` upgrade for MainNet. It's highly recommended to upgrade
from v0.6.0, especially if you are running a CN or relying on the metric service.

Follow the instructions below to upgrade your node from v0.6.0 to v0.6.1:

1. Download new binary and new genesis configuration file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. For MainNet nodes only: don't remove DB; reinitialize DB using new binary and
   new genesis configuration file with the following command:
   ```
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
5. Start the node.

Behaviour changes:
 * `Osaka` fork is enabled at timestamp `1782700000` on MainNet (#634)

Improvements:
 * Improve the beacon synchronizer status checking and apply choice pruning (#629)
 * Migrate and improve the CI (#635)

Bugs fixed:
 * Fix possible status inconsistency in beacon synchronization (#629)
 * Remove the irregular metric counter of dBFT static pool (#632)

## 0.6.0 "Rarefaction" (10 June 2026)

This version introduces the support for Ethereum Osaka upgrade and Geth v1.16.9.
Since this repository starts from and still is an Execution Layer (EL), this
upgrade is a part of Fusaka, with EIP-4844 implemented and upgraded.

This version is fully compatible with Neo X v0.5.3 and does not require node
resynchronization, but there's a protocol migration of the P2P network. The
support for old protocols will be removed in future versions, So please perform
this upgrade as soon as possible.

Follow the instructions below to upgrade your node from v0.5.3 to v0.6.0:

1. Download new binary and new genesis configuration file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. For TestNet nodes only: don't remove DB; reinitialize DB using new binary and
   new genesis configuration file with the following command:
   ```
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
5. Start the node.

Behaviour changes:
 * new BEACON/2 protocol for better transaction, block and blob syncing (#595, #598, #615)
 * `Osaka` fork is enabled at timestamp `1781500000` on TestNet (#626)

Improvements:
 * base Geth source code is updated to v1.16.9 (#582)
 * upgrade the EL downloader to post-merge backfilling (#593, #601, #610, #612)
 * implement light verification for CL beacon trust extension (#593, #622, #624)
 * revert unused compatibility code (#596)
 * improve the initial fetch height in sidecar fetcher (#598)
 * refactor the check of synchronization status of the node (#606, #608, #614, #617)

Bugs fixed:
 * remove redundant artifact uploads from build workflow (#592)
 * fix unexpected missing transaction CVs caused by replacement (#595)
 * enforce hashDB for PrivNet state storage (#599)
 * correctly enable blob synchronization as configured (#603)
 * fix the RPC error return of under-policy-priced transactions (#619)
 * fix missing dBFT error returns and seal hash computation (#620) 
 * fix argument mismatch between CL miner and EL engine APIs (#625)

## 0.5.3 "Quenchation" (16 Mar 2026)

This patch-release introduces several improvements and bug fixes for v0.5.2.
It's highly recommended to upgrade from v0.5.2, especially on MainNet.

Follow the instructions below to upgrade your node from v0.5.2 to v0.5.3:

1. Download new binary file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. Start the node.

Improvements:
 * refresh sealing proposal when CV happens (#577)
 * update the error message of etherbase missing (#580)
 * reduce the log level of missing blob tx (#586)

Bugs fixed:
 * exclude tx blob sidecar in `OnTransaction` callback (#581)
 * fix blob error handling for block committed by dBFT (#584)

## 0.5.2 "Polarization" (4 Mar 2026)

This patch-release introduces several improvements to complete Neo X as a
v1.15 Geth implementation. Without creating a new consensus client program or
performing a "The Merge"-like consensus algorithm change, our nodes now switch
to the CL-EL model and support post-merge behaviors. A configurable blob file
system for EIP-4844 data persistence is also added, with BSC-like JSON APIs for
related queries.

This version doesn't introduce any hard fork in the genesis file or DB change
which may require reinitialization or resynchronization, but there's a protocol
migration of the P2P network. As a result, nodes before v0.5.2 will no longer
receive EL block broadcasts for synchronization. So please perform this upgrade
as soon as possible.

Follow the instructions below to upgrade your node from v0.5.1 to v0.5.2:

1. Download new binary file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. If you are running a miner node, rename the `--miner.etherbase` flag in your
   start script/command to `--miner.pending.feeRecipient`.
5. Start the node.

New features:
* support EL-level blob data storage and JSON APIs for EIP-4844 (#526)

Behaviour changes:
 * add a minimized CL implementation and switch to post-merge mining
   (#538, #546, #551, #564)
 * create a beacon protocol and move the block broadcast message to the CL
   (#542, #547, #549, #560)
 * remove EL reorg judgement and other deprecated pre-merge behaviors (#543)

Improvements:
 * improve snap synchronization for short chains (#535, #536)

Bugs fixed:
 * fix possible panics in gas price query caused by uninitiated variables (#534)
 * fix DKG synchronization failure caused by blocks before #491 (#556)
 * fix DKG synchronization failure caused by missing group initialization (#557)

## 0.5.1 "Ornamentation" (7 Nov 2025)

This patch-release supports an event subscription from dBFT and improves the
PreBlock construction about Envelope transaction handling. Since the `Cancun`
and `Prague` upgrades work on TestNet quite well, this version also schedules
the same upgrades for MainNet.

This version is fully compatible with v0.5.0 and does not require node
resynchronization. For TestNet nodes no configuration changes are required on
upgrade (comparing to v0.5.0). For MainNet nodes the DB reinitialization is
required with the updated genesis configuration since `Cancun` and `Prague`
forks are enabled. Follow the instructions below to upgrade your node from
v0.5.0 to v0.5.1:

1. Download new binary and new genesis configuration file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. For MainNet nodes only: don't remove DB; reinitialize DB using new binary and
   new genesis configuration file with the following command:
   ```
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
5. Start the node.

New features:
 * support a real-time event subscription about Envelopes (#528, #530)

Behaviour changes:
 * `Cancun` fork is enabled at timestamp `1763000000` on MainNet (#531)
 * `Prague` fork is enabled at timestamp `1763000000` on MainNet (#531)

Improvements:
 * refactor PreBlock handling to avoid unexpected Envelope revert (#528)
 * update system contract documentation about Message Bridge (#529)

## 0.5.0 "Neutralization‌" (23 Oct 2025)

This version introduces the support for two Ethereum major upgrades: Cancun and
Prague. Since this repository starts from and still is an Execution Layer (EL),
this upgrade is only a part of Dencun and Pectra. As a result, the proposal of
EIP-4844 (Shard Blob Transactions) are not fully implemented. Currently, blob
data is only very short-lived in the network, and doesn't have any API to get
properly accessed.

Follow the instructions below to upgrade your node from v0.4.2 to v0.5.0:

1. Download new binary and new genesis configuration file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. For TestNet nodes only: reinitialize DB using new binary and
   new genesis configuration file with the following command:
   ```
   ## If you are running a full node, don't remove DB.
   ./geth init --state.scheme hash --datadir ./node-datadir ./config/genesis.json

   ## If you are running a snap node, you can reserve the DB by reiniting with 
   ## "--state.scheme hash". Or, remove existing DB and init a new one with 
   ## "--state.scheme path" as default.
   ./geth removedb --datadir ./node-datadir
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
5. Start the node with `--state.scheme` set to `hash` or `path` (default)
   correspondingly.

Behaviour changes:
 * `Cancun` fork is enabled at timestamp `1761600000` on TestNet (#522)
 * `Prague` fork is enabled at timestamp `1761600000` on TestNet (#522)

Improvements:
 * base Geth source code is updated to v1.14.13 (#487)
 * base Geth source code is updated to v1.15.11 (#499)
 * reschedule `NeoXAMEV` and `NeoXEthSig` forks for PrivNet setups (#510)
 * update hardware requirement documentation (#514)
 * remove proxy checks from system contracts and upgrade hardhat (#519)

## 0.4.2 "Mutualization" (2 Sep 2025)

A couple of ZK-based DKG rounds passed on TestNet, hence it may be safely
enabled on MainNet. This version reschedules NeoXDKG, NeoXAMEV and NeoXEthSig
forks to enable them earlier than planned initially. This version also adds an
availability check for DKG-related files on node bootstrap.

This version is fully compatible with v0.4.1 and does not require node
resynchronization. For TestNet nodes no configuration changes are required on
upgrade (comparing to v0.4.1). For MainNet nodes the DB reinitialization is
required with the updated genesis configuration since `NeoXEthSig`, `NeoXDKG`
and `NeoXAMEV` forks are rescheduled. Follow the instructions below to upgrade
your node from v0.4.1 to v0.4.2:

1. Download new binary and new genesis configuration file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. For MainNet nodes only: don't remove DB; reinitialize DB using new binary and
   new genesis configuration file with the following command:
   ```
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
5. Start the node.

Behaviour changes:
 * `NeoXDKG`, `NeoXAMEV` and `NeoXEthSig` forks of MainNet are rescheduled to 3623040,
   3749760 and 3749760 blocks correspondingly (#512, #516)
 * reschedule `NeoXDKG` fork for PrivNet setups (#502)

Improvements:
 * check DKG-related files are available on node startup (#503)
 * remove compatibility code from system contracts (#506)
 * update ZK-PrivNet documentation (#511)

## 0.4.1 "Liberalization" (19 Aug 2025)

This patch-release supports recovery from out-of-date or lost anti-MEV keystore
and introduces an enhanced version of ZK-based DKG process. The results of MPC
ceremony for ZK-DKG setup conducted by NGD, NSPCC, AxLabs and Lazynode are
published to the https://github.com/bane-labs/mpc repository and integrated to
the verifier system contracts. This release schedules `NeoXEthSig`, `NeoXDKG`
and `NeoXAMEV` forks for MainNet with ZK-based DKG version.

This version is fully compatible with v0.4.0 and does not require node
resynchronization. For TestNet nodes no configuration changes are required on
upgrade (comparing to v0.4.0). For MainNet nodes the DB reinitialization is
required with the updated genesis configuration since `NeoXEthSig`, `NeoXDKG`
and `NeoXAMEV` forks are enabled. Follow the instructions below to upgrade your
node from v0.4.0 to v0.4.1:

1. Download new binary and new genesis configuration file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. For MainNet nodes only: don't remove DB; reinitialize DB using new binary and
   new genesis configuration file with the following command:
   ```
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
5. For consensus nodes only: prepare for participation in ZK-based DKG process
   following the steps below:
      1. Download 3 pairs of R1CS files and proving key files from the
         [Neo X MPC ceremony page](https://github.com/bane-labs/mpc?tab=readme-ov-file#seal-result)
         using [NeoFS CLI](https://github.com/nspcc-dev/neofs-node/releases/tag/v0.48.3):
         ```
         mkdir ./r1cs
         ./neofs-cli-linux-amd64 object get --cid 411d8vuzogogMxXJqTQcu61btgQ6rL2VNYUYnH7r4kE3 --oid 8f6m4RUvgNDyo7gdFhEJQEAqkdaTzEj4oYuLVxfRJP4S -r grpc://st3.storage.fs.neo.org:8080 --timeout 1000s --file ./r1cs/one_message.ccs
         ./neofs-cli-linux-amd64 object get --cid 411d8vuzogogMxXJqTQcu61btgQ6rL2VNYUYnH7r4kE3 --oid Fqzn6PvAhmmYWVBRV8dVRWwAL3T8JHgycBfjS7A18z6f -r grpc://st3.storage.fs.neo.org:8080 --timeout 1000s --file ./r1cs/two_message.ccs
         ./neofs-cli-linux-amd64 object get --cid 411d8vuzogogMxXJqTQcu61btgQ6rL2VNYUYnH7r4kE3 --oid 2jNd8acKHBb5s6matnED49MCo36vTMWXbfjocT7Xcub7 -r grpc://st3.storage.fs.neo.org:8080 --timeout 1000s --file ./r1cs/seven_message.ccs
         mkdir ./pk
         ./neofs-cli-linux-amd64 object get --cid 411d8vuzogogMxXJqTQcu61btgQ6rL2VNYUYnH7r4kE3 --oid HZVzrU7348zztWvgBTM3xkpvZ6BNNJMGDrKyeDDTHZLw -r grpc://st3.storage.fs.neo.org:8080 --timeout 1000s --file ./pk/one_message.pk
         ./neofs-cli-linux-amd64 object get --cid 411d8vuzogogMxXJqTQcu61btgQ6rL2VNYUYnH7r4kE3 --oid HKEeCskBjnL5yJGXYP4EfakVaDsw3aAJ64FXavDhpv4E -r grpc://st3.storage.fs.neo.org:8080 --timeout 1000s --file ./pk/two_message.pk
         ./neofs-cli-linux-amd64 object get --cid 411d8vuzogogMxXJqTQcu61btgQ6rL2VNYUYnH7r4kE3 --oid A1DTHYvdnzrgEJP14yzt2T8AXsuM3YaNDoe3LoMWXepT -r grpc://st3.storage.fs.neo.org:8080 --timeout 1000s --file ./pk/seven_message.pk
         ```
      2. Specify paths to the downloaded files to the node's run command via
         the following flags:
          ```
          --dkg.one-msg-r1cs=./r1cs/one_message.ccs \
          --dkg.two-msg-r1cs=./r1cs/two_message.ccs \
          --dkg.seven-msg-r1cs=./r1cs/seven_message.ccs \
          --dkg.one-msg-pk=./pk/one_message.pk \
          --dkg.two-msg-pk=./pk/two_message.pk \
          --dkg.seven-msg-pk=./pk/seven_message.pk \
          ```
      3. Ensure that `--antimev.password` flag is provided to the node's
         run command and the node has access to its anti-MEV keystore.
      4. Ensure that your node meets the hardware requirements mentioned in the
         [README](https://github.com/bane-labs/go-ethereum?tab=readme-ov-file#consensus-node)
         since ZK-based DKG process significantly increases node's RAM
         consumption. If not, then migrate your node to the suitable machine.
6. Start the node.

New features:
 * the results of MPC ceremony are integrated into verifier contracts (#494)

Behaviour changes:
 * BLS12-381 precompiles are updated to Prague-compatible version (#488, #495)
 * `NeoXDKG` fork is enabled at height `3689280` of MainNet (#497)
 * `NeoXEthSig` fork is enabled at height `3810240` of MainNet (#497)
 * `NeoXAMEV` fork is enabled at height `3810240` of MainNet (#497)

Improvements:
 * support out-of-date or lost anti-MEV keystore recovery (#480, #491)
 * an upgrade to optimized `zk-dkg` v0.3.0 (#492)
 * ZK-related KeyManagement system contract updates (#489)

Bugs fixed:
 * panic on ZK-based DKG message recovery (#485)
 * disabled shares phase check during DKG epoch transition (#480)
 * improper ZK version is used during reshare recovery (#480)
 * zero random scalar is possible in anti-MEV related operations (#490)

## 0.4.0 "Karstification" (20 Jun 2025)

This version introduces a preview of ZK-based DKG signature verification added to
KeyManagement system contract and the support of ZK-based DKG signature generation
at the dBFT side (this feature will be auto-enabled by dBFT once KeyManagement
contract is upgraded by the network maintainers). Note that this feature is not yet
finalized and is a subject of polishing for further releases. Also, this version adds
a support for `NeoXEthSig` fork that switches to a canonical form of TPKE block
signatures. In addition to that, this version contains a set of optimisations improving
the efficiency of block producing process and a set of dBFT-related bug fixes.

This version is fully compatible with v0.3.2 and does not require DB resync. For TestNet
nodes upgrade, the DB reinitialization with updated genesis configuration is required
(`NeoXEthSig` fork is scheduled at block 3750000 of TestNet). To upgrade MainNet nodes
from v0.2.2, no DB reinitialization is required (since we don't yet enable `NeoXDKG`,
`NeoXAMEV` and `NeoXEthSig` forks on MainNet), but anti-MEV keystore should be generated
and provided to the node on startup following the notes from v0.3.0 release.

New features:
 * `NeoXEthSig` hardfork fixing the format of TPKE block signature (#463)
 * ZK-based DKG signature verification support in KeyManagement contract (#442, #470)
 * ZK-based DKG signature generation support in dBFT (#444)

Behaviour changes:
 * `txpool.signaturecache` CLI flag is renamed to `txpool.amevcache` (#457)

Improvements:
 * configurable dBFT status statistics period (#449)
 * documentation improvements (#457)
 * refactoring of encrypted transactions pool (#468)
 * optimize conversion of dBFT CN index to DKG CN index (#458)
 * use local mempool for dBFT proposal verification (#466, #476)

Bugs fixed:
 * panic in encrypted transactions pool on attempt to remove expired transaction (#447)
 * empty pending consensus list on new epoch start in Governance contract (#460)
 * DKG routine is not synchronized with miner interruption (#475)
 * panic on dBFT payload processing during miner node shutdown (#467)
 * non-canonical format of TPKE block signature (#463)
 * panic in dBFT on PreBlock verification (#473)
 * consensus doesn't work on single-node privnet (#315)
 * inability to retrieve ZK version from old KeyManagement implementation (#478)

## 0.3.2 "Ionization" (20 Mar 2025)

This is an urgent patch-release fixing a panic happened on primary CN during decrypted
transaction verification. This version is compatible with v0.3.1 and does not require
DB resync or configuration update on upgrade.

Behaviour changes:
* `NeoXAMEV` fork is enabled at height `2088000` of TestNet (#437)

Bugs fixed:
* decrypted transaction can't be verified at primary node due to panic (#439)

## 0.3.1 "Zonation" (11 Mar 2025)

This patch-release introduces `NeoXDKG` fork on TestNet and contains a couple of minor
improvements compatible with v0.3.0 version.

Please, follow the notes to upgrade your node from v0.3.0 to v0.3.1:
1. Download new binary and new genesis configuration file from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. Don't remove DB. Reinitialize DB using new binary and new configuration file for the
   corresponding network with the following command:
   ```
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
5. If you're running a consensus node, ensure that `--antimev.password` flag is provided
   to the node's runner script and the node has access to its anti-MEV keystore. Also, 
   ensure that you've registered your node's anti-MEV public key in the KeyManagement
   contract.
6. Start the node.

Behaviour changes:
 * `NeoXDKG` fork is enabled at height `1990080` of TestNet (#434)

Improvements:
 * anti-MEV related documentation upgrade (#430)
 * anti-MEV public key is required to register new candidate via Governance contract (#433)

Bugs fixed:
 * encrypted transaction fee wasn't checked at the consensus/state DB level (#431)
 * Governance contract wasn't allow to register a candidate (#433)

## 0.3.0 "Elation" (27 Feb 2025)

This version introduces support for two major features: anti-MEV encrypted transactions
processing and threshold BLS block signatures. Two new forks are implemented to provide these
features: `NeoXDKG` enables new system KeyManagement contract that allows consensus nodes
to participate in the DKG process, and `NeoXAMEV` that enables encrypted transactions processing
at the consensus level and BLS threshold block signatures which solves the frequent chain reorg
problem.

Please, follow carefully the notes to upgrade your node from v0.2.2 to v0.3.0:
1. Download new binary and new genesis configuration file
   (`go-ethereum/config/genesis_mainnet.json` or `go-ethereum/config/genesis_testnet.json`)
   from the release page.
2. Gracefully stop the node.
3. Replace the old binary with the new binary.
4. Don't remove DB. Reinitialize DB using new binary and new configuration file for the
   corresponding network with the following command:
   ```
   ./geth init --datadir ./node-datadir ./config/genesis.json
   ```
5. If you're running a consensus node, ensure this step is executed in a safe environment.
   Generate anti-MEV keystore for your consensus node with new binary using the following
   command:
   ```
   ./geth --datadir ./node-datadir antimev init <address>
   ```
     - `<address>` is the address of your consensus node that is used to participate in the
       consensus process, it can be found in the consensus node wallet.
   You will be prompted for a password. Ensure that you remember the password.
6. Adjust your node's runner script:
   * For consensus nodes only: add a password for anti-MEV keystore using
     `--antimev.password ./password.txt` flag.
   * Optional: if you'd like to change the dBFT log level from default (`info`), specify it
     via `--dbft.loglevel debug` flag.
7. Start the node.

New features:
 * anti-MEV keystore support for the node and CLI and related TPKE cryptography
   implementation (#301, #326, #332, #371, #392, #394)
 * new KeyManagement system contract (#312, #332, #398)
 * anti-MEV enabled dBFT consensus support (#287)
 * NeoXDKG fork that enables KeyManagement system contract operations, BLS
   precompiles and MCOPY opcode (#328, #332, #402, #409)
 * NeoXAMEV fork that enables anti-MEV logic, encrypted transactions processing for
   consensus engine and threshold block signatures (#321, #347, #358, #384, #383,
   #385, #391, #393, #389, #392, #416, #418, #421)

Behaviour changes:
 * NeoXBurn fork is removed (#328)
 * OnPersist system script execution now includes KeyManagement system contract call
   (#330)
 * reduce block acceptance interval to 5 seconds (#369)
 * Governance system contract voting lock is removed, logic distribution scheme is
   adjusted to be seamless (#349)

Improvements:
 * enhanced transactions verification logic in consensus engine (#339)
 * Governance contract updates required for DKG setup (#337)
 * watch-only consensus nodes are added to privnet (#359)
 * maintain processed block state in consensus engine of every consensus node (#360)
 * possibility of fallback from threshold block signature to multisignature (#366,
   #390)
 * stabilize block generation time (#396)
 * make GovernanceReward contract accept Envelope transfers (#400)
 * ability to customize dBFT log messages level (#419)
 * anti-MEV transactions policies (#413, #422)

Bugs fixed:
 * extensible payload senders are not properly verified (#319)
 * watch-only consensus node is able so send consensus messages (#351)
 * unexpected timeout for system contract calls (#379)
 * new blocks are not tracked during sealing proposal awaiting (#404)
 * RecoveryMessage encoding format incompatibility (#425)

## 0.2.2 "Disjunction" (21 Aug 2024)

Another v0.2.0 compatible version of Neo X node that includes Geth update to v1.13.15
and a set of bugfixes critical for both MainNet and T4 TestNet functioning.

Node operators should update the binary for both T4 and MainNet nodes, no DB resync
is needed.

Improvements:
 * base Geth source code is updated to v1.13.15 (#232)

Bug fixed:
 * panic during `PREVRANDAO` opcode handling (#289)
 * duplicated transactions requests are sending by dBFT (#292)
 * transaction receipts carrying non-canonical block hash (#232)
 * race in sealed block submission to miner (#302)
 * frequent peer disconnections due to invalid extensible dBFT payload sender (#298)

## 0.2.1 "Graphitization" (24 Jul 2024)

A patch version compatible with v0.2.0 release of Neo X node that brings a set of
minor compatible improvements and bug fixes to system contracts, dBFT consensus
engine and RPC APIs. This version is aimed to be run on the initial version of Neo X
MainNet.

A new `config/genesis_mainnet.json` configuration file is added, please use this file
to initialize a database for MainNet nodes. Ensure your MainNet node running script
contains an updated network ID (`47763`) and a proper MainNet bootnode identifiers
set. For T4 node operators it should be noted that this release does not require a DB
resynchronisation. However, we recommend to update the node binary since it contains
a dBFT-related bug fix that may affect the consensus functionality in a very specific
set of conditions.

New features:
 * Multisignature system contract aimed to serve as an owner of Bridge and Bridge
   Management system contracts instead of a simple EOA account (#279)
 * genesis configuration for Neo X MainNet (#271)

Behavior changes:
 * initial candidate registration fee is lowered down to 1000 GAS in Governance
   system contract (#275, #281)
 * candidate exit fee ratio is increased up to 50% from the deposited value in
   Governance system contract (#275, #280, #281) 

Improvements:
 * disable initialization code for every UUPS implementation (#259)
 * Bridge and Bridge Management system contracts update (#274)

Bugs fixed:
 * missing total votes update on transferring votes from exited candidate in
   Governance system contract (#260)
 * non-strict GovernanceVote system contract check for the number of voters (#267)
 * improper GAS estimation in `eth_estimateGas` Blockchain RPC API caused by changes
   in fee policies of Neo X (#263)
 * missing track of miner's work resume event which leads to dBFT hanging on next
   block awaiting when miner is suspended due to the node sync (#268)


## 0.2.0 "Vitaminization" (10 Jul 2024)

A minor long-term supported version bringing new NeoXBurn hardfork that enables
Policy-based transaction fees burning instead of dynamically evaluated fees of
EIP-1559. This version contains compatible protocol extensions (transactions
reannouncement mechanism), a set of enhanced system contract improvements
(consensus candidates limit restrictions, registration deposit fee, voting transfer
functionality, new Treasury system contract and more) and documentation upgrades.
Additionally, as a result of security audit, this version contains a set of
enhancements and stability/safety fixes for system contracts and dBFT protocol.
This version is still based on v1.13.11 Geth implementation with Shanghai hardfork
supported as the latest one.

This version is aimed to be run on a fresh Neo X T4 network. Please, ensure your node
configuration includes the NeoXBurn hardfork, an upgraded network ID and all genesis
allocations properly set. A new database should be initialized for this version, it's
not compatible with an existing Neo X T3 testnet.

New features:
 * Treasury system contract aimed to fund Bridge operations (#184, #236)
 * reannouncement mechanism for pending mempooled transactions (#194)
 * reserved system contracts support (#236)

Behavior changes:
 * limit the number of candidates via Policy system contract (#216, #238)
 * NeoXBurn hardfork introducing BaseFee burning based on the Policy system contract
   setting (#166, #230, #249)
 * time lock is added for system contracts upgrade (#245)
 * 5% deposit fee is charged by Governance on candidate exiting from the Governance
   candidates list (#247)
 * candidate registration fee is increased from 1000 up to 20000 GAS (#236)

Improvements:
 * system contracts documentation updates (#173, #236)
 * `transferVote` method added to the Governance system contract (#182)
 * updated dBFT library dependency (#185)
 * optimize execution cost of system contracts (#195)
 * better event indexing for system contracts (#196)
 * Solidity compiler version upgraded for system contracts (#208)
 * improved error reporting for system contracts (#209)
 * better unit-test coverage for system contracts (#210, #211, #214, #215, #223)
 * clear votes for method call once enough votes are collected in GovernanceVote
   system contract (#227)
 * system contracts stability improvements (#217, #221, #241)

Bugs fixed:
 * reentrancy problem in GovernanceVote system contract (#195)
 * potential division by zero in Governance system contract (#225)
 * OnPersist system call processing missed in t8ntool execution flow (#229)
 * blacklisted accounts are allowed to be elected as consensus members (#242)
 * dBFT protocol payloads are not verified against consensus members by non-consensus
   nodes (#243)

## 0.1.1 "Backdating" (18 April 2024)

An urgent patch release to fix the bug in T3 genesis configuration file introduced in 0.1.0.
Also contains a fix of the bug preventing stale consensus node from continuous state sync
process.

Please, note that this release contains T3 genesis configuration file changes and thus,
incompatible with 0.1.0 version. Node operators should regenerate genesis block based on
the updated configuration if upgrading from 0.1.0 version.

Bugs fixed:
* missing initial balance for Bridge relayer in T3 genesis configuration (#174)
* consensus node lock possible during the state sync process for stale nodes (#176)

## 0.1.0 "Attraction" (16 April 2024)

Initial long-term supported node version including dBFT consensus engine integration with
single-block state finality and two-blocks hash finality based on the v1.13.11 Geth
implementation. Also includes the set of system contracts implemented: Policy, Governance
and Bridge with related dependent contracts and relevant node integration logic. This version
mostly focuses on the P2P protocol and storage scheme stabilization, system contracts
implementation and dBFT consensus layer integration. It also includes bug fixes critical for
the node functioning and consensus liveness.

This version is aimed to be launched in Neo X T3 testnet and be supported for the whole
T3 lifetime with possible minor patches and non-breaking upgrades.  Node operators may
use genesis configuration file located at `config/genesis_testnet.json` to run
T3 node.
