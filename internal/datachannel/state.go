package datachannel

import (
	"hash"
	"math"
	"sync"

	"github.com/soda92/openvpn-go/internal/model"
)

// keySlot holds the different local and remote keys.
type keySlot [64]byte

// dataChannelState is the state of the data channel.
type dataChannelState struct {
	dataCipher dataCipher

	// outgoing and incoming nomenclature is probably more adequate here.
	hmacLocal       hash.Hash
	hmacRemote      hash.Hash
	cipherKeyLocal  keySlot
	cipherKeyRemote keySlot
	hmacKeyLocal    keySlot
	hmacKeyRemote   keySlot

	// TODO(ainghazal): we need to keep a local packetID too. It should be separated from the control channel.
	// TODO: move this to sessionManager perhaps?
	remotePacketID model.PacketID

	// replayWindow is the received packet-id sliding window, matching
	// OpenVPN's default 64-packet replay window. Bit 0 corresponds to
	// remotePacketID, bit N to remotePacketID-N.
	replayWindow      uint64
	replayInitialized bool

	hash func() hash.Hash
	mu   sync.Mutex

	// not used at the moment, paving the way for key rotation.
	// keyID           int
}

const replayWindowSize = 64

// SetRemotePacketID stores the passed packetID internally.
func (dcs *dataChannelState) SetRemotePacketID(id model.PacketID) {
	dcs.mu.Lock()
	defer dcs.mu.Unlock()
	dcs.remotePacketID = model.PacketID(id)
	dcs.replayWindow = 1
	dcs.replayInitialized = id != 0
}

// RemotePacketID returns the last known remote packetID. It returns an error
// if the stored packet id has reached the maximum capacity of the packetID
// type.
func (dcs *dataChannelState) RemotePacketID() (model.PacketID, error) {
	dcs.mu.Lock()
	defer dcs.mu.Unlock()
	pid := dcs.remotePacketID
	if pid == math.MaxUint32 {
		// we reached the max packetID, increment will overflow
		return 0, ErrExpiredKey
	}
	return pid, nil
}

// AcceptRemotePacketID validates a received data-channel packet-id and updates
// the sliding replay window. It mirrors OpenVPN's crypto_check_replay /
// packet_id_test for UDP: packet-id 0 is invalid, packets within the replay
// window may arrive out of order once, and packets already seen or older than
// the window are rejected. It must only be called after authentication and
// decryption succeeded.
func (dcs *dataChannelState) AcceptRemotePacketID(id model.PacketID) error {
	dcs.mu.Lock()
	defer dcs.mu.Unlock()

	if id == 0 {
		return ErrReplayAttack
	}
	if !dcs.replayInitialized {
		if dcs.remotePacketID == 0 {
			dcs.remotePacketID = id
			dcs.replayWindow = 1
			dcs.replayInitialized = true
			return nil
		}
		// Legacy callers may have set remotePacketID directly; treat it as
		// the highest packet already seen.
		dcs.replayWindow = 1
		dcs.replayInitialized = true
	}

	if id > dcs.remotePacketID {
		advance := uint64(id - dcs.remotePacketID)
		if advance >= replayWindowSize {
			dcs.replayWindow = 1
		} else {
			dcs.replayWindow = (dcs.replayWindow << advance) | 1
		}
		dcs.remotePacketID = id
		return nil
	}

	diff := uint64(dcs.remotePacketID - id)
	if diff >= replayWindowSize {
		return ErrReplayAttack
	}
	bit := uint64(1) << diff
	if dcs.replayWindow&bit != 0 {
		return ErrReplayAttack
	}
	dcs.replayWindow |= bit
	return nil
}

// ResetReplay clears the remote packet-id replay state for a new data-channel
// key.
func (dcs *dataChannelState) ResetReplay() {
	dcs.mu.Lock()
	defer dcs.mu.Unlock()
	dcs.remotePacketID = 0
	dcs.replayWindow = 0
	dcs.replayInitialized = false
}
