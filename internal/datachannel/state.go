package datachannel

import (
	"hash"
	"math"

	"github.com/soda92/openvpn-go/internal/model"
	protocol "github.com/soda92/openvpn-go/pkg/protocol"
)

// keySlot holds the different local and remote keys.
type keySlot [64]byte

// dataChannelState is the state of the data channel for one key epoch.
type dataChannelState struct {
	dataCipher dataCipher

	// outgoing and incoming nomenclature is probably more adequate here.
	hmacLocal       hash.Hash
	hmacRemote      hash.Hash
	cipherKeyLocal  keySlot
	cipherKeyRemote keySlot
	hmacKeyLocal    keySlot
	hmacKeyRemote   keySlot

	// replay is the per-epoch receive packet-id window. Future key rotation
	// should keep one dataChannelState (and thus one replay window) per epoch.
	replay protocol.ReplayWindow

	hash func() hash.Hash
}

// SetRemotePacketID seeds the replay window with the highest packet already
// seen. It exists for state restoration and tests.
func (dcs *dataChannelState) SetRemotePacketID(id model.PacketID) {
	dcs.replay.SeedTop(uint32(id))
}

// RemotePacketID returns the highest accepted remote packet ID.
func (dcs *dataChannelState) RemotePacketID() (model.PacketID, error) {
	pid := dcs.replay.Top()
	if pid == math.MaxUint32 {
		// we reached the max packetID, increment will overflow
		return 0, ErrExpiredKey
	}
	return model.PacketID(pid), nil
}

// AcceptRemotePacketID validates a received data-channel packet-id and updates
// the sliding replay window. Call it only after authentication succeeded.
func (dcs *dataChannelState) AcceptRemotePacketID(id model.PacketID) error {
	return dcs.replay.Accept(uint32(id))
}

// ResetReplay clears the remote packet-id replay state for a new data-channel
// key.
func (dcs *dataChannelState) ResetReplay() {
	dcs.replay.Reset()
}
