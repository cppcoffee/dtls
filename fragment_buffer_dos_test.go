package dtls

import (
	"testing"

	"github.com/pion/dtls/v3/pkg/protocol"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
	"github.com/pion/dtls/v3/pkg/protocol/recordlayer"
)

func TestFragmentBuffer_Eviction(t *testing.T) {
	f := newFragmentBuffer()

	// Fill the buffer with future fragments
	// We use sequence numbers 1000+
	futureSeqStart := uint16(1000)

	// We fill it up to the max count.
	for i := 0; i < fragmentBufferMaxCount; i++ {
		// Construct a fragment for a future sequence number
		fragHeader := &handshake.Header{
			Type:            handshake.TypeClientHello,
			Length:          10,
			MessageSequence: futureSeqStart + uint16(i),
			FragmentOffset:  0,
			FragmentLength:  1,
		}

		fragRaw, err := fragHeader.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		fragRaw = append(fragRaw, 0x00) // 1 byte data

		recordHeader := &recordlayer.Header{
			ContentType:    protocol.ContentTypeHandshake,
			Version:        protocol.Version1_2,
			Epoch:          0,
			SequenceNumber: uint64(i),
		}

		recordRaw, err := recordHeader.Marshal()
		if err != nil {
			t.Fatal(err)
		}

		packet := append(recordRaw, fragRaw...)

		_, _, err = f.push(packet)
		if err != nil {
			t.Fatalf("Failed to push setup fragment %d: %v", i, err)
		}
	}

	// Verify buffer is full
	if f.totalFragmentCount != fragmentBufferMaxCount {
		t.Fatalf("Expected buffer count %d, got %d", fragmentBufferMaxCount, f.totalFragmentCount)
	}

	// Now try to push a fragment for the CURRENT sequence number (0)
	// This should trigger eviction of one of the future fragments.
	currentSeq := uint16(0)
	fragHeader := &handshake.Header{
		Type:            handshake.TypeClientHello,
		Length:          10,
		MessageSequence: currentSeq,
		FragmentOffset:  0,
		FragmentLength:  1,
	}
	fragRaw, err := fragHeader.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	fragRaw = append(fragRaw, 0x00)

	recordHeader := &recordlayer.Header{
		ContentType:    protocol.ContentTypeHandshake,
		Version:        protocol.Version1_2,
		Epoch:          0,
		SequenceNumber: 9999,
	}
	recordRaw, err := recordHeader.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	packet := append(recordRaw, fragRaw...)

	_, _, err = f.push(packet)
	if err != nil {
		t.Fatalf("Failed to push current fragment with eviction: %v", err)
	}

    // Verify counts are still correct (evicted 1, added 1)
	if f.totalFragmentCount != fragmentBufferMaxCount {
		t.Errorf("Expected buffer count %d after eviction, got %d", fragmentBufferMaxCount, f.totalFragmentCount)
	}

    // Verify that the current fragment is actually in the cache
    if _, ok := f.cache[currentSeq]; !ok {
        t.Errorf("Expected fragment for sequence %d to be in cache", currentSeq)
    }

	// Verify that one future fragment was evicted (we don't know exactly which one because map iteration order is random)
	// But check count of future fragments
	futureCount := 0
	for seq := range f.cache {
		if seq >= futureSeqStart {
			futureCount++
		}
	}
	if futureCount != fragmentBufferMaxCount - 1 {
		t.Errorf("Expected %d future fragments, got %d", fragmentBufferMaxCount - 1, futureCount)
	}
}
