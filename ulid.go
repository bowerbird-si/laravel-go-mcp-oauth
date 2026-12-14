package mcpoauth

import (
	"crypto/rand"
	"time"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewULID returns a 26-character ULID with a 48-bit Unix millisecond timestamp and 80 random bits.
// Times outside the unsigned 48-bit range are clamped to that range.
func NewULID(now time.Time) string {
	const maxMillis = 1<<48 - 1
	seconds := now.Unix()
	millis := int64(maxMillis)
	if seconds < 0 {
		millis = 0
	} else if seconds <= maxMillis/1000 {
		millis = min(seconds*1000+int64(now.Nanosecond())/1_000_000, maxMillis)
	}
	var raw [16]byte
	for i := 5; i >= 0; i-- {
		raw[i] = byte(millis)
		millis >>= 8
	}
	rand.Read(raw[6:])
	return encodeULID(raw)
}

// NewRandomULID returns a ULID-shaped identifier with 128 random bits for pending approvals.
func NewRandomULID() string {
	var raw [16]byte
	rand.Read(raw[:])
	return encodeULID(raw)
}

func encodeULID(raw [16]byte) string {
	var output [26]byte
	var bits uint16
	available := 2 // Two leading zero bits pad 128 data bits to 26 base32 digits.
	index := 0
	for _, b := range raw {
		bits = bits<<8 | uint16(b)
		available += 8
		for available >= 5 {
			available -= 5
			output[index] = crockford[(bits>>available)&31]
			index++
		}
	}
	return string(output[:])
}
