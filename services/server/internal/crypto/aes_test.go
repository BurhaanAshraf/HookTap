package crypto

import (
	"bytes"
	"errors"
	"testing"
)

const testHexKey1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const testHexKey2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

func TestAES256GCMRoundTrip(t *testing.T) {
	c, err := NewCipherFromHex(testHexKey1)
	if err != nil {
		t.Fatalf("NewCipherFromHex failed: %v", err)
	}

	cases := []struct {
		name      string
		plaintext []byte
	}{
		{name: "empty", plaintext: []byte{}},
		{name: "ascii_secret", plaintext: []byte("whsec_test_1234567890abcdef")},
		{name: "binary_payload", plaintext: []byte{0x00, 0xff, 0x10, 0x20, 0xde, 0xad, 0xbe, 0xef}},
		{name: "large_payload", plaintext: bytes.Repeat([]byte("hooktap-secret-"), 256)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ct, err := c.Encrypt(tc.plaintext)
			if err != nil {
				t.Fatalf("Encrypt failed: %v", err)
			}
			pt, err := c.Decrypt(ct)
			if err != nil {
				t.Fatalf("Decrypt failed: %v", err)
			}
			if !bytes.Equal(pt, tc.plaintext) {
				t.Fatalf("plaintext mismatch: got %x, want %x", pt, tc.plaintext)
			}
		})
	}
}

func TestAES256GCMNonceUniqueness(t *testing.T) {
	c, err := NewCipherFromHex(testHexKey1)
	if err != nil {
		t.Fatalf("NewCipherFromHex failed: %v", err)
	}

	plaintext := []byte("same-secret-value")
	ct1, err := c.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("first Encrypt failed: %v", err)
	}
	ct2, err := c.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("second Encrypt failed: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatalf("expected distinct ciphertexts due to random nonces, but got identical bytes")
	}
}

func TestAES256GCMTamperedCiphertextRejected(t *testing.T) {
	c, err := NewCipherFromHex(testHexKey1)
	if err != nil {
		t.Fatalf("NewCipherFromHex failed: %v", err)
	}

	ct, err := c.Encrypt([]byte("super-secret-signing-key"))
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	t.Run("flip_nonce_bit", func(t *testing.T) {
		tampered := append([]byte(nil), ct...)
		tampered[0] ^= 0x01
		if _, err := c.Decrypt(tampered); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("expected ErrDecryptionFailed, got %v", err)
		}
	})

	t.Run("flip_ciphertext_bit", func(t *testing.T) {
		tampered := append([]byte(nil), ct...)
		tampered[len(tampered)/2] ^= 0x80
		if _, err := c.Decrypt(tampered); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("expected ErrDecryptionFailed, got %v", err)
		}
	})

	t.Run("flip_auth_tag_bit", func(t *testing.T) {
		tampered := append([]byte(nil), ct...)
		tampered[len(tampered)-1] ^= 0x01
		if _, err := c.Decrypt(tampered); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("expected ErrDecryptionFailed, got %v", err)
		}
	})

	t.Run("truncated_ciphertext", func(t *testing.T) {
		if _, err := c.Decrypt(ct[:10]); !errors.Is(err, ErrCiphertextTooShort) {
			t.Fatalf("expected ErrCiphertextTooShort, got %v", err)
		}
	})

	t.Run("wrong_key", func(t *testing.T) {
		other, err := NewCipherFromHex(testHexKey2)
		if err != nil {
			t.Fatalf("NewCipherFromHex failed: %v", err)
		}
		if _, err := other.Decrypt(ct); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("expected ErrDecryptionFailed with wrong key, got %v", err)
		}
	})
}

func TestInvalidKeyLengthsRejected(t *testing.T) {
	if _, err := NewCipher(make([]byte, 16)); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength for 16-byte key, got %v", err)
	}
	if _, err := NewCipher(make([]byte, 33)); !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength for 33-byte key, got %v", err)
	}
	if _, err := NewCipherFromHex("not-valid-hex"); err == nil {
		t.Fatalf("expected error for invalid hex key")
	}
}

func TestHashToken(t *testing.T) {
	h1 := HashToken("ht_live_abc123")
	h2 := HashToken("ht_live_abc123")
	h3 := HashToken("ht_live_xyz789")

	if len(h1) != 32 {
		t.Fatalf("expected 32-byte SHA-256 hash, got %d", len(h1))
	}
	if !bytes.Equal(h1, h2) {
		t.Fatalf("expected deterministic hash")
	}
	if bytes.Equal(h1, h3) {
		t.Fatalf("expected distinct hashes for distinct tokens")
	}
}
