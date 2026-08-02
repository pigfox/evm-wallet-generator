package main

// BIP-39 entropy sizes. 128 bits yields a 12-word mnemonic, 256 bits a 24-word one;
// the spec allows nothing else here.
const (
	entropyBits12Word = 128
	entropyBits24Word = 256
)

// maxAccountIndex bounds the BIP-44 account index. Anything at or above
// hdkeychain.HardenedKeyStart (2^31) collides with the hardened key space, so the
// index must stay below it — which also keeps the int -> uint32 conversion in range.
const maxAccountIndex = 1 << 31
