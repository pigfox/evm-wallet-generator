// Command evm-wallet-generator creates BIP-39 mnemonic backed EVM wallets.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/ethereum/go-ethereum/crypto"
	bip39 "github.com/tyler-smith/go-bip39"
)

// Wallet is a single derived account.
type Wallet struct {
	Path       string `json:"path"`
	Address    string `json:"address"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// Result is the full generator output.
type Result struct {
	Mnemonic string   `json:"mnemonic"`
	Wallets  []Wallet `json:"wallets"`
}

func main() {
	var (
		mnemonic = flag.String("mnemonic", "", "existing BIP-39 mnemonic to derive from (default: generate a new one)")
		passwd   = flag.String("passphrase", "", "optional BIP-39 passphrase (25th word)")
		bits     = flag.Int("bits", entropyBits12Word, "mnemonic entropy in bits: 128 (12 words) or 256 (24 words)")
		count    = flag.Int("count", 1, "number of accounts to derive")
		account  = flag.Int("account", 0, "BIP-44 account index")
		asJSON   = flag.Bool("json", false, "print output as JSON")
	)
	flag.Parse()

	res, err := generate(*mnemonic, *passwd, *bits, *count, *account)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	if err := printText(os.Stdout, res); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// printText renders res in the human-readable form. It mirrors the JSON branch
// above: a failed write to the output stream is reported rather than discarded.
func printText(w io.Writer, res *Result) error {
	if _, err := fmt.Fprintf(w, "Mnemonic: %s\n", res.Mnemonic); err != nil {
		return err
	}
	for _, wallet := range res.Wallets {
		if _, err := fmt.Fprintf(w, "\nPath:        %s\nAddress:     %s\nPrivate key: %s\nPublic key:  %s\n",
			wallet.Path, wallet.Address, wallet.PrivateKey, wallet.PublicKey); err != nil {
			return err
		}
	}
	return nil
}

func generate(mnemonic, passphrase string, bits, count, account int) (*Result, error) {
	if count < 1 {
		return nil, errors.New("count must be at least 1")
	}
	if account < 0 || account >= maxAccountIndex {
		return nil, fmt.Errorf("account must be between 0 and %d, got %d", maxAccountIndex-1, account)
	}

	if mnemonic == "" {
		if bits != entropyBits12Word && bits != entropyBits24Word {
			return nil, fmt.Errorf("bits must be 128 or 256, got %d", bits)
		}
		entropy, err := bip39.NewEntropy(bits)
		if err != nil {
			return nil, fmt.Errorf("generating entropy: %w", err)
		}
		mnemonic, err = bip39.NewMnemonic(entropy)
		if err != nil {
			return nil, fmt.Errorf("generating mnemonic: %w", err)
		}
	} else if !bip39.IsMnemonicValid(mnemonic) {
		return nil, errors.New("invalid mnemonic")
	}

	seed := bip39.NewSeed(mnemonic, passphrase)
	master, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return nil, fmt.Errorf("deriving master key: %w", err)
	}

	// m/44'/60'/account'/0
	branch := master
	for _, i := range []uint32{
		hdkeychain.HardenedKeyStart + 44,
		hdkeychain.HardenedKeyStart + 60,
		hdkeychain.HardenedKeyStart + uint32(account),
		0,
	} {
		if branch, err = branch.Derive(i); err != nil {
			return nil, fmt.Errorf("deriving path: %w", err)
		}
	}

	res := &Result{Mnemonic: mnemonic}
	for i := range count {
		child, err := branch.Derive(uint32(i))
		if err != nil {
			return nil, fmt.Errorf("deriving account %d: %w", i, err)
		}
		btcKey, err := child.ECPrivKey()
		if err != nil {
			return nil, fmt.Errorf("extracting private key %d: %w", i, err)
		}
		key := btcKey.ToECDSA()

		res.Wallets = append(res.Wallets, Wallet{
			Path:       fmt.Sprintf("m/44'/60'/%d'/0/%d", account, i),
			Address:    crypto.PubkeyToAddress(key.PublicKey).Hex(),
			PrivateKey: fmt.Sprintf("0x%x", crypto.FromECDSA(key)),
			PublicKey:  fmt.Sprintf("0x%x", crypto.FromECDSAPub(&key.PublicKey)),
		})
	}
	return res, nil
}
