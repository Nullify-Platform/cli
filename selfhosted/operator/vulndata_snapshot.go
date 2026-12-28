package operator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// DBSnapshotFormat is the format of a vulnerability database snapshot descriptor.
const DBSnapshotFormat = "nullify-vuln-db-snapshot/v1"

// defaultSnapshotPrefix is the default of advanced.vulnDatabase.toolData.snapshotPrefix.
const defaultSnapshotPrefix = "vulndb/snapshot"

var dbSnapshotID = regexp.MustCompile(`^vdbs-[0-9a-f]{16}$`)

// DBSnapshotDescriptor describes a signed vulnerability database snapshot: vuln-db/<id>.json of the offline
// bundle, next to the dump <id>.dump and the signature <id>.json.sig.
type DBSnapshotDescriptor struct {
	Format        string `json:"format"`
	ID            string `json:"id"`
	BuiltAt       string `json:"builtAt"`
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"sizeBytes"`
	SchemaVersion int64  `json:"schemaVersion"`
}

// DBSnapshotImport is the checked snapshot and where to copy its files.
type DBSnapshotImport struct {
	ID            string            `json:"id"`
	SchemaVersion int64             `json:"schemaVersion"`
	SizeBytes     int64             `json:"sizeBytes"`
	Key           string            `json:"keyFingerprint"`
	Copies        map[string]string `json:"copies"`
}

// readDBSnapshotDescriptor reads the descriptor at descriptorPath and checks its signature
// (<descriptor>.sig). It returns the descriptor and the vulnerability data key that signed it.
func readDBSnapshotDescriptor(keys trust.KeySet, now time.Time, descriptorPath string) (DBSnapshotDescriptor, trust.Key, error) {
	raw, err := os.ReadFile(descriptorPath)
	if err != nil {
		return DBSnapshotDescriptor{}, trust.Key{}, err
	}
	sig, err := os.ReadFile(descriptorPath + ".sig")
	if err != nil {
		return DBSnapshotDescriptor{}, trust.Key{}, fmt.Errorf("read the snapshot descriptor signature: %w", err)
	}
	var d DBSnapshotDescriptor
	if err := json.Unmarshal(raw, &d); err != nil {
		return DBSnapshotDescriptor{}, trust.Key{}, fmt.Errorf("%w: snapshot descriptor %s: %w", ErrInvalidOption, descriptorPath, err)
	}
	signedAt, err := time.Parse(time.RFC3339, d.BuiltAt)
	if err != nil {
		signedAt = now
	}
	key, err := keys.For(trust.PurposeVulnData).VerifyBlob(raw, sig, signedAt)
	if err != nil {
		return DBSnapshotDescriptor{}, trust.Key{}, fmt.Errorf("verify %s: %w", descriptorPath, err)
	}
	if d.Format != DBSnapshotFormat || !dbSnapshotID.MatchString(d.ID) || d.SizeBytes <= 0 {
		return DBSnapshotDescriptor{}, trust.Key{}, fmt.Errorf("%w: %s is not a %s descriptor", ErrInvalidOption, descriptorPath, DBSnapshotFormat)
	}
	return d, key, nil
}

// verifyDBSnapshot checks the descriptor at descriptorPath against the signature of a vulnerability data key
// (<descriptor>.sig), and the dump <id>.dump next to it against the size and SHA-256 that the descriptor names.
// It returns the object keys of the snapshot prefix that the first import reads: <prefix>/<id>.dump and
// <prefix>/current.json(.sig).
func verifyDBSnapshot(keys trust.KeySet, now time.Time, descriptorPath, bucket, prefix string) (DBSnapshotImport, error) {
	d, key, err := readDBSnapshotDescriptor(keys, now, descriptorPath)
	if err != nil {
		return DBSnapshotImport{}, err
	}

	dump := filepath.Join(filepath.Dir(descriptorPath), d.ID+".dump")
	f, err := os.Open(dump)
	if err != nil {
		return DBSnapshotImport{}, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return DBSnapshotImport{}, fmt.Errorf("read %s: %w", dump, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); n != d.SizeBytes || !strings.EqualFold(got, d.SHA256) {
		return DBSnapshotImport{}, fmt.Errorf("%w: %s has %d bytes and sha256 %s, the signed descriptor says %d bytes and %s",
			release.ErrDigestMismatch, dump, n, got, d.SizeBytes, d.SHA256)
	}

	location := "s3://" + bucket + "/" + strings.Trim(firstNonEmpty(prefix, defaultSnapshotPrefix), "/") + "/"
	return DBSnapshotImport{ID: d.ID, SchemaVersion: d.SchemaVersion, SizeBytes: d.SizeBytes, Key: key.Fingerprint,
		Copies: map[string]string{
			dump:                    location + path.Base(d.ID+".dump"),
			descriptorPath:          location + "current.json",
			descriptorPath + ".sig": location + "current.json.sig",
		}}, nil
}
