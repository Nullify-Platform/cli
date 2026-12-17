package upload

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// PresignedFile is an upload URL for one object.
type PresignedFile struct {
	File string
	URL  string
}

// UploadPresigned reads the file, wraps it in an envelope, and sends it to
// each URL in files. An error never contains a URL, because the URL is a
// credential.
func UploadPresigned(ctx context.Context, client *http.Client, filePath string, metadata ContextMetadata, files []PresignedFile) error {
	envelope, err := contextEnvelope(filePath, metadata)
	if err != nil {
		return err
	}

	for _, file := range files {
		if err := putPresigned(ctx, client, file.URL, envelope); err != nil {
			return fmt.Errorf("failed to upload %s: %w", file.File, err)
		}
	}
	return nil
}

func putPresigned(ctx context.Context, client *http.Client, target string, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(data))
	if err != nil {
		return errors.New("the upload URL is not valid")
	}
	// Azure Blob Storage requires this header. Other stores ignore it.
	req.Header.Set("x-ms-blob-type", "BlockBlob")

	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			return urlErr.Err
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))

	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the storage answered %s", resp.Status)
	}
	return nil
}
