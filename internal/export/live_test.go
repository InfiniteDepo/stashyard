// SPDX-License-Identifier: Apache-2.0

//go:build live

package export

// Live export tests against a real Amazon S3 bucket and a real Azure Blob container. They need credentials, so they
// run nightly in the main repository only (.github/workflows/nightly.yml) and skip without them:
//
//	STASHYARD_LIVE_EXPORT_S3_BUCKET, STASHYARD_LIVE_EXPORT_S3_REGION and the AWS default credential chain
//	(AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY, or a web identity), optionally STASHYARD_LIVE_EXPORT_S3_ROLE_ARN
//	STASHYARD_LIVE_EXPORT_AZURE_ACCOUNT, STASHYARD_LIVE_EXPORT_AZURE_CONTAINER and STASHYARD_LIVE_EXPORT_AZURE_SAS
//	(a SAS token for the container with read, create, write and delete permissions)
//
//	go test -tags live -run TestLiveExport -v ./internal/export/

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/infinitedepo/stashyard/internal/repo"
	azstore "github.com/infinitedepo/stashyard/internal/storage/azure"
	s3store "github.com/infinitedepo/stashyard/internal/storage/s3"
)

func liveKey() string { return fmt.Sprintf("stashyard-live-export/%d", time.Now().UnixNano()) }

func TestLiveExportS3(t *testing.T) {
	bucket, region := os.Getenv("STASHYARD_LIVE_EXPORT_S3_BUCKET"), os.Getenv("STASHYARD_LIVE_EXPORT_S3_REGION")
	if bucket == "" || region == "" {
		t.Skip("STASHYARD_LIVE_EXPORT_S3_BUCKET and STASHYARD_LIVE_EXPORT_S3_REGION not set")
	}
	ctx := context.Background()
	tg := repo.ExportTarget{Name: "live", Type: repo.ExportS3, Bucket: bucket, Region: region,
		Credentials: &repo.ExportCredentials{RoleARN: os.Getenv("STASHYARD_LIVE_EXPORT_S3_ROLE_ARN")}}
	dst, err := NewTarget(ctx, tg, repo.ExportSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := s3store.NewClient(ctx, s3store.ClientConfig{Region: region, RoleARN: tg.Credentials.RoleARN})
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1000, 2*partSize + 123} {
		data := randomBytes(t, size)
		key := liveKey() + ".bin"
		if err := dst.Put(ctx, key, bytes.NewReader(data), objectOf(data)); err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		out, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &key})
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(out.Body)
		_ = out.Body.Close()
		if err != nil || !bytes.Equal(got, data) || out.Metadata[MetadataSHA256] == "" {
			t.Fatalf("%d bytes: read back %d bytes, metadata %v, %v", size, len(got), out.Metadata, err)
		}
		if err := dst.Delete(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLiveExportAzure(t *testing.T) {
	account, name, sas := os.Getenv("STASHYARD_LIVE_EXPORT_AZURE_ACCOUNT"), os.Getenv("STASHYARD_LIVE_EXPORT_AZURE_CONTAINER"),
		os.Getenv("STASHYARD_LIVE_EXPORT_AZURE_SAS")
	if account == "" || name == "" || sas == "" {
		t.Skip("STASHYARD_LIVE_EXPORT_AZURE_ACCOUNT, _CONTAINER and _SAS not set")
	}
	ctx := context.Background()
	tg := repo.ExportTarget{Name: "live", Type: repo.ExportAzure, Account: account, Container: name}
	dst, err := NewTarget(ctx, tg, repo.ExportSecrets{SASToken: sas})
	if err != nil {
		t.Fatal(err)
	}
	c, err := azstore.NewContainerClient(azstore.ContainerConfig{AccountURL: "https://" + account + ".blob.core.windows.net",
		Container: name, SASToken: sas})
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1000, 2*partSize + 123} {
		data := randomBytes(t, size)
		key := liveKey() + ".bin"
		if err := dst.Put(ctx, key, bytes.NewReader(data), objectOf(data)); err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		resp, err := c.NewBlobClient(key).DownloadStream(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%d bytes: read back %d bytes, %v", size, len(got), err)
		}
		if err := dst.Delete(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
}
