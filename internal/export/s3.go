// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/infinitedepo/stashyard/internal/repo"
	s3store "github.com/infinitedepo/stashyard/internal/storage/s3"
)

type s3Target struct {
	client *s3.Client
	bucket string
}

func newS3Target(ctx context.Context, t repo.ExportTarget, sec repo.ExportSecrets) (*s3Target, error) {
	cfg := s3store.ClientConfig{Region: t.Region, Endpoint: t.Endpoint, UsePathStyle: t.Endpoint != "",
		SecretAccessKey: sec.SecretAccessKey}
	if c := t.Credentials; c != nil {
		cfg.AccessKeyID, cfg.RoleARN, cfg.ExternalID = c.AccessKeyID, c.RoleARN, c.ExternalID
	}
	client, err := s3store.NewClient(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &s3Target{client: client, bucket: t.Bucket}, nil
}

func b64(b []byte) *string { return aws.String(base64.StdEncoding.EncodeToString(b)) }

// Put writes small files with one PutObject whose x-amz-checksum-sha256 is the file's digest, and larger ones with
// a multipart upload whose every part carries its own x-amz-checksum-sha256, completed only after the whole content
// matched the digest. S3 refuses a body that does not match its checksum.
func (d *s3Target) Put(ctx context.Context, key string, r io.Reader, o Object) error {
	sum, err := o.sha256()
	if err != nil {
		return err
	}
	meta := map[string]string{MetadataSHA256: hex.EncodeToString(sum)}
	var contentType *string
	if o.ContentType != "" {
		contentType = aws.String(o.ContentType)
	}
	buf := make([]byte, chunkSize(o.Size, maxS3Parts))
	n, err := readPart(r, buf)
	if err != nil {
		return err
	}
	if n < len(buf) {
		if int64(n) != o.Size {
			return errSize(int64(n), o.Size)
		}
		_, err := d.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket: &d.bucket, Key: &key, Body: bytes.NewReader(buf[:n]), ContentLength: aws.Int64(int64(n)),
			ChecksumSHA256: b64(sum), Metadata: meta, ContentType: contentType,
		})
		return classifyS3(err)
	}
	return classifyS3(d.putMultipart(ctx, key, buf, r, o, sum, meta, contentType))
}

func (d *s3Target) putMultipart(ctx context.Context, key string, buf []byte, r io.Reader, o Object, sum []byte,
	meta map[string]string, contentType *string) (err error) {
	up, err := d.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: &d.bucket, Key: &key, ChecksumAlgorithm: types.ChecksumAlgorithmSha256, Metadata: meta,
		ContentType: contentType,
	})
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_, _ = d.client.AbortMultipartUpload(context.WithoutCancel(ctx), &s3.AbortMultipartUploadInput{
				Bucket: &d.bucket, Key: &key, UploadId: up.UploadId,
			})
		}
	}()
	whole := sha256.New()
	var (
		parts []types.CompletedPart
		total int64
	)
	n := len(buf)
	for num := int32(1); n > 0; num++ {
		part := buf[:n]
		whole.Write(part)
		ps := sha256.Sum256(part)
		out, err := d.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: &d.bucket, Key: &key, UploadId: up.UploadId, PartNumber: aws.Int32(num),
			Body: bytes.NewReader(part), ContentLength: aws.Int64(int64(n)), ChecksumSHA256: b64(ps[:]),
		})
		if err != nil {
			return err
		}
		total += int64(n)
		parts = append(parts, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(num), ChecksumSHA256: b64(ps[:])})
		if n < len(buf) {
			break
		}
		if n, err = readPart(r, buf); err != nil {
			return err
		}
	}
	if total != o.Size {
		return errSize(total, o.Size)
	}
	if !bytes.Equal(whole.Sum(nil), sum) {
		return fmt.Errorf("content does not match %s", o.Digest)
	}
	_, err = d.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &d.bucket, Key: &key, UploadId: up.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	return err
}

func (d *s3Target) Delete(ctx context.Context, key string) error {
	_, err := d.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &d.bucket, Key: &key})
	var re *awshttp.ResponseError
	if errors.As(err, &re) && re.HTTPStatusCode() == http.StatusNotFound {
		var ae smithy.APIError
		if errors.As(err, &ae) && ae.ErrorCode() == "NoSuchBucket" {
			return classifyS3(err)
		}
		return nil
	}
	return classifyS3(err)
}

// s3Permanent are error codes that retrying does not fix.
var s3Permanent = map[string]bool{
	"AccessDenied": true, "InvalidAccessKeyId": true, "SignatureDoesNotMatch": true, "NoSuchBucket": true,
	"InvalidBucketName": true, "AllAccessDisabled": true, "AccountProblem": true, "InvalidToken": true,
	"ExpiredToken": true, "InvalidClientTokenId": true, "AuthorizationHeaderMalformed": true,
}

// classifyS3 shortens an S3 error to its code and message, and marks those retrying cannot fix.
func classifyS3(err error) error {
	if err == nil {
		return nil
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		msg := fmt.Errorf("%s: %s", ae.ErrorCode(), ae.ErrorMessage())
		if s3Permanent[ae.ErrorCode()] {
			return permanent{msg}
		}
		return msg
	}
	var re *awshttp.ResponseError
	if errors.As(err, &re) && (re.HTTPStatusCode() == http.StatusUnauthorized || re.HTTPStatusCode() == http.StatusForbidden) {
		return permanent{err}
	}
	return err
}
