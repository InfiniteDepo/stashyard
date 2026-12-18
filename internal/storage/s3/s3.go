// SPDX-License-Identifier: Apache-2.0

// Package s3 is a storage.Driver for S3 and S3-compatible stores (AWS S3, MinIO, Garage, Ceph RGW).
package s3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/infinitedepo/stashyard/internal/servertiming"
	"github.com/infinitedepo/stashyard/internal/storage"
)

const (
	// defaultPartSize is the multipart upload part size, and the memory one upload holds at a time.
	defaultPartSize = 16 << 20
	// maxCopySize is the largest object CopyObject accepts; larger moves use multipart copy.
	maxCopySize = 5 << 30
	// copyPartSize is the part size for multipart copies.
	copyPartSize = 1 << 30
)

// Config configures the S3 driver.
type Config struct {
	Bucket string `yaml:"bucket"`
	// Prefix is prepended to every key, so one bucket can be shared, e.g. "stashyard/".
	Prefix string `yaml:"prefix"`
	Region string `yaml:"region"`
	// Endpoint is set for S3-compatible stores, e.g. "https://s3.example.org". Empty means AWS.
	Endpoint string `yaml:"endpoint"`
	// UsePathStyle addresses buckets as endpoint/bucket rather than bucket.endpoint. Most S3-compatible stores
	// need it.
	UsePathStyle bool `yaml:"usePathStyle"`
	// AccessKeyID and SecretAccessKey are optional. When empty, the AWS default credential chain is used
	// (environment, shared config, IAM role, IRSA/web identity).
	AccessKeyID     string `yaml:"accessKeyID"`
	SecretAccessKey string `yaml:"secretAccessKey"`
}

// Driver stores objects in one S3 bucket.
type Driver struct {
	client   *s3.Client
	bucket   string
	prefix   string
	partSize int
}

var _ storage.Driver = (*Driver)(nil)

// New returns an S3 driver.
func New(ctx context.Context, cfg Config) (*Driver, error) {
	if cfg.Bucket == "" {
		return nil, errors.New("s3 storage: bucket is required")
	}
	client, err := NewClient(ctx, ClientConfig{Region: cfg.Region, Endpoint: cfg.Endpoint, UsePathStyle: cfg.UsePathStyle,
		AccessKeyID: cfg.AccessKeyID, SecretAccessKey: cfg.SecretAccessKey})
	if err != nil {
		return nil, fmt.Errorf("s3 storage: %w", err)
	}
	return &Driver{client: client, bucket: cfg.Bucket, prefix: cfg.Prefix, partSize: defaultPartSize}, nil
}

// ClientConfig configures an S3 client.
type ClientConfig struct {
	Region       string
	Endpoint     string
	UsePathStyle bool
	// AccessKeyID and SecretAccessKey are static keys; empty uses the AWS default credential chain.
	AccessKeyID, SecretAccessKey string
	// RoleARN, if set, is assumed with STS using the credentials above, with ExternalID if set.
	RoleARN, ExternalID string
}

// NewClient returns an S3 client, for the storage driver and for other S3 destinations (export targets). It
// computes no request checksums of its own: S3-compatible stores do not all support the newer default ones, so
// callers send the checksums they want explicitly.
func NewClient(ctx context.Context, cfg ClientConfig) (*s3.Client, error) {
	opts := []func(*config.LoadOptions) error{}
	if cfg.Region != "" {
		opts = append(opts, config.WithRegion(cfg.Region))
	}
	if cfg.AccessKeyID != "" {
		opts = append(opts, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, "")))
	}
	awsCfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	if cfg.RoleARN != "" {
		awsCfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(awsCfg), cfg.RoleARN,
			func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = "stashyard"
				if cfg.ExternalID != "" {
					o.ExternalID = aws.String(cfg.ExternalID)
				}
			}))
	}
	return s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
		o.UsePathStyle = cfg.UsePathStyle
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	}), nil
}

func (d *Driver) name(key string) (string, error) {
	if err := storage.ValidateKey(key); err != nil {
		return "", err
	}
	return d.prefix + key, nil
}

func isNotFound(err error) bool {
	var nsk *types.NoSuchKey
	var nf *types.NotFound
	if errors.As(err, &nsk) || errors.As(err, &nf) {
		return true
	}
	var re *awshttp.ResponseError
	if errors.As(err, &re) && re.HTTPStatusCode() == http.StatusNotFound {
		return true
	}
	var ae smithy.APIError
	return errors.As(err, &ae) && (ae.ErrorCode() == "NoSuchKey" || ae.ErrorCode() == "NotFound")
}

func wrap(key string, err error) error {
	if isNotFound(err) {
		return fmt.Errorf("%w: %s", storage.ErrNotFound, key)
	}
	return err
}

// Put uploads small objects with one request and larger ones with a multipart upload, holding at most one part
// in memory. S3 makes an object visible only when the upload completes.
func (d *Driver) Put(ctx context.Context, key string, r io.Reader) (int64, error) {
	defer servertiming.Start(ctx, "storage-put")() // reading, hashing and sending the body, to its acknowledgement
	name, err := d.name(key)
	if err != nil {
		return 0, err
	}
	buf := make([]byte, d.partSize)
	n, err := io.ReadFull(r, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return int64(n), err
	}
	if n < d.partSize {
		_, err := d.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:        &d.bucket,
			Key:           &name,
			Body:          bytes.NewReader(buf[:n]),
			ContentLength: aws.Int64(int64(n)),
		})
		return int64(n), err
	}
	return d.putMultipart(ctx, name, buf, r)
}

func (d *Driver) putMultipart(ctx context.Context, name string, first []byte, r io.Reader) (total int64, err error) {
	up, err := d.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: &d.bucket, Key: &name})
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			_, _ = d.client.AbortMultipartUpload(context.WithoutCancel(ctx), &s3.AbortMultipartUploadInput{
				Bucket: &d.bucket, Key: &name, UploadId: up.UploadId,
			})
		}
	}()

	var parts []types.CompletedPart
	buf, n := first, len(first)
	for num := int32(1); n > 0; num++ {
		out, err := d.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket:        &d.bucket,
			Key:           &name,
			UploadId:      up.UploadId,
			PartNumber:    aws.Int32(num),
			Body:          bytes.NewReader(buf[:n]),
			ContentLength: aws.Int64(int64(n)),
		})
		if err != nil {
			return total, err
		}
		total += int64(n)
		parts = append(parts, types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(num)})

		n, err = io.ReadFull(r, buf)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return total, err
		}
	}
	_, err = d.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket:          &d.bucket,
		Key:             &name,
		UploadId:        up.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	return total, err
}

// Get downloads the object, using a Range request when only part is wanted.
func (d *Driver) Get(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	name, err := d.name(key)
	if err != nil {
		return nil, err
	}
	in := &s3.GetObjectInput{Bucket: &d.bucket, Key: &name}
	switch {
	case length == 0:
		if _, err := d.Stat(ctx, key); err != nil {
			return nil, err
		}
		return io.NopCloser(strings.NewReader("")), nil
	case length > 0:
		in.Range = aws.String(fmt.Sprintf("bytes=%d-%d", offset, offset+length-1))
	case offset > 0:
		in.Range = aws.String(fmt.Sprintf("bytes=%d-", offset))
	}
	out, err := d.client.GetObject(ctx, in)
	if err != nil {
		return nil, wrap(key, err)
	}
	return out.Body, nil
}

// Stat issues a HEAD request.
func (d *Driver) Stat(ctx context.Context, key string) (storage.Info, error) {
	name, err := d.name(key)
	if err != nil {
		return storage.Info{}, err
	}
	out, err := d.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &d.bucket, Key: &name})
	if err != nil {
		return storage.Info{}, wrap(key, err)
	}
	return storage.Info{Key: key, Size: aws.ToInt64(out.ContentLength), ModTime: aws.ToTime(out.LastModified)}, nil
}

// Move copies server-side, then deletes the source.
func (d *Driver) Move(ctx context.Context, src, dst string) error {
	defer servertiming.Start(ctx, "storage-move")()
	info, err := d.Stat(ctx, src)
	if err != nil {
		return err
	}
	srcName, _ := d.name(src)
	dstName, err := d.name(dst)
	if err != nil {
		return err
	}
	copySource := d.bucket + "/" + srcName
	if info.Size <= maxCopySize {
		_, err = d.client.CopyObject(ctx, &s3.CopyObjectInput{Bucket: &d.bucket, Key: &dstName, CopySource: &copySource})
	} else {
		err = d.copyMultipart(ctx, copySource, dstName, info.Size)
	}
	if err != nil {
		return wrap(src, err)
	}
	return d.Delete(ctx, src)
}

func (d *Driver) copyMultipart(ctx context.Context, copySource, dst string, size int64) (err error) {
	up, err := d.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: &d.bucket, Key: &dst})
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_, _ = d.client.AbortMultipartUpload(context.WithoutCancel(ctx), &s3.AbortMultipartUploadInput{
				Bucket: &d.bucket, Key: &dst, UploadId: up.UploadId,
			})
		}
	}()
	var parts []types.CompletedPart
	for num, off := int32(1), int64(0); off < size; num, off = num+1, off+copyPartSize {
		end := min(off+copyPartSize, size) - 1
		out, err := d.client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{
			Bucket:          &d.bucket,
			Key:             &dst,
			UploadId:        up.UploadId,
			PartNumber:      aws.Int32(num),
			CopySource:      &copySource,
			CopySourceRange: aws.String(fmt.Sprintf("bytes=%d-%d", off, end)),
		})
		if err != nil {
			return err
		}
		parts = append(parts, types.CompletedPart{ETag: out.CopyPartResult.ETag, PartNumber: aws.Int32(num)})
	}
	_, err = d.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &d.bucket, Key: &dst, UploadId: up.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	})
	return err
}

// Delete removes the object. S3 reports success for missing keys.
func (d *Driver) Delete(ctx context.Context, key string) error {
	name, err := d.name(key)
	if err != nil {
		return err
	}
	_, err = d.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &d.bucket, Key: &name})
	if isNotFound(err) {
		return nil
	}
	return err
}

// List pages through ListObjectsV2.
func (d *Driver) List(ctx context.Context, prefix string, fn func(storage.Info) error) error {
	if err := storage.ValidatePrefix(prefix); err != nil {
		return err
	}
	p := s3.NewListObjectsV2Paginator(d.client, &s3.ListObjectsV2Input{
		Bucket: &d.bucket,
		Prefix: aws.String(d.prefix + prefix),
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, o := range page.Contents {
			info := storage.Info{
				Key:     strings.TrimPrefix(aws.ToString(o.Key), d.prefix),
				Size:    aws.ToInt64(o.Size),
				ModTime: aws.ToTime(o.LastModified),
			}
			if err := fn(info); err != nil {
				return err
			}
		}
	}
	return nil
}

// Ping checks the bucket exists and the credentials can reach it.
func (d *Driver) Ping(ctx context.Context) error {
	_, err := d.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: &d.bucket})
	return err
}
