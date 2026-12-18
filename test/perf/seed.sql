-- SPDX-License-Identifier: Apache-2.0
--
-- The data of TestPerfServerPaths (internal/app/perf_paths_test.go, docs/performance.md): a generic repository of
-- :files files in folders of 1,000 (d0000/f0000.bin ...), every tenth with a "build" property, and a Maven
-- repository of :maven_files files in the Maven layout (org/perf/lib0000/1.0/lib0000-1.0.jar ...). Each file has
-- a blob of its own with a SHA-1 and an MD5, as uploads record them. The rows are generated here in PostgreSQL in
-- a few statements, so 1M files take about a minute rather than 1M uploads; the blobs have no content in storage,
-- so the tests read only their metadata. The test replaces :generic, :maven, :files and :maven_files with numbers.

INSERT INTO blobs (digest, size, sha1, md5)
SELECT 'sha256:' || encode(sha256(('perf-' || g)::bytea), 'hex'), 1024 + g % 4096,
       md5('s' || g) || left(md5('t' || g), 8), md5('m' || g)
FROM generate_series(0, greatest(:files, :maven_files) - 1) g;

INSERT INTO artifacts (repository_id, path, blob_digest, size, created_at, updated_at, uploaded_by)
SELECT :generic, 'd' || lpad((g / 1000)::text, 4, '0') || '/f' || lpad((g % 1000)::text, 4, '0') || '.bin',
       'sha256:' || encode(sha256(('perf-' || g)::bytea), 'hex'), 1024 + g % 4096,
       now() - g * interval '1 second', now() - g * interval '1 second', 'perf'
FROM generate_series(0, :files - 1) g;

INSERT INTO artifacts (repository_id, path, blob_digest, size, created_at, updated_at, uploaded_by)
SELECT :maven, 'org/perf/lib' || lpad((g / 10)::text, 4, '0') || '/1.' || (g % 10) || '/lib' ||
           lpad((g / 10)::text, 4, '0') || '-1.' || (g % 10) || '.jar',
       'sha256:' || encode(sha256(('perf-' || g)::bytea), 'hex'), 1024 + g % 4096,
       now() - g * interval '1 second', now() - g * interval '1 second', 'perf'
FROM generate_series(0, :maven_files - 1) g;

INSERT INTO artifact_properties (artifact_id, key, value)
SELECT id, 'build', 'b' || substr(path, 2, 4) || substr(path, 7, 4)
FROM artifacts WHERE repository_id = :generic AND right(path, 5) = '0.bin';

-- seedPerf (internal/app/perf_paths_test.go) then runs VACUUM (ANALYZE) on each table, outside this transaction.
