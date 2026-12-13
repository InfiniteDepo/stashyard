-- SPDX-License-Identifier: Apache-2.0

-- The latest content scan of each package archive, by blob digest: shared by every repository holding the file.
CREATE TABLE archive_scans (
    digest     text PRIMARY KEY,
    scanner    text NOT NULL,
    findings   jsonb NOT NULL DEFAULT '[]',
    -- Why the archive could not be scanned (over the limits, unsafe or unreadable); empty when it was.
    skipped    text NOT NULL DEFAULT '',
    scanned_at timestamptz NOT NULL DEFAULT now(),
    -- The last failed background rescan, which delays the next one.
    attempted_at timestamptz
);

-- Image scans share the code: an image is never skipped.
ALTER TABLE image_scans ADD COLUMN skipped text NOT NULL DEFAULT '';
