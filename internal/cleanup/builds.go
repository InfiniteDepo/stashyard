// SPDX-License-Identifier: Apache-2.0

package cleanup

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Build retention (ADR 0022) deletes old builds by the global buildRetention setting, on the machinery of
// repository cleanup: a pure plan (builds.PlanRetention), a preview of it, conditional deletes, artifacts through
// the batched delete into the trash, one run at a time and the same schedules.

// BuildRunJobKind runs build retention; payload BuildRunPayload.
const BuildRunJobKind = "cleanup.builds"

// BuildSystemActor is the audit actor of scheduled build retention runs.
const BuildSystemActor = "system:build-retention"

// buildUniqueKey keeps one build retention run queued or running.
const buildUniqueKey = "build-retention"

// Protection reasons of artifacts a deleted build produced.
const (
	// ProtectPinned keeps an artifact another build or a virtual repository release still pins.
	ProtectPinned = "pinned"
	// ProtectKeepRule keeps an artifact a keep rule of its repository's cleanup policy covers.
	ProtectKeepRule = "keepRule"
	// ProtectReplica keeps an artifact of a replica, which its home site's cleanup manages.
	ProtectReplica = "replica"
	// ProtectNotProduced keeps an artifact the build lists but did not upload: one its recorder did not upload, or
	// uploaded well before recording the build.
	ProtectNotProduced = "notProduced"
)

// producedGrace is how long before recording a build its recorder may have uploaded an artifact the build produced.
const producedGrace = 24 * time.Hour

// BuildRunPayload is the payload of a BuildRunJobKind job.
type BuildRunPayload struct {
	Trigger string `json:"trigger"`
	Actor   string `json:"actor"`
}

// BuildRunRecord is one build retention run. Builds counts the deleted builds; Deleted, Trashed and Bytes their
// artifacts; Skipped the builds and artifacts that changed since planning.
type BuildRunRecord struct {
	RunRecord
	Builds int `json:"builds"`
}

// BuildArtifact is an artifact a build retention run deletes, with its repository.
type BuildArtifact struct {
	Repository string `json:"repository"`
	Candidate
	repo *repo.Repository
}

// buildPlan is a build retention plan with the artifacts of the deleted builds.
type buildPlan struct {
	*builds.RetentionPlan
	// pins are the artifacts each planned build pins, by build id, for the conditional delete.
	pins      map[int64][]builds.Pin
	artifacts []BuildArtifact
	protected map[string]int
}

// listBuilds returns every build, without artifacts.
func (s *Service) listBuilds(ctx context.Context) ([]*builds.Build, error) {
	if s.builds == nil {
		return nil, nil
	}
	var all []*builds.Build
	var before int64
	const page = 1000
	for {
		list, err := s.builds.List(ctx, "", before, page)
		if err != nil {
			return nil, err
		}
		all = append(all, list...)
		if len(list) < page {
			return all, nil
		}
		before = list[len(list)-1].ID
	}
}

// keptByPolicy reports whether a keep rule of a repository's cleanup policy covers path: the first rule matching
// it, or the default, is a keep rule. A path no rule matches without a default is not kept by a rule.
func keptByPolicy(p *repo.CleanupPolicy, path string) bool {
	if p == nil {
		return false
	}
	for i := range p.Rules {
		if p.Rules[i].Matches(path) {
			return p.Rules[i].Action == repo.CleanupKeep
		}
	}
	return p.Default != nil && p.Default.Action == repo.CleanupKeep
}

// ruleLabel names a build retention rule where artifact cleanup names a repository rule (trash, audit log).
func ruleLabel(rule string) string { return "buildRetention: " + rule }

func (s *Service) planBuilds(ctx context.Context, q db.Conn, p *repo.BuildRetention) (*buildPlan, error) {
	all, err := s.listBuilds(ctx)
	if err != nil {
		return nil, err
	}
	plan := &buildPlan{RetentionPlan: builds.PlanRetention(p, all, s.now()), pins: map[int64][]builds.Pin{},
		protected: map[string]int{}}
	if len(plan.Delete) == 0 {
		return plan, nil
	}
	ids := make([]int64, len(plan.Delete))
	byID := map[int64]*builds.RetentionCandidate{}
	for i := range plan.Delete {
		c := &plan.Delete[i]
		ids[i], byID[c.Build.ID] = c.Build.ID, c
	}
	repos, err := s.repos.List(ctx)
	if err != nil {
		return nil, err
	}
	repoByID := map[int64]*repo.Repository{}
	for _, rp := range repos {
		repoByID[rp.ID] = rp
	}
	// Each pin with the artifact it pins if that still holds the content the build recorded.
	rows, err := q.Query(ctx, `SELECT i.build_id, i.repository_id, i.path, i.blob_digest, a.id, a.size, a.updated_at,
			coalesce(a.purl, ''), a.legal_hold, a.release_refs, coalesce(a.uploaded_by, ''), a.created_at
		FROM build_artifacts i LEFT JOIN artifacts a ON a.repository_id = i.repository_id AND a.path = i.path
			AND a.blob_digest = i.blob_digest
		WHERE i.build_id = ANY($1) ORDER BY i.repository_id, i.path, i.build_id`, ids)
	if err != nil {
		return nil, err
	}
	type pinned struct {
		build  *builds.RetentionCandidate
		repoID int64
		art    *Item
		refs   int
		// by and created are who uploaded the artifact and when.
		by      string
		created time.Time
	}
	var list []pinned
	for rows.Next() {
		var pn pinned
		var buildID int64
		var pin builds.Pin
		var id, size *int64
		var updated, created *time.Time
		var by *string
		var purl *string
		var hold *bool
		var refs *int
		if err := rows.Scan(&buildID, &pin.RepositoryID, &pin.Path, &pin.Digest, &id, &size, &updated, &purl, &hold,
			&refs, &by, &created); err != nil {
			rows.Close()
			return nil, err
		}
		plan.pins[buildID] = append(plan.pins[buildID], pin)
		pn.build, pn.repoID = byID[buildID], pin.RepositoryID
		if id != nil {
			pn.art = &Item{ID: *id, Path: pin.Path, Digest: pin.Digest, Size: *size, Updated: *updated, PURL: *purl,
				Hold: *hold}
			pn.refs, pn.by, pn.created = *refs, *by, *created
		}
		list = append(list, pn)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The pins the plan lifts from each artifact, and whether a build deleting its artifacts produced it.
	lifted := map[int64]int{}
	for _, pn := range list {
		if pn.art != nil {
			lifted[pn.art.ID]++
		}
	}
	seen := map[int64]bool{}
	for _, pn := range list {
		if pn.art == nil || !pn.build.DeleteArtifacts || seen[pn.art.ID] {
			continue
		}
		seen[pn.art.ID] = true
		rp := repoByID[pn.repoID]
		reason := ""
		if rp == nil || rp.Kind == repo.Virtual {
			continue // deleted meanwhile; virtual repositories hold no artifacts
		}
		b := pn.build.Build
		switch {
		case rp.IsReplica():
			reason = ProtectReplica
		case pn.by != b.CreatedBy || pn.created.Before(b.CreatedAt.Add(-producedGrace)):
			// Recording a build needs only deploy on what it lists, not delete: delete only its own uploads.
			reason = ProtectNotProduced
		case pn.art.Hold:
			reason = ProtectLegalHold
		case pn.refs > lifted[pn.art.ID]:
			reason = ProtectPinned
		case keptByPolicy(rp.Cleanup, pn.art.Path):
			reason = ProtectKeepRule
		}
		if reason != "" {
			plan.protected[reason]++
			continue
		}
		plan.artifacts = append(plan.artifacts, BuildArtifact{Repository: rp.Name, repo: rp, Candidate: Candidate{
			Item: *pn.art, Rule: ruleLabel(pn.build.Rule),
			Reason: fmt.Sprintf("produced by build %s #%s", pn.build.Name, pn.build.Number)}})
	}
	slices.SortFunc(plan.artifacts, func(a, b BuildArtifact) int {
		return cmp.Or(strings.Compare(a.Repository, b.Repository), strings.Compare(a.Path, b.Path))
	})
	return plan, nil
}

// BuildPreview is a dry run of build retention: the builds the next run would delete and their artifacts.
type BuildPreview struct {
	GeneratedAt time.Time            `json:"generatedAt"`
	Policy      *repo.BuildRetention `json:"policy"`
	*builds.RetentionPlan
	// Candidates lists the builds to delete, up to the requested limit.
	Candidates []builds.RetentionCandidate `json:"candidates"`
	// Artifacts and Bytes are what the plan deletes of the builds' artifacts (with deleteArtifacts), into the
	// trash; Protected counts those it keeps, by reason.
	Artifacts int            `json:"artifacts"`
	Bytes     int64          `json:"bytes"`
	Protected map[string]int `json:"protected"`
	// FreedBytes is the storage freed when the trash retention ends, as in a cleanup preview.
	FreedBytes int64 `json:"freedBytes"`
	// ArtifactCandidates lists the artifacts to delete, up to the requested limit.
	ArtifactCandidates []BuildArtifact `json:"artifactCandidates"`
	Truncated          bool            `json:"truncated"`
}

// PreviewBuilds plans a build retention run of draft (the saved setting when nil) without changing anything.
func (s *Service) PreviewBuilds(ctx context.Context, draft *repo.BuildRetention, limit int) (*BuildPreview, error) {
	policy := draft
	if policy == nil {
		policy = s.retention()
	} else if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", httpx.ErrBadRequest, err)
	}
	plan, err := s.planBuilds(ctx, s.pool, policy)
	if err != nil {
		return nil, err
	}
	del := make([]Candidate, len(plan.artifacts))
	for i, a := range plan.artifacts {
		del[i] = a.Candidate
	}
	freed, err := freedBytes(ctx, s.pool, del)
	if err != nil {
		return nil, err
	}
	out := &BuildPreview{GeneratedAt: s.now().UTC(), Policy: policy, RetentionPlan: plan.RetentionPlan,
		Candidates: plan.Delete, Artifacts: len(del), Protected: plan.protected, FreedBytes: freed,
		ArtifactCandidates: plan.artifacts}
	for _, c := range del {
		out.Bytes += c.Size
	}
	if limit > 0 && len(out.Candidates) > limit {
		out.Candidates, out.Truncated = out.Candidates[:limit], true
	}
	if limit > 0 && len(out.ArtifactCandidates) > limit {
		out.ArtifactCandidates, out.Truncated = out.ArtifactCandidates[:limit], true
	}
	if out.Candidates == nil {
		out.Candidates = []builds.RetentionCandidate{}
	}
	if out.ArtifactCandidates == nil {
		out.ArtifactCandidates = []BuildArtifact{}
	}
	return out, nil
}

// RunBuilds applies the build retention setting now. Only one run happens at a time across the cluster: if another
// node is running one, RunBuilds returns (nil, nil). Without a setting it does nothing.
func (s *Service) RunBuilds(ctx context.Context, trigger, actor string) (*BuildRunRecord, error) {
	policy := s.retention()
	if policy == nil || s.builds == nil {
		return nil, nil
	}
	var rec *BuildRunRecord
	acquired, err := db.TryLock(ctx, s.pool, db.LockKey(buildUniqueKey), func(ctx context.Context, conn *pgxpool.Conn) error {
		var err error
		rec, err = s.runBuilds(ctx, conn, policy, trigger, actor)
		return err
	})
	if err != nil || !acquired {
		return nil, err
	}
	return rec, nil
}

func (s *Service) runBuilds(ctx context.Context, conn *pgxpool.Conn, policy *repo.BuildRetention, trigger, actor string) (*BuildRunRecord, error) {
	rec := &BuildRunRecord{RunRecord: RunRecord{Trigger: trigger, Actor: actor, State: "running"}}
	if err := conn.QueryRow(ctx, `INSERT INTO build_retention_runs (trigger, actor) VALUES ($1, $2)
		RETURNING id, started_at`, trigger, actor).Scan(&rec.ID, &rec.StartedAt); err != nil {
		return nil, err
	}
	runErr := s.executeBuilds(ctx, conn, policy, rec)
	rec.State = "succeeded"
	if runErr != nil {
		rec.State, rec.Error = "failed", runErr.Error()
	}
	// Record the outcome even if the job's context ended.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := conn.QueryRow(fctx, `UPDATE build_retention_runs SET state = $2, finished_at = now(), builds = $3,
		deleted = $4, trashed = $5, skipped = $6, bytes = $7, error = $8 WHERE id = $1 RETURNING finished_at`, rec.ID,
		rec.State, rec.Builds, rec.Deleted, rec.Trashed, rec.Skipped, rec.Bytes, rec.Error).Scan(&rec.FinishedAt); err != nil && runErr == nil {
		runErr = err
	}
	if s.audit != nil {
		s.audit.Record(fctx, audit.Entry{Actor: actor, Action: "buildRetention.run", Target: "builds",
			Success: runErr == nil, Details: map[string]any{"run": rec.ID, "trigger": trigger, "builds": rec.Builds,
				"trashed": rec.Trashed, "skipped": rec.Skipped, "bytes": rec.Bytes, "error": rec.Error}})
	}
	s.log.Info("build retention run finished", "run", rec.ID, "trigger", trigger, "state", rec.State,
		"builds", rec.Builds, "trashed", rec.Trashed, "skipped", rec.Skipped, "bytes", rec.Bytes)
	return rec, runErr
}

func (s *Service) executeBuilds(ctx context.Context, conn *pgxpool.Conn, policy *repo.BuildRetention, rec *BuildRunRecord) error {
	plan, err := s.planBuilds(ctx, conn, policy)
	if err != nil {
		return err
	}
	for _, c := range plan.Delete {
		deleted, err := s.builds.DeleteUnchanged(ctx, c.Build, plan.pins[c.Build.ID], func(tx pgx.Tx) error {
			if s.audit == nil {
				return nil
			}
			return s.audit.RecordTx(ctx, tx, audit.Entry{Actor: rec.Actor, Action: "build.delete",
				Target: c.Name + "/" + c.Number, Success: true, Details: map[string]any{"rule": c.Rule,
					"reason": c.Reason, "run": rec.ID, "artifacts": c.Build.Count}})
		})
		if err != nil {
			return err
		}
		if deleted {
			rec.Builds++
		} else {
			rec.Skipped++
		}
	}
	// Then the artifacts of the deleted builds, a repository at a time. The delete is conditional on each being
	// unchanged and unpinned, so the artifacts of a build that was skipped stay.
	for start := 0; start < len(plan.artifacts); {
		rp := plan.artifacts[start].repo
		end := start
		for end < len(plan.artifacts) && plan.artifacts[end].repo == rp {
			end++
		}
		_, retention := rp.Cleanup.TrashFor(rp.Kind)
		if retention == 0 {
			retention = repo.DefaultTrashRetention.Std()
		}
		for b := start; b < end; b += batchSize {
			batch := make([]Candidate, 0, batchSize)
			for _, a := range plan.artifacts[b:min(b+batchSize, end)] {
				batch = append(batch, a.Candidate)
			}
			// Always into the trash: retention never deletes an artifact for good at once.
			deleted, bytes, err := s.deleteBatch(ctx, conn, rp, &rec.RunRecord, batch, true, retention)
			if err != nil {
				return err
			}
			rec.Trashed += len(deleted)
			rec.Bytes += bytes
			rec.Skipped += len(batch) - len(deleted)
		}
		start = end
	}
	return nil
}

// dispatchBuilds enqueues the scheduled build retention run if it is due (Dispatch).
func (s *Service) dispatchBuilds(ctx context.Context, now time.Time) error {
	policy := s.retention()
	if policy == nil || s.builds == nil {
		_, err := s.pool.Exec(ctx, "DELETE FROM build_retention_schedule")
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		due, err := claimDue(ctx, tx, buildSchedule, true, policy.Schedule, now)
		if err != nil || due.IsZero() {
			return err
		}
		if now.Sub(due) > policy.Schedule.Period() {
			s.log.Info("skipped missed build retention run", "due", due)
			return nil
		}
		_, _, err = jobs.Enqueue(ctx, tx, BuildRunJobKind, BuildRunPayload{Trigger: TriggerSchedule,
			Actor: BuildSystemActor}, jobs.EnqueueOptions{UniqueKey: buildUniqueKey})
		return err
	})
}

// RunBuildsJob is the handler of BuildRunJobKind jobs.
func (s *Service) RunBuildsJob(ctx context.Context, j jobs.Job) error {
	var p BuildRunPayload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return jobs.Permanent(err)
	}
	if _, err := s.RunBuilds(ctx, p.Trigger, p.Actor); err != nil {
		return jobs.Permanent(err) // recorded in the run history; the next scheduled run tries again
	}
	return nil
}

// BuildRuns returns the most recent build retention runs, newest first.
func (s *Service) BuildRuns(ctx context.Context, limit int) ([]BuildRunRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, trigger, actor, state, started_at, finished_at, builds, deleted, trashed,
		skipped, bytes, error FROM build_retention_runs ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (BuildRunRecord, error) {
		var r BuildRunRecord
		err := row.Scan(&r.ID, &r.Trigger, &r.Actor, &r.State, &r.StartedAt, &r.FinishedAt, &r.Builds, &r.Deleted,
			&r.Trashed, &r.Skipped, &r.Bytes, &r.Error)
		return r, err
	})
}
