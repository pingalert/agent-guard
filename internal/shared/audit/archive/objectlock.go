package archive

// the archive's Object Lock check. The bucket must be in COMPLIANCE mode with a default retention of at
// least the class's retention period, or the job refuses to start (objectLockRequired true) or warns and goes on
// (false: the local MinIO of compose, which has no Object Lock).

import (
	"errors"
	"fmt"
	"io"

	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

// ErrObjectLock marks a LockError: the bucket is readable and does not meet the requirement.
var ErrObjectLock = errors.New("object lock requirement not met")

// LockError names why the bucket fails the requirement, in a fixed word: not_configured, not_enabled,
// mode_not_compliance, no_default_retention or retention_too_short.
type LockError struct{ Reason string }

func (e *LockError) Error() string        { return "object lock: " + e.Reason }
func (e *LockError) Is(target error) bool { return target == ErrObjectLock }

// LockSource reads a bucket's Object Lock configuration (*object.Store does).
type LockSource interface {
	ObjectLockConfiguration() (object.LockConfig, error)
}

// SegmentDeleter removes every version of one segment object (*object.Store does).
type SegmentDeleter interface {
	DeleteAllVersions(tenantID, key string) error
}

// CheckObjectLock is nil when the bucket is in COMPLIANCE mode with a default retention of at least class's period;
// a *LockError otherwise; ErrUnavailable when the configuration could not be read (not a verdict on the bucket).
func CheckObjectLock(src LockSource, class RetentionClass) error {
	period, err := RetentionPeriod(class)
	if err != nil {
		return err
	}
	cfg, err := src.ObjectLockConfiguration()
	switch {
	case errors.Is(err, object.ErrObjectLockNotConfigured):
		return &LockError{Reason: "not_configured"}
	case err != nil:
		return ErrUnavailable
	case !cfg.Enabled:
		return &LockError{Reason: "not_enabled"}
	case cfg.Mode == "":
		return &LockError{Reason: "no_default_retention"}
	case cfg.Mode != "COMPLIANCE":
		return &LockError{Reason: "mode_not_compliance"}
	case cfg.RetentionDays() < int(period/day):
		return &LockError{Reason: "retention_too_short"}
	}
	return nil
}

// EnforceObjectLock runs CheckObjectLock. With required it returns the failure (a *LockError, or ErrUnavailable);
// without it a failure is one warning line on warn and nil, so a store without Object Lock still runs.
func EnforceObjectLock(src LockSource, class RetentionClass, required bool, warn io.Writer) error {
	err := CheckObjectLock(src, class)
	if err == nil || required {
		return err
	}
	reason := "unavailable"
	var le *LockError
	if errors.As(err, &le) {
		reason = le.Reason
	}
	fmt.Fprintf(warn, "audit-archive: warning: object lock not enforced (%s): objectLockRequired is false\n", reason)
	return nil
}
