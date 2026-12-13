package events

import "time"

func backoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 13 {
		return time.Hour
	}
	d := time.Second << (attempt - 1)
	if d > time.Hour {
		return time.Hour
	}
	return d
}

func retryOutcome(attempts, ceiling int) (int, time.Duration, bool) {
	next := attempts + 1
	return next, backoff(next), next >= ceiling
}
