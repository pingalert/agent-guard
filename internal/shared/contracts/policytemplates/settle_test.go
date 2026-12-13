package policytemplates

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/policy"
)

func testID(r policy.SandboxTestResult) string { return r.Package + "." + r.Name }

func timedOut(results []policy.SandboxTestResult) []string {
	var names []string
	for _, r := range results {
		if r.Outcome == policy.TestTimeout {
			names = append(names, testID(r))
		}
	}
	return names
}

func mergeRetried(prev, retried []policy.SandboxTestResult) []policy.SandboxTestResult {
	byID := make(map[string]policy.SandboxTestResult, len(retried))
	for _, r := range retried {
		byID[testID(r)] = r
	}
	merged := make([]policy.SandboxTestResult, len(prev))
	for i, r := range prev {
		if again, ok := byID[testID(r)]; ok {
			r = again
		}
		merged[i] = r
	}
	return merged
}

func settlingRun(full func() ([]policy.SandboxTestResult, error), only func([]string) ([]policy.SandboxTestResult, error)) func() ([]policy.SandboxTestResult, error) {
	var last []policy.SandboxTestResult
	return func() ([]policy.SandboxTestResult, error) {
		if last == nil || len(timedOut(last)) == 0 {
			results, err := full()
			last = results
			return results, err
		}
		again, err := only(timedOut(last))
		if err != nil {
			return nil, err
		}
		last = mergeRetried(last, again)
		return last, nil
	}
}

func TestSettlingRunRetriesOnlyTheTimedOut(t *testing.T) {
	r := func(name, outcome string) policy.SandboxTestResult {
		return policy.SandboxTestResult{Package: "data.p", Name: name, Outcome: outcome}
	}
	pass, to, fail := policy.TestPass, policy.TestTimeout, policy.TestFail
	t.Run("the merged set comes back and each retry names only what timed out", func(t *testing.T) {
		fulls := 0
		var asked [][]string
		answers := [][]policy.SandboxTestResult{{r("test_b", pass), r("test_c", to)}, {r("test_c", pass)}}
		run := settlingRun(func() ([]policy.SandboxTestResult, error) {
			fulls++
			return []policy.SandboxTestResult{r("test_a", pass), r("test_b", to), r("test_c", to)}, nil
		}, func(names []string) ([]policy.SandboxTestResult, error) {
			asked = append(asked, names)
			return answers[len(asked)-1], nil
		})
		clock := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		got, err := runUntilSettled(run, 4*time.Minute, 10*time.Second, func() time.Time { return clock }, func(d time.Duration) { clock = clock.Add(d) })
		want := []policy.SandboxTestResult{r("test_a", pass), r("test_b", pass), r("test_c", pass)}
		if err != nil || fmt.Sprint(got) != fmt.Sprint(want) || fulls != 1 || fmt.Sprint(asked) != "[[data.p.test_b data.p.test_c] [data.p.test_c]]" {
			t.Fatalf("results %v error %v fulls %d asked %v", got, err, fulls, asked)
		}
	})
	t.Run("a retried fail replaces the timeout", func(t *testing.T) {
		run := settlingRun(func() ([]policy.SandboxTestResult, error) {
			return []policy.SandboxTestResult{r("test_a", pass), r("test_b", to)}, nil
		}, func([]string) ([]policy.SandboxTestResult, error) {
			return []policy.SandboxTestResult{r("test_b", fail)}, nil
		})
		if _, err := run(); err != nil {
			t.Fatal(err)
		}
		got, err := run()
		want := []policy.SandboxTestResult{r("test_a", pass), r("test_b", fail)}
		if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("results %v error %v want %v", got, err, want)
		}
	})
	t.Run("a run with no timeout is followed by a full run", func(t *testing.T) {
		fulls := 0
		run := settlingRun(func() ([]policy.SandboxTestResult, error) {
			fulls++
			return []policy.SandboxTestResult{r("test_a", pass)}, nil
		}, func([]string) ([]policy.SandboxTestResult, error) { t.Fatal("unexpected retry"); return nil, nil })
		for range 2 {
			if _, err := run(); err != nil {
				t.Fatal(err)
			}
		}
		if fulls != 2 {
			t.Fatalf("%d full runs, want 2", fulls)
		}
	})
	t.Run("an error from a retry comes back", func(t *testing.T) {
		boom := errors.New("boom")
		run := settlingRun(func() ([]policy.SandboxTestResult, error) { return []policy.SandboxTestResult{r("test_a", to)}, nil }, func([]string) ([]policy.SandboxTestResult, error) { return nil, boom })
		if _, err := run(); err != nil {
			t.Fatal(err)
		}
		if _, err := run(); !errors.Is(err, boom) {
			t.Fatalf("error %v, want boom", err)
		}
	})
	t.Run("timedOut leaves fails and errors alone", func(t *testing.T) {
		got := timedOut([]policy.SandboxTestResult{r("test_a", to), r("test_b", fail), r("test_c", pass), r("test_d", policy.TestError), r("test_e", to)})
		if fmt.Sprint(got) != "[data.p.test_a data.p.test_e]" {
			t.Fatalf("timedOut = %v", got)
		}
	})
}
