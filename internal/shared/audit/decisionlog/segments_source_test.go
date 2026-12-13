package decisionlog

import (
	"errors"
	"testing"
)

// TestNormalizeRefusesAnUnknownSegmentsSource: segments_source is one of its three values or empty
// (NULL), as the column's CHECK (shared 0028) says; anything else is ErrInvalid before the insert, and an accepted
// value is kept as given.
func TestNormalizeRefusesAnUnknownSegmentsSource(t *testing.T) {
	for _, value := range []string{"", SegmentsSourceSegments, SegmentsSourceInstruction, SegmentsSourceNone} {
		e := validEntry()
		e.SegmentsSource = value
		got, err := normalize(e)
		if err != nil || got.SegmentsSource != value {
			t.Errorf("segments source %q: kept %q, err %v", value, got.SegmentsSource, err)
		}
	}
	for _, value := range []string{"sdk-auto", "caller", "Segments", "segments ", " none", "instructions", "blob"} {
		e := validEntry()
		e.SegmentsSource = value
		if _, err := normalize(e); !errors.Is(err, ErrInvalid) {
			t.Errorf("segments source %q: err = %v, want ErrInvalid", value, err)
		}
	}
	if ValidSegmentsSource("") {
		t.Fatal("the empty segments source is a value")
	}
	if !ValidSegmentsSource(SegmentsSourceSegments) || !ValidSegmentsSource(SegmentsSourceInstruction) || !ValidSegmentsSource(SegmentsSourceNone) {
		t.Fatal("a segments source of the closed set is refused")
	}
}
