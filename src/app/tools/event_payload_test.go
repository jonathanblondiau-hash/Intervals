package tools

import (
	"encoding/json"
	"testing"
)

// Intervals.icu ignores fields it does not know, so a wrong name loses data silently.
func TestEventPayload_UsesIntervalsFieldNames(t *testing.T) {
	t.Parallel()

	load := 80.0

	body, err := json.Marshal(eventPayload{StartDateLocal: startOfDay("2026-01-02"), TrainingLoad: &load})
	if err != nil {
		t.Fatalf("marshaling payload: %v", err)
	}

	const want = `{"start_date_local":"2026-01-02T00:00:00","icu_training_load":80}`
	if string(body) != want {
		t.Fatalf("expected %s, got %s", want, body)
	}
}

func TestStartOfDay_Empty(t *testing.T) {
	t.Parallel()

	if got := startOfDay(""); got != "" {
		t.Fatalf("an update without a date must not send one, got %q", got)
	}
}
