package bench

import "testing"

// TestReport runs the default lifecycle and prints the timing + size reports.
func TestReport(t *testing.T) {
	s, err := RunDefault()
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	t.Log("\n" + s.Engine.Report())
	t.Log("\n" + s.Engine.SizeReport(s.Pri, s.Pub, s.Aud))
}
