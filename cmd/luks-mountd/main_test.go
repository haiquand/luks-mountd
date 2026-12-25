package main

import (
	"testing"
	"time"
)

func TestParseIdleSpindownDelay(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw      string
		want     time.Duration
		disabled bool
		wantErr  bool
	}{
		{"", 10 * time.Minute, false, false},
		{"600", 600 * time.Second, false, false},
		{"600s", 600 * time.Second, false, false},
		{"10m", 10 * time.Minute, false, false},
		{"0", 0, true, false},
		{"0s", 0, true, false},
		{"off", 0, true, false},
		{"OFF", 0, true, false},
		{"-10", 0, false, true},
		{"-5m", 0, false, true},
		{"abc", 0, false, true},
	}

	for _, tc := range cases {
		got, disabled, err := parseIdleSpindownDelay(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseIdleSpindownDelay(%q): expected error, got (%v, %v)", tc.raw, got, disabled)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseIdleSpindownDelay(%q): unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want || disabled != tc.disabled {
			t.Errorf("parseIdleSpindownDelay(%q) = (%v, %v), want (%v, %v)", tc.raw, got, disabled, tc.want, tc.disabled)
		}
	}
}
