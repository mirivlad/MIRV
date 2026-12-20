package protocol

import (
	"strings"
	"testing"
	"time"
)

func validSectionSnapshot(t *testing.T) Snapshot {
	t.Helper()
	snapshot, err := NewMinimalSnapshot("offline", "", "host-1", "0.5.0", "1.0.0", "linux", time.Unix(0, 0).UTC(), "")
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSectionValidationRejectsInvalidFacts(t *testing.T) {
	text := "ok"
	now := "2026-12-20T00:00:00Z"
	cases := []struct {
		name   string
		mutate func(*Snapshot)
	}{
		{
			name: "cpu missing sockets",
			mutate: func(snapshot *Snapshot) {
				snapshot.Sections.CPU = &CPUSection{}
			},
		},
		{
			name: "cpu negative cores",
			mutate: func(snapshot *Snapshot) {
				cores := -1
				snapshot.Sections.CPU = &CPUSection{Sockets: []CPUSocket{{Cores: &cores}}}
			},
		},
		{
			name: "bios invalid date",
			mutate: func(snapshot *Snapshot) {
				bad := "2026-13-01"
				snapshot.Sections.BIOS = &BIOSSection{ReleaseDate: &bad}
			},
		},
		{
			name: "nic non-UTC observation time",
			mutate: func(snapshot *Snapshot) {
				bad := "2026-12-20T00:00:00+03:00"
				snapshot.Sections.NICs = &[]NIC{{Name: &text, IPs: []NICIP{{Address: &text, ObservedAt: &bad}}}}
			},
		},
		{
			name: "nic missing ips array",
			mutate: func(snapshot *Snapshot) {
				snapshot.Sections.NICs = &[]NIC{{Name: &text}}
			},
		},
		{
			name: "monitor week out of range",
			mutate: func(snapshot *Snapshot) {
				week := 54
				snapshot.Sections.Monitors = &[]Monitor{{EDIDHash: &text, Week: &week}}
			},
		},
		{
			name: "software invalid source",
			mutate: func(snapshot *Snapshot) {
				bad := "pip"
				snapshot.Sections.Software = &SoftwareSection{Packages: []Package{{Name: &text, Source: &bad}}}
			},
		},
		{
			name: "peripheral invalid kind",
			mutate: func(snapshot *Snapshot) {
				bad := "camera"
				snapshot.Sections.Peripherals = &[]Peripheral{{Kind: &bad, Name: &text}}
			},
		},
		{
			name: "virtualization invalid type",
			mutate: func(snapshot *Snapshot) {
				bad := "mainframe"
				snapshot.Sections.Virtualization = &VirtualizationSection{VirtualizationType: &bad}
			},
		},
		{
			name: "text too long",
			mutate: func(snapshot *Snapshot) {
				long := strings.Repeat("a", 256)
				snapshot.Sections.System = &SystemSection{Model: &long}
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			snapshot := validSectionSnapshot(t)
			testCase.mutate(&snapshot)
			if err := snapshot.Validate(); err == nil {
				t.Fatal("invalid section facts accepted")
			}
		})
	}

	snapshot := validSectionSnapshot(t)
	snapshot.Sections.CPU = &CPUSection{
		Sockets: []CPUSocket{{Socket: &text, Cores: testIntPtr(4), FrequencyMHz: testFloatPtr(2500)}},
	}
	snapshot.Sections.NICs = &[]NIC{{Name: &text, IPs: []NICIP{{Address: &text, ObservedAt: &now}}}}
	snapshot.Sections.Software = &SoftwareSection{Packages: []Package{{Name: &text, Source: testStringPtr("dpkg")}}}
	if err := snapshot.Validate(); err != nil {
		t.Fatalf("valid section facts rejected: %v", err)
	}
}

func testIntPtr(value int) *int           { return &value }
func testFloatPtr(value float64) *float64 { return &value }
func testStringPtr(value string) *string  { return &value }
