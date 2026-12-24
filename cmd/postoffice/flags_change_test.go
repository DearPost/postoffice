package main

import (
	"strings"
	"testing"
	"time"
)

// The limits of changing and deleting an address (PROTOCOL.md, sections 6.8
// and 6.9).
func TestFlagsOfChangesAndDeletions(t *testing.T) {
	base := []string{"-domains", "a.test", "-api", "https://post.a.test", "-registration", "open"}
	o, err := parseFlags(base, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := o.config()
	if err != nil || cfg.MaxAddressChanges != 3 || cfg.DeletionDelay != 7*24*time.Hour {
		t.Fatalf("defaults: %d, %v, %v", cfg.MaxAddressChanges, cfg.DeletionDelay, err)
	}
	o, _ = parseFlags(append(base, "-address-changes", "-1", "-deletion-days", "30"), noEnv)
	if cfg, err = o.config(); err != nil || cfg.MaxAddressChanges != -1 || cfg.DeletionDelay != 30*24*time.Hour {
		t.Fatalf("set: %d, %v, %v", cfg.MaxAddressChanges, cfg.DeletionDelay, err)
	}
	for _, bad := range [][]string{{"-address-changes", "0"}, {"-address-changes", "-2"}, {"-deletion-days", "6"}, {"-deletion-days", "366"}} {
		o, _ = parseFlags(append(base, bad...), noEnv)
		if _, err := o.config(); err == nil || !strings.Contains(err.Error(), bad[0]) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	o, _ = parseFlags(base, func(n string) string {
		return map[string]string{"DEARPOST_ADDRESS_CHANGES": "5", "DEARPOST_DELETION_DAYS": "14"}[n]
	})
	if cfg, err = o.config(); err != nil || cfg.MaxAddressChanges != 5 || cfg.DeletionDelay != 14*24*time.Hour {
		t.Fatalf("environment: %d, %v, %v", cfg.MaxAddressChanges, cfg.DeletionDelay, err)
	}
}

// A device's registrations count for about a month (docs/limits.md).
func TestFlagOfDeviceWindow(t *testing.T) {
	base := []string{"-domains", "a.test", "-api", "https://post.a.test", "-registration", "open"}
	for _, c := range []struct {
		args []string
		want time.Duration
	}{{nil, 30 * 24 * time.Hour}, {[]string{"-device-window", "2160h"}, 90 * 24 * time.Hour}} {
		o, err := parseFlags(append(base, c.args...), noEnv)
		if err != nil {
			t.Fatal(err)
		}
		if cfg, err := o.config(); err != nil || cfg.DeviceWindow != c.want {
			t.Fatalf("%v: %v, %v", c.args, cfg.DeviceWindow, err)
		}
	}
}

// Changes on a person's own domains have a limit of their own (PROTOCOL.md,
// section 6.8), unlimited only where the other changes are too.
func TestFlagOfOwnDomainChanges(t *testing.T) {
	base := []string{"-domains", "a.test", "-api", "https://post.a.test", "-registration", "open"}
	o, err := parseFlags(base, noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err := o.config(); err != nil || cfg.MaxOwnDomainChanges != 10 {
		t.Fatalf("default: %d, %v", cfg.MaxOwnDomainChanges, err)
	}
	for _, ok := range [][]string{{"-own-domain-changes", "25"}, {"-own-domain-changes", "-1", "-address-changes", "-1"}} {
		o, _ = parseFlags(append(base, ok...), noEnv)
		if _, err := o.config(); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{{"-own-domain-changes", "0"}, {"-own-domain-changes", "-2"}, {"-own-domain-changes", "-1"}} {
		o, _ = parseFlags(append(base, bad...), noEnv)
		if _, err := o.config(); err == nil || !strings.Contains(err.Error(), bad[0]) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	o, _ = parseFlags(base, func(n string) string { return map[string]string{"DEARPOST_OWN_DOMAIN_CHANGES": "4"}[n] })
	if cfg, err := o.config(); err != nil || cfg.MaxOwnDomainChanges != 4 {
		t.Fatalf("environment: %d, %v", cfg.MaxOwnDomainChanges, err)
	}
}
