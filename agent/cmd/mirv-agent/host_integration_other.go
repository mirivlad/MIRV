//go:build !linux

package main

import "github.com/mirivlad/MIRV/agent/internal/config"

func hostIntegrationRequested(string) bool { return false }

func refreshHostIntegration(string) error { return nil }

func ensureHostIntegration(config.Config) {}
