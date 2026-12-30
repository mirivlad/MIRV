// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

const snapshotObservationsMaxBytes = 3 << 20

type snapshotIdentifier struct {
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Strength  string `json:"strength"`
	SourceKey string `json:"source_key"`
}

type snapshotObservation struct {
	Kind        string               `json:"kind"`
	Facts       map[string]any       `json:"facts"`
	Identifiers []snapshotIdentifier `json:"identifiers"`
}

func snapshotString(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func snapshotMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func snapshotList(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func placeholderIdentifier(s string) bool {
	v := strings.ToUpper(strings.TrimSpace(s))
	if v == "" {
		return true
	}
	switch v {
	case "TO BE FILLED BY O.E.M.", "TO BE FILLED BY O.E.M", "TO BE FILLED BY OEM", "FILL BY OEM",
		"DEFAULT STRING", "NONE", "N/A", "NA", "UNKNOWN", "NOT SPECIFIED", "NOT AVAILABLE",
		"SYSTEM SERIAL NUMBER", "CHASSIS SERIAL NUMBER", "BASE BOARD SERIAL NUMBER", "BASEBOARD SERIAL NUMBER",
		"0", "NO ASSET TAG", "ASSET TAG", "INVALID", "NOT APPLICABLE", "OEM", "DEFAULT", "UNAVAILABLE", "NOT PRESENT":
		return true
	}
	var compact strings.Builder
	for _, r := range v {
		if r >= 'A' && r <= 'Z' {
			compact.WriteRune(r)
		} else if r >= '0' && r <= '9' {
			compact.WriteRune(r)
		}
	}
	c := compact.String()
	if c == "" {
		return true
	}
	switch c {
	case "TOBEFILLEDBYOEM", "FILLBYOEM", "DEFAULTSTRING", "NONE", "NA", "UNKNOWN", "NOTSPECIFIED",
		"NOTAVAILABLE", "SYSTEMSERIALNUMBER", "CHASSISSERIALNUMBER", "BASEBOARDSERIALNUMBER",
		"0", "NOASSETTAG", "ASSETTAG", "INVALID", "NOTAPPLICABLE", "OEM", "DEFAULT", "UNAVAILABLE",
		"NOTPRESENT", "SYSTEMSERIAL":
		return true
	}
	if len(c) >= 8 && strings.Trim(c, "0") == "" {
		return true
	}
	if len(c) >= 32 && strings.Trim(c, "F") == "" {
		return true
	}
	return false
}

func cleanIdentifier(s string) string {
	if strings.ContainsRune(s, 0) {
		return ""
	}
	s = strings.TrimSpace(s)
	if len(s) > 512 || placeholderIdentifier(s) {
		return ""
	}
	return s
}

func appendIdentifier(dst []snapshotIdentifier, kind, value, strength, source string) []snapshotIdentifier {
	if len(dst) >= 256 {
		return dst
	}
	value = cleanIdentifier(value)
	if value == "" || kind == "" || len(kind) > 64 || len(source) > 256 {
		return dst
	}
	for _, existing := range dst {
		if existing.Kind == kind && existing.Value == value && existing.Strength == strength {
			return dst
		}
	}
	return append(dst, snapshotIdentifier{Kind: kind, Value: value, Strength: strength, SourceKey: source})
}

func factCopy(dst map[string]any, src map[string]any, keys ...string) {
	for _, k := range keys {
		if v, ok := src[k]; ok && v != nil {
			if s, isStr := v.(string); isStr {
				if len(s) > 1024 {
					s = s[:1024]
				}
				if s != "" {
					dst[k] = s
				}
			} else {
				dst[k] = v
			}
		}
	}
}

func buildSnapshotObservations(data map[string]any) ([]snapshotObservation, []snapshotIdentifier, error) {
	sections := snapshotMap(data["sections"])
	host := snapshotMap(data["host"])
	system := snapshotMap(sections["system"])
	smbios := snapshotMap(sections["smbios"])
	osInfo := snapshotMap(sections["os"])
	virt := snapshotMap(sections["virtualization"])
	facts := map[string]any{
		"hostname": snapshotString(host["hostname"]), "collected_at": snapshotString(data["collected_at"]),
		"source": snapshotString(data["source"]),
	}
	if facts["hostname"] == "" {
		facts["hostname"] = snapshotString(system["hostname"])
	}
	if fqdn := snapshotString(host["fqdn"]); fqdn != "" {
		facts["fqdn"] = fqdn
	}
	if domain := snapshotString(host["domain"]); domain != "" {
		facts["domain"] = domain
	}
	factCopy(facts, system, "arch", "firmware_mode", "vendor", "model", "version")
	if manufacturer := snapshotString(smbios["manufacturer"]); manufacturer != "" {
		facts["manufacturer"] = manufacturer
	}
	if osName := snapshotString(osInfo["name"]); osName != "" {
		facts["os"] = osName
	}
	factCopy(facts, osInfo, "version", "build", "arch", "installation_id", "machine_id")
	factCopy(facts, virt, "hypervisor", "virtualization_type", "instance_id", "provider")
	if memory := snapshotMap(sections["memory"]); memory != nil {
		if total, ok := memory["total_bytes"]; ok && total != nil {
			facts["memory_total_bytes"] = total
		}
		facts["memory_modules"] = len(snapshotList(memory["modules"]))
	}
	ids := []snapshotIdentifier{}
	if serial := snapshotString(smbios["serial_number"]); serial != "" {
		ids = appendIdentifier(ids, "serial", serial, "strong", "sections.smbios.serial_number")
	}
	if uuid := snapshotString(smbios["uuid"]); uuid != "" && strings.Count(uuid, "-") == 4 {
		ids = appendIdentifier(ids, "uuid", uuid, "strong", "sections.smbios.uuid")
	}
	if tag := snapshotString(smbios["asset_tag"]); tag != "" {
		ids = appendIdentifier(ids, "asset_tag", tag, "weak", "sections.smbios.asset_tag")
	}
	if hn := snapshotString(facts["hostname"]); hn != "" {
		ids = appendIdentifier(ids, "hostname", hn, "weak", "host.hostname")
	}
	if fqdn := snapshotString(host["fqdn"]); fqdn != "" {
		ids = appendIdentifier(ids, "fqdn", fqdn, "weak", "host.fqdn")
	}
	if mid := snapshotString(osInfo["machine_id"]); mid != "" {
		ids = appendIdentifier(ids, "machine_id", mid, "weak", "sections.os.machine_id")
	}
	if iid := snapshotString(osInfo["installation_id"]); iid != "" {
		ids = appendIdentifier(ids, "installation_id", iid, "weak", "sections.os.installation_id")
	}
	for _, raw := range snapshotList(sections["nics"]) {
		nic := snapshotMap(raw)
		if nic == nil || snapshotVirtualNIC(nic) {
			continue
		}
		if mac := snapshotString(nic["permanent_mac"]); mac != "" {
			ids = appendIdentifier(ids, "mac", mac, "weak", "sections.nics.permanent_mac")
		} else if mac := snapshotString(nic["mac"]); mac != "" {
			ids = appendIdentifier(ids, "mac", mac, "weak", "sections.nics.mac")
		}
	}
	obs := []snapshotObservation{{Kind: "system", Facts: facts, Identifiers: ids}}
	strong := []snapshotIdentifier{}
	addStrong := func(kind, value string) {
		if value = cleanIdentifier(value); value != "" && kind != "" && len(strong) < 256 {
			for _, old := range strong {
				if old.Kind == kind && old.Value == value {
					return
				}
			}
			strong = append(strong, snapshotIdentifier{Kind: kind, Value: value, Strength: "strong"})
		}
	}
	for _, id := range ids {
		if id.Strength == "strong" {
			addStrong(id.Kind, id.Value)
		}
	}
	addComponent := func(name string, src map[string]any, factKeys []string, idDefs [][3]string) {
		if len(obs) >= 5000 || src == nil {
			return
		}
		f := map[string]any{"component": name}
		factCopy(f, src, factKeys...)
		cids := []snapshotIdentifier{}
		for _, d := range idDefs {
			val := snapshotString(src[d[0]])
			if val != "" {
				cids = appendIdentifier(cids, d[1], val, d[2], "sections."+name+"."+d[0])
				if d[2] == "strong" {
					addStrong(d[1], val)
				}
			}
		}
		if len(cids) == 0 && len(f) <= 1 {
			return
		}
		if encoded, err := json.Marshal(f); err != nil || len(encoded) > 65536 {
			return
		}
		obs = append(obs, snapshotObservation{Kind: "component", Facts: f, Identifiers: cids})
	}
	for _, raw := range snapshotList(sections["nics"]) {
		nic := snapshotMap(raw)
		if nic == nil || snapshotVirtualNIC(nic) {
			continue
		}
		addComponent("nic", nic, []string{"name", "mac", "permanent_mac", "type"},
			[][3]string{{"permanent_mac", "mac", "weak"}, {"mac", "mac", "weak"}, {"name", "name", "weak"}})
	}
	for _, raw := range snapshotList(sections["disks"]) {
		addComponent("disk", snapshotMap(raw), []string{"model", "serial_number", "asset_tag", "size_bytes", "media_type", "interface", "firmware"},
			[][3]string{{"serial_number", "serial", "strong"}, {"asset_tag", "asset_tag", "weak"}, {"model", "model", "weak"}})
	}
	if cpu := snapshotMap(sections["cpu"]); cpu != nil {
		for _, raw := range snapshotList(cpu["sockets"]) {
			addComponent("cpu", snapshotMap(raw), []string{"socket", "model", "vendor", "cores", "threads", "frequency_mhz", "serial_number", "asset_tag"},
				[][3]string{{"serial_number", "serial", "strong"}, {"asset_tag", "asset_tag", "weak"}, {"model", "model", "weak"}})
		}
	}
	if mem := snapshotMap(sections["memory"]); mem != nil {
		for _, raw := range snapshotList(mem["modules"]) {
			addComponent("memory_module", snapshotMap(raw), []string{"locator", "bank", "size_bytes", "type", "speed_mts", "manufacturer", "part_number", "serial_number", "asset_tag"},
				[][3]string{{"serial_number", "serial", "strong"}, {"asset_tag", "asset_tag", "weak"}, {"part_number", "part_number", "weak"}})
		}
	}
	for _, sec := range []string{"gpus", "monitors", "peripherals"} {
		for _, raw := range snapshotList(sections[sec]) {
			name := strings.TrimSuffix(sec, "s")
			if sec == "gpus" {
				name = "gpu"
			}
			addComponent(name, snapshotMap(raw), []string{"name", "kind", "model", "vendor", "manufacturer", "pci_id", "product_code", "serial_number", "asset_tag", "vbios_version", "edid_hash", "connector", "year", "week", "vid", "pid", "connected"},
				[][3]string{{"serial_number", "serial", "strong"}, {"asset_tag", "asset_tag", "weak"}, {"edid_hash", "edid_hash", "strong"}, {"name", "name", "weak"}, {"model", "model", "weak"}})
		}
	}
	for _, sec := range []string{"baseboard", "chassis"} {
		addComponent(sec, snapshotMap(sections[sec]), []string{"manufacturer", "product", "type", "version", "serial_number", "asset_tag"},
			[][3]string{{"serial_number", "serial", "strong"}, {"asset_tag", "asset_tag", "weak"}, {"product", "model", "weak"}})
	}
	return obs, strong, nil
}

func snapshotVirtualNIC(nic map[string]any) bool {
	if v, ok := nic["virtual"].(bool); ok && v {
		return true
	}
	name := strings.ToLower(strings.TrimSpace(snapshotString(nic["name"])))
	if name == "" {
		return false
	}
	if name == "lo" || name == "loopback" {
		return true
	}
	for _, prefix := range []string{
		"veth", "docker", "br-", "virbr", "vnet", "tun", "tap", "wg", "tailscale", "zt", "bond", "team",
		"vlan", "vxlan", "dummy", "cni", "flannel", "calico", "cilium", "kube", "podman", "lxcbr", "lxdbr",
		"isatap", "teredo", "pseudo", "vethernet", "vmware", "vbox", "hyper-v", "wsl",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	for _, fragment := range []string{"virtual", "docker", "veth", "vmware", "hyper-v", "loopback", "kernel debug", "wi-fi direct"} {
		if strings.Contains(name, fragment) {
			return true
		}
	}
	return false
}

func snapshotObservations(data map[string]any) (json.RawMessage, []snapshotIdentifier, error) {
	return snapshotObservationsLimit(data, snapshotObservationsMaxBytes)
}

func snapshotObservationsLimit(data map[string]any, limit int) (json.RawMessage, []snapshotIdentifier, error) {
	obs, strong, err := buildSnapshotObservations(data)
	if err != nil {
		return nil, nil, err
	}
	encoded, err := json.Marshal(obs)
	if err != nil {
		return nil, nil, err
	}
	if len(encoded) > limit {
		return nil, nil, fmt.Errorf("snapshot observations exceed %d bytes", limit)
	}
	return encoded, strong, nil
}
