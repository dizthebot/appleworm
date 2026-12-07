package labresources

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type TartBaseRefresh struct {
	MacOSVersion       string
	Build              string
	SIPOffBase         string
	SIPOffFallbackBase string
	SIPOnBase          string
}

type ProtectedTartBaseRegistration struct {
	Name         string
	MacOSVersion string
	Build        string
	SIP          string
	Role         string
	Notes        string
}

func RegisterProtectedTartBaseFile(path string, registration ProtectedTartBaseRegistration) (string, error) {
	resolved, data, err := readConfig(path)
	if err != nil {
		return "", err
	}
	out, err := RegisterProtectedTartBaseYAML(data, registration)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(resolved, out, 0o644); err != nil {
		return "", fmt.Errorf("write registered Tart base to lab resources %s: %w", resolved, err)
	}
	return resolved, nil
}

func RegisterProtectedTartBaseYAML(data []byte, registration ProtectedTartBaseRegistration) ([]byte, error) {
	registration.Name = strings.TrimSpace(registration.Name)
	registration.MacOSVersion = strings.TrimSpace(registration.MacOSVersion)
	registration.Build = strings.TrimSpace(registration.Build)
	registration.SIP = strings.ToLower(strings.TrimSpace(registration.SIP))
	registration.Role = strings.ToLower(strings.TrimSpace(registration.Role))
	registration.Notes = strings.TrimSpace(registration.Notes)
	if registration.Name == "" || registration.MacOSVersion == "" || registration.Build == "" {
		return nil, errors.New("Tart base name, macOS version, and build are required")
	}
	if registration.SIP != "on" && registration.SIP != "off" {
		return nil, errors.New("Tart base SIP metadata must be on or off")
	}
	if registration.Role != "cve-victim" {
		return nil, errors.New("independent protected Tart base registration requires role cve-victim")
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse lab resources YAML: %w", err)
	}
	root := documentMapping(&doc)
	if root == nil {
		return nil, errors.New("lab resources YAML root must be a mapping")
	}
	tart := ensureMappingValue(root, "tart")
	protectedBases := sequenceScalarValues(ensureSequenceValue(tart, "protected_bases"))
	protectedBases = append(protectedBases, registration.Name)
	setSequenceValues(ensureSequenceValue(tart, "protected_bases"), protectedBases)
	upsertTartBase(ensureSequenceValue(tart, "bases"), registration.Name, registration.MacOSVersion,
		registration.Build, registration.SIP, registration.Role, registration.Notes)

	return encodeValidatedLabResources(&doc, "registered")
}

// encodeValidatedLabResources serializes an edited document and re-validates the result exactly as Load
// does, so a mutation that would leave the inventory invalid is rejected before anything is written.
func encodeValidatedLabResources(doc *yaml.Node, verb string) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode %s Tart base YAML: %w", verb, err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close %s Tart base YAML encoder: %w", verb, err)
	}
	var parsed Resources
	if err := yaml.Unmarshal(buf.Bytes(), &parsed); err != nil {
		return nil, fmt.Errorf("parse %s Tart base YAML: %w", verb, err)
	}
	if err := parsed.ResolveDynamicTartBasesFromHost(); err != nil {
		return nil, fmt.Errorf("resolve dynamic Tart bases for %s Tart base YAML: %w", verb, err)
	}
	if err := parsed.Validate(); err != nil {
		return nil, fmt.Errorf("validate %s Tart base YAML: %w", verb, err)
	}
	return buf.Bytes(), nil
}

// UnregisterProtectedTartBaseFile is the inverse of RegisterProtectedTartBaseFile: it drops one registered
// role=cve-victim guest from tart.bases and tart.protected_bases so the host-reaper census can `tart delete`
// it (tart-guard refuses to delete anything still protected).
func UnregisterProtectedTartBaseFile(path, name string) (string, error) {
	resolved, data, err := readConfig(path)
	if err != nil {
		return "", err
	}
	out, err := UnregisterProtectedTartBaseYAML(data, name)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(resolved, out, 0o644); err != nil {
		return "", fmt.Errorf("write unregistered Tart base to lab resources %s: %w", resolved, err)
	}
	return resolved, nil
}

// UnregisterProtectedTartBaseYAML removes exactly one registered role=cve-victim base. Managed SIP roles are
// refused by the role check, and a configured selected base is refused by Validate (protected_bases must
// keep including it), so the selected verification pair can never be unregistered through this path.
func UnregisterProtectedTartBaseYAML(data []byte, name string) ([]byte, error) {
	name = strings.TrimSpace(name)
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse lab resources YAML: %w", err)
	}
	root := documentMapping(&doc)
	if name == "" || root == nil {
		return nil, errors.New("Tart base name and a mapping lab resources YAML root are required")
	}
	tart := mappingValue(root, "tart")
	bases := mappingValue(tart, "bases")
	if bases == nil || bases.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("Tart base %q is not registered in tart.bases", name)
	}
	kept, found := bases.Content[:0:0], false
	for _, item := range bases.Content {
		if item.Kind == yaml.MappingNode && strings.TrimSpace(mappingScalar(item, "name")) == name {
			if role := strings.ToLower(strings.TrimSpace(mappingScalar(item, "role"))); role != "cve-victim" {
				return nil, fmt.Errorf("Tart base %q has role %q; only role cve-victim bases can be unregistered", name, role)
			}
			found = true
			continue
		}
		kept = append(kept, item)
	}
	if !found {
		return nil, fmt.Errorf("Tart base %q is not registered in tart.bases", name)
	}
	bases.Content = kept
	if protected := mappingValue(tart, "protected_bases"); protected != nil && protected.Kind == yaml.SequenceNode {
		var remaining []string
		for _, value := range sequenceScalarValues(protected) {
			if strings.TrimSpace(value) != name {
				remaining = append(remaining, value)
			}
		}
		setSequenceValues(protected, remaining)
	}
	return encodeValidatedLabResources(&doc, "unregistered")
}

func RefreshTartBasesFile(path string, refresh TartBaseRefresh) (string, error) {
	resolved, data, err := readConfig(path)
	if err != nil {
		return "", err
	}
	out, err := RefreshTartBasesYAML(data, refresh)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(resolved, out, 0o644); err != nil {
		return "", fmt.Errorf("write refreshed lab resources %s: %w", resolved, err)
	}
	return resolved, nil
}

func RefreshTartBasesYAML(data []byte, refresh TartBaseRefresh) ([]byte, error) {
	refresh.MacOSVersion = strings.TrimSpace(refresh.MacOSVersion)
	refresh.Build = strings.TrimSpace(refresh.Build)
	refresh.SIPOffBase = strings.TrimSpace(refresh.SIPOffBase)
	refresh.SIPOffFallbackBase = strings.TrimSpace(refresh.SIPOffFallbackBase)
	refresh.SIPOnBase = strings.TrimSpace(refresh.SIPOnBase)
	if refresh.MacOSVersion == "" || refresh.Build == "" || refresh.SIPOffBase == "" || refresh.SIPOnBase == "" {
		return nil, errors.New("macOS version, build, SIP-off base, and SIP-on base are required")
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse lab resources YAML: %w", err)
	}
	root := documentMapping(&doc)
	if root == nil {
		return nil, errors.New("lab resources YAML root must be a mapping")
	}
	tart := ensureMappingValue(root, "tart")
	dynamicManaged := yamlUsesDynamicManagedSIPBases(tart)
	if dynamicManaged {
		removeMappingKey(tart, "sip_off_base")
		removeMappingKey(tart, "sip_on_base")
	} else {
		setScalarValue(tart, "sip_off_base", refresh.SIPOffBase)
		setScalarValue(tart, "sip_on_base", refresh.SIPOnBase)
	}
	// Preserve an existing SIP-off fallback base if the refresh doesn't supply one.
	if refresh.SIPOffFallbackBase == "" {
		if v := mappingValue(tart, "sip_off_fallback_base"); v != nil {
			refresh.SIPOffFallbackBase = strings.TrimSpace(v.Value)
		}
	} else {
		setScalarValue(tart, "sip_off_fallback_base", refresh.SIPOffFallbackBase)
	}
	bases := ensureSequenceValue(tart, "bases")

	protectedBases := sequenceScalarValues(ensureSequenceValue(tart, "protected_bases"))
	if dynamicManaged {
		protectedBases = pruneManagedProtectedTartBaseNames(protectedBases, bases)
		pruneManagedTartBaseYAML(tart)
	} else {
		protectedBases = append(protectedBases, refresh.SIPOffBase, refresh.SIPOnBase)
	}
	if refresh.SIPOffFallbackBase != "" {
		protectedBases = append(protectedBases, refresh.SIPOffFallbackBase)
	}

	// Managed SIP bases (verify-sipoff / sip-dependent-verify) are host-build-specific.
	// When refreshing to a new host-exact pair, evict stale managed bases from
	// protected_bases so they do not remain protected after deletion.
	selected := map[string]bool{
		refresh.SIPOffBase: true,
		refresh.SIPOnBase:  true,
	}
	if refresh.SIPOffFallbackBase != "" {
		selected[refresh.SIPOffFallbackBase] = true
	}
	filtered := make([]string, 0, len(protectedBases))
	for _, name := range protectedBases {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if selected[name] || !managedProtectedTartBase(name, bases) {
			filtered = append(filtered, name)
		}
	}
	if !dynamicManaged {
		protectedBases = filtered
	}
	setSequenceValues(ensureSequenceValue(tart, "protected_bases"), protectedBases)

	protected := make(map[string]bool, len(protectedBases))
	for _, name := range protectedBases {
		protected[strings.TrimSpace(name)] = true
	}
	if dynamicManaged {
		pruneUnselectedManagedTartBases(bases, protected)
	} else {
		pruneUnselectedManagedTartBases(bases, protected)
		upsertTartBase(bases, refresh.SIPOffBase, refresh.MacOSVersion, refresh.Build, "off", "verify-sipoff", "Explicit SIP-off throwaway-clone base for panic-class reachability; SIP-off artifact, not package-ready for SIP-dependent claims.")
		upsertTartBase(bases, refresh.SIPOnBase, refresh.MacOSVersion, refresh.Build, "on", "sip-dependent-verify", "SIP + Gatekeeper assessments + authenticated root enabled; guest-agent-drivable.")
	}
	// Ensure the fallback base remains protected but do not overwrite its metadata if it already exists.
	if refresh.SIPOffFallbackBase != "" {
		protected[refresh.SIPOffFallbackBase] = true
		if !tartBaseExists(bases, refresh.SIPOffFallbackBase) {
			upsertTartBase(bases, refresh.SIPOffFallbackBase, "", "", "off", "sip-off-fallback", "Known-good SIP-off fallback base used when the host-exact SIP-off base is unhealthy; version skew is recorded in verify-vm artifacts.")
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, fmt.Errorf("encode refreshed lab resources YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close refreshed lab resources YAML encoder: %w", err)
	}
	var parsed Resources
	if err := yaml.Unmarshal(buf.Bytes(), &parsed); err != nil {
		return nil, fmt.Errorf("parse refreshed lab resources YAML: %w", err)
	}
	if dynamicManaged {
		if err := parsed.ResolveDynamicTartBases(refresh.MacOSVersion, refresh.Build); err != nil {
			return nil, fmt.Errorf("resolve dynamic Tart bases for refreshed lab resources YAML: %w", err)
		}
	}
	if err := parsed.Validate(); err != nil {
		return nil, fmt.Errorf("validate refreshed lab resources YAML: %w", err)
	}
	return buf.Bytes(), nil
}

func yamlUsesDynamicManagedSIPBases(tart *yaml.Node) bool {
	managed := mappingValue(tart, "managed_sip_bases")
	if managed == nil || managed.Kind != yaml.MappingNode {
		return false
	}
	source := strings.ToLower(strings.TrimSpace(mappingScalar(managed, "source")))
	return source != ""
}

func removeMappingKey(m *yaml.Node, key string) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	out := m.Content[:0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			continue
		}
		out = append(out, m.Content[i], m.Content[i+1])
	}
	m.Content = out
}

func pruneManagedProtectedTartBaseNames(values []string, bases *yaml.Node) []string {
	managed := map[string]bool{}
	for _, item := range bases.Content {
		if item.Kind != yaml.MappingNode || !managedTartBaseEntry(item) {
			continue
		}
		if name := strings.TrimSpace(mappingScalar(item, "name")); name != "" {
			managed[name] = true
		}
	}
	var out []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || managed[value] {
			continue
		}
		out = append(out, value)
	}
	return out
}

func pruneManagedTartBaseYAML(tart *yaml.Node) {
	bases := mappingValue(tart, "bases")
	if bases == nil || bases.Kind != yaml.SequenceNode {
		return
	}
	out := bases.Content[:0]
	for _, item := range bases.Content {
		if item.Kind == yaml.MappingNode && managedTartBaseEntry(item) {
			continue
		}
		out = append(out, item)
	}
	bases.Content = out
}

func documentMapping(doc *yaml.Node) *yaml.Node {
	if doc == nil {
		return nil
	}
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		return documentMapping(doc.Content[0])
	}
	if doc.Kind == yaml.MappingNode {
		return doc
	}
	return nil
}

func ensureMappingValue(m *yaml.Node, key string) *yaml.Node {
	if v := mappingValue(m, key); v != nil {
		if v.Kind != yaml.MappingNode {
			v.Kind = yaml.MappingNode
			v.Tag = "!!map"
			v.Value = ""
			v.Content = nil
		}
		return v
	}
	k := scalarNode(key)
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	m.Content = append(m.Content, k, v)
	return v
}

func ensureSequenceValue(m *yaml.Node, key string) *yaml.Node {
	if v := mappingValue(m, key); v != nil {
		if v.Kind != yaml.SequenceNode {
			v.Kind = yaml.SequenceNode
			v.Tag = "!!seq"
			v.Value = ""
			v.Content = nil
		}
		return v
	}
	k := scalarNode(key)
	v := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	m.Content = append(m.Content, k, v)
	return v
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func setScalarValue(m *yaml.Node, key, value string) {
	if v := mappingValue(m, key); v != nil {
		v.Kind = yaml.ScalarNode
		v.Tag = "!!str"
		v.Value = value
		v.Content = nil
		return
	}
	m.Content = append(m.Content, scalarNode(key), scalarNode(value))
}

func setSequenceValues(seq *yaml.Node, values []string) {
	seq.Kind = yaml.SequenceNode
	seq.Tag = "!!seq"
	seq.Value = ""
	seq.Content = nil
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		seq.Content = append(seq.Content, scalarNode(value))
	}
}

func sequenceScalarValues(seq *yaml.Node) []string {
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return nil
	}
	values := make([]string, 0, len(seq.Content))
	for _, item := range seq.Content {
		if item.Kind == yaml.ScalarNode {
			values = append(values, item.Value)
		}
	}
	return values
}

func pruneUnselectedManagedTartBases(seq *yaml.Node, selected map[string]bool) {
	out := seq.Content[:0]
	for _, item := range seq.Content {
		if item.Kind != yaml.MappingNode {
			out = append(out, item)
			continue
		}
		name := strings.TrimSpace(mappingScalar(item, "name"))
		if selected[name] || !managedTartBaseEntry(item) {
			out = append(out, item)
		}
	}
	seq.Content = out
}

func managedTartBaseEntry(item *yaml.Node) bool {
	role := strings.ToLower(strings.TrimSpace(mappingScalar(item, "role")))
	switch role {
	case "verify-sipoff", "sip-dependent-verify":
		return true
	}
	return false
}

// managedProtectedTartBase reports whether a protected base name corresponds to a
// managed SIP role entry in the bases list. CVE-victim entries are intentionally
// not managed here so historical variant targets stay protected across refreshes.
func managedProtectedTartBase(name string, bases *yaml.Node) bool {
	for _, item := range bases.Content {
		if item.Kind != yaml.MappingNode {
			continue
		}
		if strings.TrimSpace(mappingScalar(item, "name")) != name {
			continue
		}
		return managedTartBaseEntry(item)
	}
	return false
}

func mappingScalar(m *yaml.Node, key string) string {
	if v := mappingValue(m, key); v != nil && v.Kind == yaml.ScalarNode {
		return v.Value
	}
	return ""
}

func tartBaseExists(seq *yaml.Node, name string) bool {
	for _, item := range seq.Content {
		if item.Kind == yaml.MappingNode {
			if v := mappingValue(item, "name"); v != nil && strings.TrimSpace(v.Value) == name {
				return true
			}
		}
	}
	return false
}

func upsertTartBase(seq *yaml.Node, name, version, build, sip, role, notes string) {
	var entry *yaml.Node
	for _, item := range seq.Content {
		if item.Kind == yaml.MappingNode {
			if v := mappingValue(item, "name"); v != nil && strings.TrimSpace(v.Value) == name {
				entry = item
				break
			}
		}
	}
	if entry == nil {
		entry = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		seq.Content = append(seq.Content, entry)
	}
	setScalarValue(entry, "name", name)
	setScalarValue(entry, "macos_version", version)
	setScalarValue(entry, "build", build)
	setScalarValue(entry, "sip", sip)
	setScalarValue(entry, "role", role)
	setScalarValue(entry, "status", "protected")
	// A refresh can rebuild a VM under the same name. Guest login proof belongs
	// to the image bytes, so a new registration must never inherit it.
	setScalarValue(entry, "aqua_verified", "false")
	mappingValue(entry, "aqua_verified").Tag = "!!bool"
	setScalarValue(entry, "notes", notes)
}

func scalarNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}
