package intelligence

import "testing"

// TestClassifyAppleCVEKernelMemoryVerbNounCrossing is the adversarial pair for the verb x noun
// rewrite of the kernel-disclosure arm. The corpus is DERIVED, not invented: it is every distinct
// (component, impact, description) row in data/intel/cve.db (4157 rows, advisory corpus at
// source_rev cf58cbf8) whose impact names kernel memory or kernel state, with the category each row
// is stored under.
//
// The single intentional move is CVE-2026-84622 ("read UNINITIALIZED kernel memory"), which the old
// six-literal arm missed and the generic "root privileges" arm stole as privilege_escalation. Every
// other row is a negative guard: if the widened arm steals a corruption/write/already-have-kernel-RW
// row, this test fails. A whole-ledger differential over all 4157 rows showed exactly 3 rows moving
// (the three version-rows of CVE-2026-84622) and no other category change.
func TestClassifyAppleCVEKernelMemoryVerbNounCrossing(t *testing.T) {
	cases := []struct {
		component    string
		impact       string
		description  string
		wantCategory string
		wantClass    string
	}{
		{component: "Kernel", impact: "A local attacker may be able to determine kernel memory layout", description: "An information disclosure issue was addressed with improved private data redaction for log entries.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "A local user may be able to cause unexpected system termination or read kernel memory", description: "A buffer overflow was addressed with improved input validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "A local user may be able to cause unexpected system termination or read kernel memory", description: "A race condition was addressed with additional validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "A local user may be able to cause unexpected system termination or read kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "AppleRAID", impact: "A local user may be able to read kernel memory", description: "A buffer overflow was addressed with improved bounds checking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "SMB", impact: "A local user may be able to read kernel memory", description: "A race condition was addressed with improved locking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Audio", impact: "A malicious app may be able to read kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "WebContentFilter", impact: "A malicious app may be able to read kernel memory", description: "This issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "GPU Drivers", impact: "An app may be able to cause unexpected system termination or read kernel memory", description: "An out-of-bounds read was addressed with improved input validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "IOMobileFrameBuffer", impact: "An app may be able to cause unexpected system termination or read kernel memory", description: "An out-of-bounds read was addressed with improved input validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "IOSurfaceAccelerator", impact: "An app may be able to cause unexpected system termination or read kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or read kernel memory", description: "An out-of-bounds read was addressed with improved input validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "cd9660", impact: "An app may be able to cause unexpected system termination or read kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "udf", impact: "An app may be able to cause unexpected system termination or read kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "IOHIDFamily", impact: "An app may be able to determine kernel memory layout", description: "A logging issue was addressed with improved data redaction.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to determine kernel memory layout", description: "An information disclosure issue was addressed with improved memory management.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to determine kernel memory layout", description: "A memory initialization issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "AVEVideoEncoder", impact: "An app may be able to disclose kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Disk Images", impact: "An app may be able to disclose kernel memory", description: "The issue was addressed with improved bounds checks.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "File System", impact: "An app may be able to disclose kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "GPU Drivers", impact: "An app may be able to disclose kernel memory", description: "The issue was addressed with improved bounds checks.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "IOSkywalkFamily", impact: "An app may be able to disclose kernel memory", description: "A memory corruption issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to disclose kernel memory", description: "An information leakage was addressed with additional validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to disclose kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to disclose kernel memory", description: "A logging issue was addressed with improved data redaction.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to disclose kernel memory", description: "An information disclosure issue was addressed with improved memory management.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to disclose kernel memory", description: "An out-of-bounds read was addressed with improved input validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to disclose kernel memory", description: "This issue was addressed with improved redaction of sensitive information.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "WebContentFilter", impact: "An app may be able to disclose kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "WebDAV", impact: "An app may be able to disclose kernel memory", description: "A memory initialization issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "IOSurfaceAccelerator", impact: "An app may be able to leak sensitive kernel state", description: "An information leakage was addressed with additional validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to leak sensitive kernel state", description: "This issue was addressed with improved redaction of sensitive information.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to leak sensitive kernel state", description: "The issue was addressed with improved input sanitization.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to leak sensitive kernel state", description: "A logging issue was addressed with improved data redaction.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to leak sensitive kernel state", description: "This issue was addressed with improved authentication.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to leak sensitive kernel state", description: "An information disclosure issue was addressed by removing the vulnerable code.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to leak sensitive kernel state", description: "A race condition was addressed with improved locking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An app may be able to leak sensitive kernel state", description: "An information disclosure issue was addressed with improved private data redaction for log entries.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "mDNSResponder", impact: "An app may be able to leak sensitive kernel state", description: "This issue was addressed with improved authentication.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "GPU Drivers", impact: "An attacker may be able to cause unexpected system termination or read kernel memory", description: "An out-of-bounds read issue was addressed with improved input validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "ppp", impact: "An attacker may be able to cause unexpected system termination or read kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An attacker with user privileges may be able to read kernel memory", description: "A type confusion issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "Connecting to a malicious NFS server may disclose kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "SMB", impact: "Connecting to a malicious SMB share may disclose kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "exFAT", impact: "Mounting a maliciously crafted exFAT volume may cause unexpected system termination or kernel memory disclosure", description: "An out-of-bounds write issue was addressed with improved bounds checking.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "exFAT", impact: "Mounting a maliciously crafted exFAT volume may cause unexpected system termination or kernel memory disclosure", description: "An out-of-bounds read issue was addressed with improved input validation.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "AppleFDEKeyStore", impact: "A local attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "A buffer overflow was addressed with improved size validation.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "A local attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "A malicious application may be able to cause unexpected system termination or write kernel memory", description: "A memory corruption issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "A remote attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "afpfs", impact: "A remote attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "A buffer overflow was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "mDNSResponder", impact: "A remote attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "A use after free issue was addressed with improved memory management.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "APFS", impact: "A remote user may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "HFS", impact: "A remote user may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "A remote user may be able to cause unexpected system termination or corrupt kernel memory", description: "A race condition was addressed with improved locking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "A remote user may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "SMB", impact: "A remote user may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Apple Neural Engine", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "GPU Drivers", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "An out-of-bounds write issue was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "HFS", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "IOGPUFamily", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "IOMobileFrameBuffer", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "An out-of-bounds access issue was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "IOSurface", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "A use-after-free issue was addressed with improved memory management.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "A use after free issue was addressed with improved memory management.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "This issue was addressed with improved input validation.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "An out-of-bounds write issue was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "A double free issue was addressed with improved memory management.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "A use-after-free issue was addressed with improved memory management.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "A race condition was addressed with improved state handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Pro Res", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "SMB", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Wi-Fi", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Xsan", impact: "An app may be able to cause unexpected system termination or corrupt kernel memory", description: "A buffer overflow issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "APFS", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "An out-of-bounds write issue was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "ASP TCP", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "An out-of-bounds write issue was addressed with improved input validation.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "HFS", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "A buffer overflow was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "IOGPUFamily", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "An out-of-bounds write issue was addressed with improved input validation.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "IOKit", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "A race condition was addressed with improved state handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "A use after free issue was addressed with improved memory management.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "The issue was addressed with improved input sanitization.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "An out-of-bounds write issue was addressed with improved input validation.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "A memory corruption vulnerability was addressed with improved locking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "An out-of-bounds write issue was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "quarantine", impact: "An app may be able to cause unexpected system termination or write kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Wi-Fi", impact: "An attacker in physical proximity may be able to cause an out-of-bounds read in kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "memory safety"},
		{component: "HFS", impact: "An attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Pro Res", impact: "An attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "The issue was addressed with improved input sanitization.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "WebContentFilter", impact: "An attacker may be able to cause unexpected system termination or corrupt kernel memory", description: "An out-of-bounds write was addressed with improved input validation.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app with arbitrary kernel read and write capability may be able to bypass Pointer Authentication", description: "An authorization issue was addressed with improved state management.", wantCategory: "memory_corruption", wantClass: "pointer authentication bypass"},
		{component: "dyld", impact: "An attacker with arbitrary read and write capability may be able to bypass Pointer Authentication", description: "A logic issue was addressed with improved checks.", wantCategory: "memory_corruption", wantClass: "pointer authentication bypass"},
		{component: "Kernel", impact: "An attacker with arbitrary kernel read and write capability may be able to bypass kernel memory protections. Apple is aware of a report that this issue may have been exploited.", description: "A memory corruption issue was addressed with improved validation.", wantCategory: "memory_corruption", wantClass: "memory safety"},
		{component: "RTKit", impact: "An attacker with arbitrary kernel read and write capability may be able to bypass kernel memory protections. Apple is aware of a report that this issue may have been exploited.", description: "A memory corruption issue was addressed with improved validation.", wantCategory: "memory_corruption", wantClass: "memory safety"},
		{component: "afpfs", impact: "Connecting to a malicious AFP server may corrupt kernel memory", description: "The issue was addressed with improved memory handling.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "Connecting to a malicious NFS server may cause unexpected system termination or corrupt kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "Connecting to a malicious NFS server may cause unexpected system termination or corrupt kernel memory", description: "An integer overflow was addressed with improved input validation.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "Connecting to a malicious NFS server may lead to kernel memory corruption", description: "A buffer overflow was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "memory safety"},
		{component: "Kernel", impact: "Connecting to a malicious NFS server may lead to kernel memory corruption", description: "A use-after-free issue was addressed with improved memory management.", wantCategory: "memory_corruption", wantClass: "memory safety"},
		{component: "SMB", impact: "Connecting to a malicious SMB server may cause unexpected system termination or corrupt kernel memory", description: "An out-of-bounds access issue was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "SMB", impact: "Connecting to a malicious SMB server may lead to kernel memory corruption", description: "An out-of-bounds write issue was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "memory safety"},
		{component: "Disk Images", impact: "Mounting a maliciously crafted disk image may cause unexpected system termination or corrupt kernel memory", description: "A buffer overflow was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "HFS", impact: "Mounting a maliciously crafted disk image may cause unexpected system termination or corrupt kernel memory", description: "An out-of-bounds read was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "HFS", impact: "Mounting a maliciously crafted disk image may cause unexpected system termination or corrupt kernel memory", description: "A buffer overflow was addressed with improved bounds checking.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "Mounting a maliciously crafted disk image may cause unexpected system termination or corrupt kernel memory", description: "A memory corruption issue was addressed by removing the vulnerable code.", wantCategory: "memory_corruption", wantClass: "kernel memory corruption"},
		{component: "Kernel", impact: "An app with root privileges may be able to read uninitialized kernel memory", description: "A memory initialization issue was addressed with improved memory handling.", wantCategory: "information_disclosure", wantClass: "kernel memory disclosure"},
		{component: "Kernel", impact: "An attacker that has already achieved kernel code execution may be able to bypass kernel memory protections", description: "The issue was addressed with improved memory handling.", wantCategory: "privilege_escalation", wantClass: "kernel"},
	}
	for _, tc := range cases {
		gotCat, gotClass := classifyAppleCVE(tc.component, tc.impact, tc.description)
		if gotCat != tc.wantCategory || gotClass != tc.wantClass {
			t.Errorf("classifyAppleCVE(%q, %q) = %q/%q, want %q/%q",
				tc.component, tc.impact, gotCat, gotClass, tc.wantCategory, tc.wantClass)
		}
	}
}

// TestClassifyAppleCVEKernelDisclosureIgnoresFixDescription pins the input scoping. Apple's fix
// description routinely says "A memory corruption issue was addressed"; matching the disclosure
// guards against the joined component+impact+description haystack let that fix noun veto a
// disclosure capability and moved 31 stored kernel-disclosure rows to memory_corruption in the
// whole-ledger differential.
func TestClassifyAppleCVEKernelDisclosureIgnoresFixDescription(t *testing.T) {
	cat, class := classifyAppleCVE("Kernel", "An app may be able to disclose kernel memory",
		"A memory corruption issue was addressed with improved validation. An out-of-bounds write was addressed.")
	if cat != "information_disclosure" || class != "kernel memory disclosure" {
		t.Fatalf("fix-description nouns leaked into the capability crossing: got %q/%q", cat, class)
	}
}

// TestContainsWordAnyRejectsSubstringMatches is the opposite-edge test for the word-boundary verb
// helper: "thread"/"spread" must never satisfy "read", "rewrite" must never satisfy "write", and a
// hyphenated compound ("read-only") is a different word, not the verb.
func TestContainsWordAnyRejectsSubstringMatches(t *testing.T) {
	for _, s := range []string{"a thread may be able to", "spread across kernel memory", "rewrite the entry", "read-only mapping"} {
		if containsWordAny(s, "read", "write") {
			t.Errorf("containsWordAny matched inside a word: %q", s)
		}
	}
	for _, s := range []string{"may be able to read kernel memory", "write kernel memory", "(read)"} {
		if !containsWordAny(s, "read", "write") {
			t.Errorf("containsWordAny missed a whole word: %q", s)
		}
	}
	// Plurals are distinct tokens, which is why appleCVEKernelMemoryDisclosure passes them
	// explicitly instead of relying on prefix containment.
	if containsWordAny("reads kernel memory", "read") {
		t.Error("containsWordAny treated a plural as its singular")
	}
	if !containsWordAny("reads kernel memory", "reads") {
		t.Error("containsWordAny missed the explicit plural token")
	}
}
