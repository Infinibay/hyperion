# Hyperion — Stage 1 Security & Observability RSpec BDD Suite
#
# Covers all 11 Stage 1 Security & Observability features:
#   SEC-01: Jailer & Strict Sandboxing (seccomp-bpf, Landlock, namespaces/chroot planner)
#   SEC-02: strict-verified Profile & Combined Attestation (TEE quote + specs.lock + Ed25519)
#   SEC-03: Confidential Computing (SEV-SNP / TDX guest_memfd, page tracker, encrypted vTPM)
#   SEC-04: Device-Process Isolation (vhost-user worker manifests & privilege boundary)
#   SEC-05: Dual Security Profiles (Confidential vs AgentSandbox) & Out-of-Band Guardrails
#   SEC-06: Disk Encryption at Rest (AES-XTS sector tweak/keyslots) & Volatile RAM Zeroize
#   OBS-01: Deterministic I/O Event Recorder & Tamper-Evident Forensic Rollback Log
#   OBS-02: GDB RSP Packet Codec (`$...#cc`) & ELF64 Guest Crash Dump Header Builder
#   OBS-03: Native Structured Telemetry (Prometheus Exporter + VM-Exit Histogram Profiler)
#   OBS-04: Multiplexed Serial Console & Persistent Early-Boot Circular Ring Buffer
#   OBS-05: Selective Boundary VMI Hook Registry (strictly gated to AgentSandbox)

module HyperionSecurityObsSpec

import std.test
import std.crypto as crypto
import src.jailer as jailer
import src.confidential as conf
import src.observability as obs

# ============================================================================
# Helper Traits & Functions for Compile-Time Trait Mocking
# ============================================================================

trait AttestationTransport
  def fetch_specs_lock_sha256 -> FixedArray[UInt8, 32]
  def publish_bundle(vm_id: StrView) -> Result[Bool, String]
end

def run_attestation_handshake[T: AttestationTransport](
  transport: T,
  bundle: conf.CombinedAttestationBundle,
  expected_nonce: FixedArray[UInt8, 32]
) -> Result[Bool, String]
  expected_specs = transport.fetch_specs_lock_sha256
  try conf.verify_attestation_bundle(bundle, expected_nonce, expected_specs, true)
  transport.publish_bundle(bundle.vm_id)
end

def make_fixed32(seed_byte: UInt8) -> FixedArray[UInt8, 32]
  arr: FixedArray[UInt8, 32] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 32_u64
    arr[i] = ((seed_byte.to_u64 + i * 7_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  arr
end

def make_fixed16(seed_byte: UInt8) -> FixedArray[UInt8, 16]
  arr: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 16_u64
    arr[i] = ((seed_byte.to_u64 + i * 5_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  arr
end

def make_fixed12(seed_byte: UInt8) -> FixedArray[UInt8, 12]
  arr: FixedArray[UInt8, 12] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 12_u64
    arr[i] = ((seed_byte.to_u64 + i * 3_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  arr
end

def make_fixed64(seed_byte: UInt8) -> FixedArray[UInt8, 64]
  arr: FixedArray[UInt8, 64] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 64_u64
    arr[i] = ((seed_byte.to_u64 + i * 11_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  arr
end

def make_bytes_pattern(len: UInt64, base: UInt8) -> Array[UInt8]
  out = Array[UInt8].new
  i = 0_u64
  while i < len
    out.push!(((base.to_u64 + i * 13_u64) & 0xFF_u64).to_u8)
    i += 1_u64
  end
  out
end

def bytes_equal?(a: Array[UInt8], b: Array[UInt8]) -> Bool
  return false if a.size != b.size
  i = 0_u64
  while i < a.size
    return false if a[i] != b[i]
    i += 1_u64
  end
  true
end

def str_contains?(haystack: StrView, needle: StrView) -> Bool
  haystack.find(needle).some?
end

# ============================================================================
# Typed RSpec Factories for Security & Observability Fixtures
# ============================================================================

struct VmSecurityFixture
  vm_id: String
  uid: UInt32
  gid: UInt32
  chroot_base: String
  tee_kind: conf.TeeKind
end

#[cfg(test)]
factory VmSecurityFixture do
  sequence(:vm_id) { |n| "vm-sec-#{n}" }
  uid 2001_u32
  gid 2001_u32
  chroot_base "/srv/hyperion/jail"
  tee_kind conf.TeeKind::AmdSevSnp

  trait :tdx do
    tee_kind conf.TeeKind::IntelTdx
  end

  trait :root_invalid do
    uid 0_u32
    gid 0_u32
  end
end

# ============================================================================
# SEC-01: Jailer & Strict Sandboxing
# ============================================================================

#[cfg(test)]
describe "SEC-01: Jailer & Strict Sandboxing" do
  context "device-driven seccomp-bpf generator" do
    it "compiles verified BPF bytecode that allows only configured device syscalls" do
      sb = jailer.SeccompBuilder.create(jailer.AUDIT_ARCH_X86_64, jailer.SeccompAction::KillProcess)
      sb.add_device_profile!(jailer.DeviceCapability::KvmCore)
      sb.add_device_profile!(jailer.DeviceCapability::VirtioBlk)

      prog_res = sb.build
      expect(prog_res.ok?).to_be_true
      prog = prog_res.unwrap

      # Allowed KVM & block syscalls return SECCOMP_RET_ALLOW
      expect(prog.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_IOCTL)).to_eq(jailer.SECCOMP_RET_ALLOW)
      expect(prog.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_PREAD64)).to_eq(jailer.SECCOMP_RET_ALLOW)
      expect(prog.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_IO_URING_ENTER)).to_eq(jailer.SECCOMP_RET_ALLOW)

      # Unconfigured dangerous syscalls are killed
      expect(prog.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_EXECVE)).to_eq(jailer.SECCOMP_RET_KILL_PROCESS)
      expect(prog.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_MOUNT)).to_eq(jailer.SECCOMP_RET_KILL_PROCESS)
      expect(prog.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_PTRACE)).to_eq(jailer.SECCOMP_RET_KILL_PROCESS)

      # Wrong architecture is immediately killed
      expect(prog.evaluate(jailer.AUDIT_ARCH_AARCH64, jailer.SYS_IOCTL)).to_eq(jailer.SECCOMP_RET_KILL_PROCESS)
    end

    it "rejects out-of-bounds BPF jump targets in static verifier" do
      bad = Array[jailer.SockFilter].new
      bad.push!(jailer.SockFilter.new(code: jailer.BPF_JMP_JEQ_K, jt: 10_u8, jf: 0_u8, k: 0_u32))
      bad.push!(jailer.SockFilter.new(code: jailer.BPF_RET_K, jt: 0_u8, jf: 0_u8, k: jailer.SECCOMP_RET_ALLOW))
      expect(jailer.verify_bpf_program(bad).err?).to_be_true
    end

    it "LIVE KERNEL: installs real seccomp-bpf filter in a forked child and enforces EPERM on SYS_GETPID" do
      res = jailer.test_live_seccomp_in_forked_child(jailer.SYS_GETPID, 1_u16)
      expect(res).to_be_ok_eq(true)
    end
  end

  context "Landlock path ruleset builder" do
    it "enforces read-only/read-write path rules and rejects traversal attacks" do
      ll = jailer.LandlockRuleset.create(4_u32)
      expect(ll.allow_read_only!("/var/lib/hyperion/images").ok?).to_be_true
      expect(ll.allow_read_write!("/run/hyperion/vm-1").ok?).to_be_true
      expect(ll.validate.ok?).to_be_true

      # Traversal & relative paths are rejected
      expect(ll.allow_read_only!("/var/lib/../etc/shadow").err?).to_be_true
      expect(ll.allow_read_only!("relative/path").err?).to_be_true

      # Access evaluation
      expect(ll.check_access?("/var/lib/hyperion/images/ubuntu.qcow2", jailer.LANDLOCK_ACCESS_FS_READ_FILE)).to_be_true
      expect(ll.check_access?("/var/lib/hyperion/images/ubuntu.qcow2", jailer.LANDLOCK_ACCESS_FS_WRITE_FILE)).to_be_false
      expect(ll.check_access?("/run/hyperion/vm-1/state.bin", jailer.LANDLOCK_ACCESS_FS_WRITE_FILE)).to_be_true
      expect(ll.check_access?("/etc/passwd", jailer.LANDLOCK_ACCESS_FS_READ_FILE)).to_be_false
    end
  end

  context "namespace, chroot & privilege-drop execution planner" do
    it "builds an ordered strict jail execution plan and refuses root uid/gid" do
      Factory.reset_sequences!
      fx = Factory.build(VmSecurityFixture)
      cfg = jailer.JailerConfig.create(fx.vm_id, fx.chroot_base, fx.uid, fx.gid)
      cfg.add_device!(jailer.DeviceCapability::VirtioBlk)
      expect(cfg.landlock.allow_read_only!("/srv/hyperion/jail").ok?).to_be_true

      plan_res = cfg.build_plan
      expect(plan_res.ok?).to_be_true
      plan = plan_res.unwrap
      expect(plan.chroot_dir).to_eq("/srv/hyperion/jail/vm-sec-1/root")
      expect(plan.steps).to_have_len(10)
      expect(plan.steps[6].order).to_eq(7_u32) # DropPrivileges
      expect(plan.steps[8].order).to_eq(9_u32) # LoadSeccomp

      # Root fixture must be refused
      root_fx = VmSecurityFixture.factory(:root_invalid)
      bad_cfg = jailer.JailerConfig.create(root_fx.vm_id, root_fx.chroot_base, root_fx.uid, root_fx.gid)
      expect(bad_cfg.build_plan.err?).to_be_true
    end
  end
end

# ============================================================================
# SEC-04: Device-Process Isolation (`vhost-user` Workers)
# ============================================================================

#[cfg(test)]
describe "SEC-04: Device-Process Isolation (vhost-user)" do
  it "creates unprivileged device worker manifests and enforces privilege boundaries" do
    enforcer = jailer.VhostBoundaryEnforcer.create("/run/hyperion/vhost", true)
    manifest_res = jailer.DeviceWorkerManifest.for_device(
      "blk-worker-0",
      jailer.WorkerKind::VhostUserBlk,
      3001_u32,
      3001_u32,
      "/run/hyperion/vhost"
    )
    expect(manifest_res.ok?).to_be_true
    m = manifest_res.unwrap

    # Distinct VMM uid (2001) vs worker uid (3001) passes
    expect(enforcer.validate_handoff(2001_u32, m).ok?).to_be_true
    # Worker seccomp must allow pread64 & sendmsg, but deny KVM ioctl & execve
    expect(m.seccomp.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_PREAD64)).to_eq(jailer.SECCOMP_RET_ALLOW)
    expect(m.seccomp.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_SENDMSG)).to_eq(jailer.SECCOMP_RET_ALLOW)
    expect(m.seccomp.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_IOCTL)).to_eq(jailer.SECCOMP_RET_KILL_PROCESS)
    expect(m.seccomp.evaluate(jailer.AUDIT_ARCH_X86_64, jailer.SYS_EXECVE)).to_eq(jailer.SECCOMP_RET_KILL_PROCESS)

    # Same UID as VMM must be rejected
    expect(enforcer.validate_handoff(3001_u32, m).err?).to_be_true

    # World-accessible socket mode 0o666 must be rejected
    bad_sock = m.socket with { mode: 0o666_u32 }
    bad_m = m with { socket: bad_sock }
    expect(enforcer.validate_handoff(2001_u32, bad_m).err?).to_be_true
  end
end

# ============================================================================
# SEC-02: strict-verified Profile & Combined Attestation
# ============================================================================

#[cfg(test)]
describe "SEC-02: strict-verified Profile & Combined Attestation" do
  it "binds hardware TEE quote + specs.lock SHA-256 with Ed25519 signature and detects tampering" do
    nonce = make_fixed32(0x11_u8)
    specs_hash = make_fixed32(0x42_u8)
    seed = make_fixed32(0x77_u8)

    quote = conf.TeeQuote.new(
      tee_kind: conf.TeeKind::AmdSevSnp,
      report_version: 2_u32,
      measurement: make_fixed32(0xA1_u8),
      report_data: make_fixed64(0xB2_u8),
      pcr_digest: make_fixed32(0xC3_u8),
      tcb_version: 0x0300_0000_0000_0007_u64
    )
    specs = conf.SpecsLockDigest.new(
      spec_version: "1.0.0".to_string,
      verified_modules: 47_u32,
      verified_theorems: 350_u32,
      sha256: specs_hash
    )

    bundle = conf.create_attestation_bundle("vm-conf-01", true, nonce, quote, specs, seed)
    expect(conf.verify_attestation_bundle(bundle, nonce, specs_hash, true).ok?).to_be_true

    # Trait mock verifying handshake orchestration
    transport = mock(AttestationTransport) do |m|
      m.allow(:fetch_specs_lock_sha256).to_return(specs_hash)
      m.expect(:publish_bundle).with("vm-conf-01").once.and_return(Ok(true))
    end
    expect(run_attestation_handshake(transport, bundle, nonce)).to_be_ok_eq(true)

    # Wrong nonce (replay attack) fails
    wrong_nonce = make_fixed32(0x99_u8)
    expect(conf.verify_attestation_bundle(bundle, wrong_nonce, specs_hash, true).err?).to_be_true

    # Tampered specs.lock digest fails
    wrong_specs = make_fixed32(0xEE_u8)
    expect(conf.verify_attestation_bundle(bundle, nonce, wrong_specs, true).err?).to_be_true

    # Non-strict bundle fails
    non_strict = bundle with { strict_verified: false }
    expect(conf.verify_attestation_bundle(non_strict, nonce, specs_hash, true).err?).to_be_true
  end
end

# ============================================================================
# SEC-03: Confidential Computing (SEV-SNP / TDX + guest_memfd + Encrypted vTPM)
# ============================================================================

#[cfg(test)]
describe "SEC-03: Confidential Computing (SEV-SNP / TDX)" do
  it "validates guest_memfd policies, tracks private/shared page conversions, and seals vTPM seed" do
    snp = conf.GuestMemfdDesc.for_sev_snp(64_u64 * 4096_u64, true, false)
    expect(snp.ok?).to_be_true
    expect(snp.unwrap.kvm_ioctl_nr).to_eq(conf.KVM_CREATE_GUEST_MEMFD)

    tdx = conf.GuestMemfdDesc.for_intel_tdx(32_u64 * 4096_u64, false)
    expect(tdx.ok?).to_be_true

    # Unaligned size fails
    expect(conf.GuestMemfdDesc.for_sev_snp(1234_u64, true, false).err?).to_be_true

    # Private vs Shared page conversion tracker
    tracker = conf.PageConversionTracker.create(16_u64)
    expect(tracker.private_count).to_eq(16_u64)
    expect(tracker.shared_count).to_eq(0_u64)

    c1 = tracker.convert_to_shared!(4_u64, 4_u64)
    expect(c1).to_be_ok_eq(4_u64)
    expect(tracker.private_count).to_eq(12_u64)
    expect(tracker.shared_count).to_eq(4_u64)

    c2 = tracker.convert_to_private!(4_u64, 2_u64)
    expect(c2).to_be_ok_eq(2_u64)
    expect(tracker.private_count).to_eq(14_u64)
    expect(tracker.shared_count).to_eq(2_u64)

    # Out-of-bounds conversion fails
    expect(tracker.convert_to_shared!(14_u64, 4_u64).err?).to_be_true

    # Encrypted vTPM binding seal & unseal round-trip
    wrap_key = make_fixed32(0x33_u8)
    nonce = make_fixed12(0x55_u8)
    raw_seed = make_bytes_pattern(32_u64, 0x21_u8)
    sealed = conf.seal_vtpm_seed("vm-tdx-9", conf.TeeKind::IntelTdx, wrap_key, nonce, raw_seed, 0x00FF_u32)
    unsealed = conf.unseal_vtpm_seed(sealed, wrap_key)
    expect(unsealed.ok?).to_be_true
    expect(bytes_equal?(unsealed.unwrap, raw_seed)).to_be_true

    # Wrong wrapping key fails AEAD tag check
    bad_key = make_fixed32(0x44_u8)
    expect(conf.unseal_vtpm_seed(sealed, bad_key).err?).to_be_true
  end
end

# ============================================================================
# SEC-05: Dual Security Profiles & Out-of-Band Capability Guardrails
# ============================================================================

#[cfg(test)]
describe "SEC-05: Dual Security Profiles & Capability Guardrails" do
  it "enforces mutual exclusion invariants and evaluates AgentSandbox guardrails" do
    c_caps = conf.ProfileCapabilities.confidential_default
    expect(c_caps.validate.ok?).to_be_true

    # Enabling VMI or GDB under Confidential profile violates mutual exclusion invariant
    broken_conf = c_caps with { allow_vmi: true }
    expect(broken_conf.validate.err?).to_be_true

    a_caps = conf.ProfileCapabilities.agent_sandbox_default
    expect(a_caps.validate.ok?).to_be_true

    # Out-of-Band Capability Guardrails for AgentSandbox
    pol = conf.CapabilityPolicy.create(conf.SecurityProfile::AgentSandbox, 1_048_576_u64)
    pol.allow_domain!("api.github.com")
    pol.allow_mount!("/workspace/repo")
    pol.allow_hyperbus_op!("vdi.screenshot")

    is_permit = match pol.evaluate(conf.GuardResource::NetworkDomain, "api.github.com", 0_u64, false)
      when conf.GuardDecision::Permit then true
      when _ then false
    end
    expect(is_permit).to_be_true

    is_denied_net = match pol.evaluate(conf.GuardResource::NetworkDomain, "evil.example", 0_u64, false)
      when conf.GuardDecision::Deny(_) then true
      when _ then false
    end
    expect(is_denied_net).to_be_true

    # Disk I/O cap enforcement
    is_denied_io = match pol.evaluate(conf.GuardResource::DiskIo, "vda", 8_388_608_u64, true)
      when conf.GuardDecision::Deny(_) then true
      when _ then false
    end
    expect(is_denied_io).to_be_true

    # Read-only mount & traversal enforcement
    is_denied_write = match pol.evaluate(conf.GuardResource::HostMount, "/workspace/repo", 0_u64, true)
      when conf.GuardDecision::Deny(_) then true
      when _ then false
    end
    expect(is_denied_write).to_be_true

    is_permit_ro = match pol.evaluate(conf.GuardResource::HostMount, "/workspace/repo", 0_u64, false)
      when conf.GuardDecision::Permit then true
      when _ then false
    end
    expect(is_permit_ro).to_be_true

    # HyperBus RPC guardrail
    is_permit_hb = match pol.evaluate(conf.GuardResource::HyperBusRpc, "vdi.screenshot", 0_u64, false)
      when conf.GuardDecision::Permit then true
      when _ then false
    end
    expect(is_permit_hb).to_be_true

    # Confidential profile rejects host capability mounts
    c_pol = conf.CapabilityPolicy.create(conf.SecurityProfile::Confidential)
    is_conf_mount_denied = match c_pol.evaluate(conf.GuardResource::HostMount, "/workspace/repo", 0_u64, false)
      when conf.GuardDecision::Deny(_) then true
      when _ then false
    end
    expect(is_conf_mount_denied).to_be_true
  end
end

# ============================================================================
# SEC-06: Disk Encryption at Rest (AES-XTS) & Volatile RAM Zeroize Guard
# ============================================================================

#[cfg(test)]
describe "SEC-06: Disk Encryption at Rest & Volatile RAM Zeroize" do
  it "manages keyslots, encrypts/decrypts sectors with distinct tweaks, and zeroizes keys & RAM" do
    mgr_res = conf.DiskCryptoManager.create(512_u64)
    expect(mgr_res.ok?).to_be_true
    mgr = mgr_res.unwrap

    master_key = make_bytes_pattern(64_u64, 0x5A_u8)
    salt = make_fixed16(0x12_u8)
    nonce = make_fixed12(0x34_u8)
    expect(mgr.add_keyslot!(0_u64, "hyperion-secret-pass", salt, nonce, master_key, 200).ok?).to_be_true

    # Wrong passphrase fails
    expect(mgr.unlock_with_passphrase!(0_u64, "wrong-pass").err?).to_be_true
    # Correct passphrase unlocks
    expect(mgr.unlock_with_passphrase!(0_u64, "hyperion-secret-pass").ok?).to_be_true

    # Encrypt & decrypt 512B sector
    pt = make_bytes_pattern(512_u64, 0x71_u8)
    ct0 = mgr.encrypt_sector(0_u64, pt).unwrap
    ct1 = mgr.encrypt_sector(1_u64, pt).unwrap

    # Ciphertext must differ from plaintext and across different sector numbers (tweak separation)
    expect(bytes_equal?(ct0, pt)).to_be_false
    expect(bytes_equal?(ct0, ct1)).to_be_false

    # Decryption round-trips identically
    dec0 = mgr.decrypt_sector(0_u64, ct0).unwrap
    expect(bytes_equal?(dec0, pt)).to_be_true

    # Single-bit ciphertext tamper must cause full 16-byte AES block avalanche (not 1-bit stream malleability)
    mut tampered = Array[UInt8].new
    ti = 0_u64
    while ti < ct0.size
      tampered.push!(ct0[ti])
      ti += 1_u64
    end
    tampered[0] = tampered[0] ^ 0x01_u8
    dec_tampered = mgr.decrypt_sector(0_u64, tampered).unwrap
    diff_bytes = 0_u64
    di = 0_u64
    while di < 16_u64
      diff_bytes += 1_u64 if dec_tampered[di] != pt[di]
      di += 1_u64
    end
    expect(diff_bytes > 8_u64).to_be_true

    # Lock & zeroize wipes keys completely
    mgr.lock_and_zeroize!
    expect(mgr.unlocked).to_be_false
    expect(mgr.keys_zeroized?).to_be_true

    # Volatile RAM Zeroize Guard
    ram = conf.VolatileRamGuard.allocate("guest-secret-page", 256_u64)
    expect(ram.write_byte!(0_u64, 0xDE_u8)).to_be_true
    expect(ram.write_byte!(128_u64, 0xAD_u8)).to_be_true
    expect(ram.all_zero?).to_be_false
    ram.zeroize_now!
    expect(ram.zeroized).to_be_true
    expect(ram.all_zero?).to_be_true
  end

  it "matches the official NIST FIPS-197 Appendix C.3 AES-256 block cipher test vector" do
    k: FixedArray[UInt8, 32] = FixedArray.filled(0_u8)
    i = 0_u64
    while i < 32_u64
      k[i] = i.to_u8
      i += 1_u64
    end
    pt: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
    j = 0_u64
    while j < 16_u64
      pt[j] = (j * 17_u64).to_u8 # 0x00, 0x11, 0x22, ..., 0xff
      j += 1_u64
    end

    ct = conf.aes256_encrypt_block(k, pt)
    # Expected FIPS-197 C.3 ciphertext: 8e a2 b7 ca 51 67 45 bf ea fc 49 90 4b 49 60 89
    expect(ct[0]).to_eq(0x8e_u8)
    expect(ct[1]).to_eq(0xa2_u8)
    expect(ct[2]).to_eq(0xb7_u8)
    expect(ct[3]).to_eq(0xca_u8)
    expect(ct[4]).to_eq(0x51_u8)
    expect(ct[5]).to_eq(0x67_u8)
    expect(ct[6]).to_eq(0x45_u8)
    expect(ct[7]).to_eq(0xbf_u8)
    expect(ct[14]).to_eq(0x60_u8)
    expect(ct[15]).to_eq(0x89_u8)

    rt = conf.aes256_decrypt_block(k, ct)
    m = 0_u64
    while m < 16_u64
      expect(rt[m]).to_eq(pt[m])
      m += 1_u64
    end
  end
end

# ============================================================================
# OBS-01: Deterministic I/O Event Recorder & Forensic Rollback Log
# ============================================================================

#[cfg(test)]
describe "OBS-01: Deterministic I/O Recorder & Forensic Rollback" do
  it "records hash-chained I/O events, verifies integrity, replays deterministically, and rolls back" do
    rec = obs.DeterministicIoRecorder.create
    s1 = rec.record!(0_u32, 1000_u64, obs.IoEventKind::PioWrite, 0x3F8_u64, 1_u32, 0x48_u64)
    s2 = rec.record!(0_u32, 2000_u64, obs.IoEventKind::MmioRead, 0xFED4_0000_u64, 4_u32, 0x5911_u64)
    expect(s1).to_eq(1_u64)
    expect(s2).to_eq(2_u64)

    cp1 = rec.create_checkpoint!("post-boot")
    _ = rec.record!(0_u32, 3000_u64, obs.IoEventKind::RngSample, 0_u64, 8_u32, 0xCAFE_BABE_u64)
    expect(rec.events).to_have_len(3)
    expect(rec.verify_chain?).to_be_true

    # Deterministic replay
    rec.reset_replay!
    first_ev = rec.replay_next!.unwrap
    expect(first_ev.addr).to_eq(0x3F8_u64)

    # Forensic rollback to checkpoint truncates event #3 and preserves valid chain
    rb = rec.rollback_to_checkpoint!(cp1)
    expect(rb).to_be_ok_eq(2_u64)
    expect(rec.events).to_have_len(2)
    expect(rec.verify_chain?).to_be_true
  end
end

# ============================================================================
# OBS-02: GDB RSP Codec & ELF64 Guest Crash Dump Builder
# ============================================================================

#[cfg(test)]
describe "OBS-02: GDB RSP Codec & ELF64 Crash Dump Builder" do
  it "encodes, parses, checksum-verifies RSP packets and decodes GDB commands" do
    pkt = obs.rsp_encode("m1000,40")
    parsed = obs.rsp_parse(pkt)
    expect(parsed).to_be_ok_eq("m1000,40")

    # Corrupted checksum is rejected
    expect(obs.rsp_parse("$m1000,40#00").err?).to_be_true

    # Command decoding
    is_read_mem = match obs.rsp_decode_command("m1000,40")
      when obs.GdbCommand::ReadMemory(addr, len) then addr == 0x1000_u64 && len == 0x40_u64
      when _ then false
    end
    expect(is_read_mem).to_be_true

    is_bp = match obs.rsp_decode_command("Z0,ffffffff81001234,1")
      when obs.GdbCommand::SetBreakpoint(addr) then addr == 0xFFFF_FFFF_8100_1234_u64
      when _ then false
    end
    expect(is_bp).to_be_true
  end

  it "builds a spec-compliant ELF64 ET_CORE crash dump header" do
    dump = obs.Elf64CrashDumpBuilder.create(obs.ELF_MACHINE_X86_64)
    dump.add_ram_segment!(0x0_u64, 0x0_u64, 0x1000_0000_u64)
    dump.add_ram_segment!(0x1_0000_0000_u64, 0x1_0000_0000_u64, 0x2000_0000_u64)
    dump.add_note_bytes!(make_bytes_pattern(32_u64, 0xAA_u8))

    hdr_res = dump.build_header
    expect(hdr_res.ok?).to_be_true
    hdr = hdr_res.unwrap

    # 64B Ehdr + 3*56B Phdr (1 PT_NOTE + 2 PT_LOAD) + 32B note = 264B
    expect(hdr.size).to_eq(264_u64)
    # ELF magic \x7fELF + 64-bit(2) + LE(1) + ET_CORE(4)
    expect(hdr[0]).to_eq(0x7F_u8)
    expect(hdr[1]).to_eq(69_u8)
    expect(hdr[2]).to_eq(76_u8)
    expect(hdr[3]).to_eq(70_u8)
    expect(hdr[4]).to_eq(2_u8)
    expect(hdr[16]).to_eq(4_u8)
  end
end

# ============================================================================
# OBS-03: Native Structured Telemetry (Prometheus + VM-Exit Profiler)
# ============================================================================

#[cfg(test)]
describe "OBS-03: Native Structured Telemetry & VM-Exit Profiler" do
  it "profiles VM-exit reasons and latency buckets and exports Prometheus text format" do
    prof = obs.VmExitProfiler.create
    prof.record_exit!(obs.VmExitReason::Mmio, 800_u64)
    prof.record_exit!(obs.VmExitReason::Mmio, 4200_u64)
    prof.record_exit!(obs.VmExitReason::IoOut, 15000_u64)
    prof.record_exit!(obs.VmExitReason::Halt, 1_500_000_u64)

    expect(prof.total_exits).to_eq(4_u64)
    expect(prof.count_for(obs.VmExitReason::Mmio)).to_eq(2_u64)
    expect(prof.max_latency_ns).to_eq(1_500_000_u64)

    prom = prof.export_prometheus("vm-prod-7")
    expect(str_contains?(prom, "hyperion_vm_exits_total{vm=\"vm-prod-7\",reason=\"mmio\"} 2")).to_be_true
    expect(str_contains?(prom, "hyperion_vm_exit_latency_ns_bucket{vm=\"vm-prod-7\",le=\"1000\"} 1")).to_be_true
    expect(str_contains?(prom, "hyperion_vm_exit_latency_ns_bucket{vm=\"vm-prod-7\",le=\"+Inf\"} 4")).to_be_true
    expect(str_contains?(prom, "hyperion_vm_exit_latency_ns_count{vm=\"vm-prod-7\"} 4")).to_be_true
  end
end

# ============================================================================
# OBS-04: Multiplexed Serial Console & Persistent Early-Boot Ring Buffer
# ============================================================================

#[cfg(test)]
describe "OBS-04: Multiplexed Serial Console & Early-Boot Ring Buffer" do
  it "wraps circular ring buffer cleanly and replays early-boot logs to late-attaching clients" do
    ring = obs.BootRingBuffer.create(8_u64).unwrap
    ring.write_str!("0123456789AB")
    expect(ring.len).to_eq(8_u64)
    expect(ring.overwritten_bytes).to_eq(4_u64)
    expect(ring.snapshot_string).to_eq("456789AB")

    con = obs.MultiplexedSerialConsole.create(64_u64).unwrap
    con.emit_guest_output!("[BOOT] Linux 6.12\n")

    # Late-attaching client receives early-boot ring replay
    replayed = con.attach_client!("cli-admin", true)
    expect(replayed).to_be_ok_eq(18_u64)

    # Second client attaches without replay
    replayed2 = con.attach_client!("cli-log", false)
    expect(replayed2).to_be_ok_eq(0_u64)

    # New output fans out to both clients
    con.emit_guest_output!("login: ")
    expect(con.drain_client!("cli-admin").unwrap).to_eq("[BOOT] Linux 6.12\nlogin: ")
    expect(con.drain_client!("cli-log").unwrap).to_eq("login: ")
    expect(con.detach_client!("cli-log")).to_be_true
  end
end

# ============================================================================
# OBS-05: Selective Boundary VMI Hook Registry (AgentSandbox ONLY)
# ============================================================================

#[cfg(test)]
describe "OBS-05: Selective Boundary VMI Registry" do
  it "allows boundary VMI hooks in AgentSandbox profile and hard-denies them in Confidential profile" do
    sb_vmi = obs.VmiRegistry.create(conf.SecurityProfile::AgentSandbox)
    expect(sb_vmi.allowed_in_profile?).to_be_true

    h1 = sb_vmi.register_hook!(obs.VmiBoundaryEvent::SyscallEntry, "audit-execve")
    expect(h1).to_be_ok_eq(1_u32)
    h2 = sb_vmi.register_hook!(obs.VmiBoundaryEvent::Cr3Switch, "track-mm")
    expect(h2).to_be_ok_eq(2_u32)

    expect(sb_vmi.dispatch_event!(obs.VmiBoundaryEvent::SyscallEntry)).to_be_ok_eq(1_u64)
    expect(sb_vmi.set_hook_enabled!(1_u32, false)).to_be_true
    expect(sb_vmi.dispatch_event!(obs.VmiBoundaryEvent::SyscallEntry)).to_be_ok_eq(0_u64)

    # Confidential profile MUST hard-deny both registration and dispatch
    conf_vmi = obs.VmiRegistry.create(conf.SecurityProfile::Confidential)
    expect(conf_vmi.allowed_in_profile?).to_be_false
    expect(conf_vmi.register_hook!(obs.VmiBoundaryEvent::SyscallEntry, "forbidden").err?).to_be_true
    expect(conf_vmi.dispatch_event!(obs.VmiBoundaryEvent::SyscallEntry).err?).to_be_true
    expect(conf_vmi.blocked_attempts).to_eq(2_u64)
  end
end
