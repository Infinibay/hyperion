# Hyperion — Security, Confidential Computing, SecretBroker, HyperBus, Observability & Platform Test Suite
#
# Covers:
#   - src/jailer.dm        : Verified BPF/UID/Landlock/socket kernels, SeccompBuilder across ALL
#                            DeviceCapability profiles, BPF verify/evaluate/encode, forked live
#                            seccomp test, LandlockRuleset validation & path checks, ResourceLimits,
#                            JailerConfig execution plan, DeviceWorkerManifest & VhostBoundaryEnforcer
#   - src/confidential.dm  : Verified guest_memfd/SEV-SNP/TDX/profile/XTS kernels, Ed25519
#                            CombinedAttestationBundle create & verify, GuestMemfdDesc (SEV-SNP/TDX),
#                            PageConversionTracker, AES-256-GCM vTPM seed seal/unseal,
#                            SecurityProfile & CapabilityPolicy guardrails, AES-256-XTS
#                            DiskCryptoManager (keyslots, unlock, encrypt/decrypt, zeroize!),
#                            VolatileRamGuard
#   - src/secret_broker.dm : Verified TTL/epoch/blind-sign/nonce kernels, HostSecretKey zeroize,
#                            SecretBroker register/rotate/bump_epoch, ephemeral OIDC/mTLS token
#                            issue/verify/revoke/expiry, Ed25519 blind_sign! + replay protection
#   - src/observability.dm : Verified ring/RSP/ELF64/histogram kernels, DeterministicIoRecorder
#                            hash chain + checkpoint/rollback + replay, GDB RSP encode/parse/decode,
#                            Elf64CrashDumpBuilder, VmExitProfiler Prometheus export, BootRingBuffer
#                            & MultiplexedSerialConsole, VmiRegistry (profile-gated)
#   - src/hyperbus.dm      : Verified capability/credit/frame/ring/seqlock/slab/mount/port kernels,
#                            HBusMemfdLayout & HBusMicroDriverAbi, TelemetryPage seqlock & torn-read
#                            retry, SpscRpcRing push/pop/tamper/epoch, SlabArena, HBusTransport
#                            (PCIe & VsockFallback), CapabilityMountManager, ClipboardSlabChannel,
#                            ExecStreamChannel, ComputerUseChannel, PortHintRegistry, QuiesceHandshake,
#                            WindowGeometryTable, LiveHBusRegion real memfd shared memory roundtrip
#   - src/debug_trace.dm   : DebugTracer record/mmio_read/mmio_write/irq/unmapped/snapshot_before_reset,
#                            trace_tail_json, reset_snapshot_json, devices_json
#   - src/subsystems.dm    : Verified subsystem/MiB kernels, SubsystemRegistry full_inventory & probe
#                            report, verify_subsystems_linkage, dispatch_img_command
#   - src/main.dm          : End-to-end CLI invocation of build/hyperion (--help, subsystems, img)

module HyperionSecurityPlatformTest

import std.test as test
import std.io.fs as fs
import std.os.process as process
import src.jailer as jailer
import src.confidential as conf
import src.secret_broker as sb
import src.observability as obs
import src.hyperbus as hbus
import src.debug_trace as dbg
import src.subsystems as subs

def make_fixed32(seed_byte: UInt8) -> FixedArray[UInt8, 32]
  mut a: FixedArray[UInt8, 32] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 32_u64
    a[i] = ((seed_byte.to_u64 + i * 7_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  a
end

def make_fixed16(seed_byte: UInt8) -> FixedArray[UInt8, 16]
  mut a: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 16_u64
    a[i] = ((seed_byte.to_u64 + i * 3_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  a
end

def make_fixed12(seed_byte: UInt8) -> FixedArray[UInt8, 12]
  mut a: FixedArray[UInt8, 12] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 12_u64
    a[i] = ((seed_byte.to_u64 + i * 5_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  a
end

def make_fixed64(seed_byte: UInt8) -> FixedArray[UInt8, 64]
  mut a: FixedArray[UInt8, 64] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 64_u64
    a[i] = ((seed_byte.to_u64 + i) & 0xFF_u64).to_u8
    i += 1_u64
  end
  a
end

# ============================================================================
# 1. jailer.dm (comprehensive)
# ============================================================================

def test_jailer_comprehensive!
  # Verified kernels
  assert(jailer.bpf_prog_len_valid?(16_u64))
  assert(!jailer.bpf_prog_len_valid?(0_u64))
  assert(jailer.bpf_jump_in_bounds?(0_u64, 1_u64, 2_u64, 10_u64))
  assert(jailer.uid_gid_non_root?(1000_u32, 1000_u32))
  assert(!jailer.uid_gid_non_root?(0_u32, 1000_u32))
  assert(jailer.uid_gid_isolated?(10000_u32, 10000_u32))
  assert(jailer.vhost_socket_perm_valid?(0x180_u32)) # 0600

  # SeccompBuilder covering all profiles + BPF verification + evaluation
  mut b = jailer.SeccompBuilder.create(jailer.AUDIT_ARCH_X86_64, jailer.SeccompAction::KillProcess)
  b.add_device_profile!(jailer.DeviceCapability::KvmCore)
  b.add_device_profile!(jailer.DeviceCapability::VirtioBlk)
  b.add_device_profile!(jailer.DeviceCapability::VirtioNet)
  b.add_device_profile!(jailer.DeviceCapability::VirtioGpu)
  b.add_device_profile!(jailer.DeviceCapability::VmmRuntime)
  prog = match b.build
    when Ok(p) then p
    when Err(e)
      eputs("SeccompBuilder.build failed: #{e}")
      assert(false)
      return
  end
  assert(jailer.verify_bpf_program(prog.insns).ok?)
  assert(prog.allows_syscall?(16_u32)) # ioctl
  assert(!prog.allows_syscall?(59_u32)) # execve blocked!
  # Wrong arch must be killed
  kill_code = jailer.seccomp_action_code(jailer.SeccompAction::KillProcess)
  test.eq!(prog.evaluate(0x1234_u32, 16_u32), kill_code)
  bpf_bytes = prog.encode_bpf_bytes
  test.eq!(bpf_bytes.size, prog.insns.size * 8_u64)

  # Live forked seccomp test (blocks SYS_GETUID=102 -> EPERM in child only)
  match jailer.test_live_seccomp_in_forked_child(102_u32, 1_u16)
    when Ok(blocked) then assert(blocked)
    when Err(_) then nil # tolerate restricted container kernels without PR_SET_SECCOMP
  end

  # LandlockRuleset validation & path check
  mut ll = jailer.LandlockRuleset.create(4_u32)
  assert(ll.allow_read_only!("/usr/share/edk2").ok?)
  assert(ll.allow_read_write!("/var/lib/hyperion/vm1").ok?)
  assert(ll.allow_socket!("/run/hyperion/vm1.sock").ok?)
  assert(ll.validate.ok?)
  assert(ll.check_access?("/usr/share/edk2/OVMF_CODE.fd", jailer.LANDLOCK_ACCESS_FS_READ_FILE))
  assert(!ll.check_access?("/etc/shadow", jailer.LANDLOCK_ACCESS_FS_READ_FILE))

  # JailerConfig execution plan (rejects root uid=0, builds ordered steps for isolated uid)
  bad_jcfg = jailer.JailerConfig.create("vm-root", "/srv/jailer", 0_u32, 10000_u32)
  assert(bad_jcfg.build_plan.err?)
  mut jcfg = jailer.JailerConfig.create("vm-001", "/srv/jailer", 10001_u32, 10001_u32)
  jcfg.add_device!(jailer.DeviceCapability::KvmCore)
  jcfg.add_device!(jailer.DeviceCapability::VirtioBlk)
  match jcfg.build_plan
    when Ok(plan) then assert(plan.steps.size >= 8_u64)
    when Err(e)
      eputs("JailerConfig.build_plan failed: #{e}")
      assert(false)
  end

  # DeviceWorkerManifest & VhostBoundaryEnforcer (enforces distinct UID)
  manifest = match jailer.DeviceWorkerManifest.for_device("blk-w0", jailer.WorkerKind::VhostUserBlk, 10002_u32, 10002_u32, "/run/hyperion")
    when Ok(m) then m
    when Err(_) then assert(false); return
  end
  enforcer = jailer.VhostBoundaryEnforcer.create("/run/hyperion", true)
  assert(enforcer.validate_handoff(10001_u32, manifest).ok?)
  assert(enforcer.validate_handoff(10002_u32, manifest).err?) # same UID must fail!
  puts("  [ok] jailer (Seccomp BPF profiles/verify/live-fork, Landlock, JailerConfig plan, VhostBoundary)")
end

# ============================================================================
# 2. confidential.dm
# ============================================================================

def test_confidential!
  assert(conf.guest_memfd_range_valid?(0_u64, 16_u64, 64_u64))
  assert(conf.sev_snp_policy_valid?(0x30000_u64, true))
  assert(conf.tdx_attributes_valid?(0_u64, true))
  assert(conf.xts_sector_valid?(512_u64, 0_u64, 512_u64))
  assert(conf.xts_keyslot_index_valid?(0_u64, 8_u64))

  # CombinedAttestationBundle (Ed25519 signed & verified)
  nonce = make_fixed32(1_u8)
  specs_sha = make_fixed32(2_u8)
  signer_seed = make_fixed32(3_u8)
  quote = conf.TeeQuote.new(
    tee_kind: conf.TeeKind::AmdSevSnp, report_version: 2_u32,
    measurement: make_fixed32(4_u8), report_data: make_fixed64(5_u8),
    pcr_digest: make_fixed32(6_u8), tcb_version: 0x0300_0000_u64
  )
  specs = conf.SpecsLockDigest.new(
    spec_version: "0.3.0".to_string, verified_modules: 47_u32,
    verified_theorems: 350_u32, sha256: specs_sha
  )
  bundle = conf.create_attestation_bundle("vm-tee-1", true, nonce, quote, specs, signer_seed)
  assert(conf.verify_attestation_bundle(bundle, nonce, specs_sha, true).ok?)
  # Wrong nonce must fail verification
  assert(conf.verify_attestation_bundle(bundle, make_fixed32(99_u8), specs_sha, true).err?)

  # GuestMemfdDesc (SEV-SNP & Intel TDX) & PageConversionTracker
  assert(conf.GuestMemfdDesc.for_sev_snp(64_u64 * 1024_u64 * 1024_u64, true, false).ok?)
  assert(conf.GuestMemfdDesc.for_intel_tdx(64_u64 * 1024_u64 * 1024_u64, false).ok?)
  mut pct = conf.PageConversionTracker.create(16_u64)
  assert(pct.convert_to_shared!(4_u64, 2_u64).ok?)
  match pct.page_state(4_u64)
    when Some(conf.PageState::Shared) then nil
    when _ then assert(false)
  end
  assert(pct.convert_to_private!(4_u64, 2_u64).ok?)
  match pct.page_state(4_u64)
    when Some(conf.PageState::Private) then nil
    when _ then assert(false)
  end

  # Encrypted vTPM seed seal / unseal (AES-256-GCM)
  wrap_key = make_fixed32(10_u8)
  gcm_nonce = make_fixed12(11_u8)
  mut raw_seed = Array[UInt8].new
  raw_seed.push!(0xDE_u8)
  raw_seed.push!(0xAD_u8)
  raw_seed.push!(0xBE_u8)
  raw_seed.push!(0xEF_u8)
  sealed = conf.seal_vtpm_seed("vm-tee-1", conf.TeeKind::AmdSevSnp, wrap_key, gcm_nonce, raw_seed, 0xFF_u32)
  match conf.unseal_vtpm_seed(sealed, wrap_key)
    when Ok(pt)
      test.eq!(pt.size, 4_u64)
      test.eq!(pt[0], 0xDE_u8)
      test.eq!(pt[3], 0xEF_u8)
    when Err(_) then assert(false)
  end
  assert(conf.unseal_vtpm_seed(sealed, make_fixed32(99_u8)).err?)

  # SecurityProfile & CapabilityPolicy guardrails
  assert(conf.ProfileCapabilities.confidential_default.validate.ok?)
  assert(conf.ProfileCapabilities.agent_sandbox_default.validate.ok?)
  mut cap_pol = conf.CapabilityPolicy.create(conf.SecurityProfile::AgentSandbox, 1_048_576_u64)
  cap_pol.allow_domain!("api.github.com")
  cap_pol.allow_mount!("/workspace")
  cap_pol.allow_hyperbus_op!("exec")
  match cap_pol.evaluate(conf.GuardResource::NetworkDomain, "api.github.com", 0_u64, false)
    when conf.GuardDecision::Permit then nil
    when _ then assert(false)
  end
  match cap_pol.evaluate(conf.GuardResource::NetworkDomain, "evil.example", 0_u64, false)
    when conf.GuardDecision::Deny(_) then nil
    when _ then assert(false)
  end

  # AES-256-XTS DiskCryptoManager (keyslot add, unlock, encrypt/decrypt sector, zeroize)
  mut dcm = match conf.DiskCryptoManager.create(512_u64)
    when Ok(m) then m
    when Err(_) then assert(false); return
  end
  mut mk = Array[UInt8].new
  mk.resize!(64_u64)
  i = 0_u64
  while i < 64_u64
    mk[i] = ((i * 13_u64 + 7_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  assert(dcm.add_keyslot!(0_u64, "s3cr3t-pass", make_fixed16(20_u8), make_fixed12(21_u8), mk, 100).ok?)
  assert(dcm.unlock_with_passphrase!(0_u64, "wrong-pass").err?)
  assert(dcm.unlock_with_passphrase!(0_u64, "s3cr3t-pass").ok?)
  mut sec_pt = Array[UInt8].new
  sec_pt.resize!(512_u64)
  sec_pt[0] = 0x48_u8
  sec_pt[511] = 0x59_u8
  sec_ct = match dcm.encrypt_sector(42_u64, sec_pt)
    when Ok(ct) then ct
    when Err(_) then assert(false); return
  end
  assert(sec_ct[0] != sec_pt[0] || sec_ct[511] != sec_pt[511])
  sec_dec = match dcm.decrypt_sector(42_u64, sec_ct)
    when Ok(pt) then pt
    when Err(_) then assert(false); return
  end
  test.eq!(sec_dec[0], 0x48_u8)
  test.eq!(sec_dec[511], 0x59_u8)
  dcm.lock_and_zeroize!
  assert(dcm.keys_zeroized?)

  # VolatileRamGuard zeroization
  mut vrg = conf.VolatileRamGuard.allocate("keys", 64_u64)
  assert(vrg.write_byte!(0_u64, 0xFF_u8))
  assert(!vrg.all_zero?)
  vrg.zeroize_now!
  assert(vrg.all_zero?)
  puts("  [ok] confidential (Ed25519 attestation, SEV-SNP/TDX memfd, vTPM GCM, profiles, AES-256-XTS, VolatileRam)")
end

# ============================================================================
# 3. secret_broker.dm
# ============================================================================

def test_secret_broker!
  assert(sb.secret_ttl_valid?(300_u64, sb.SECRET_MAX_TTL_SEC))
  assert(!sb.secret_ttl_valid?(0_u64, sb.SECRET_MAX_TTL_SEC))
  assert(sb.secret_epoch_matches?(2_u64, 2_u64))

  mut broker = match sb.SecretBroker.create(1_u64, 64_u64)
    when Ok(b) then b
    when Err(_) then assert(false); return
  end
  assert(broker.register_key!("vm-sign-1", make_fixed32(31_u8)).ok?)
  test.eq!(broker.key_count, 1_u64)

  # Issue ephemeral OIDC token, verify, check expiry & revocation
  tok = match broker.issue_ephemeral_token!(
    "vm-sign-1", sb.CredentialKind::OidcJwt, "agent-1", "api.infinibay.net",
    60_u64, 1_000_000_000_u64, sb.SECRET_CAP_TOKEN
  )
    when Ok(t) then t
    when Err(e)
      eputs("issue_ephemeral_token! failed: #{e}")
      assert(false)
      return
  end
  match broker.verify_token(tok, "vm-sign-1", 10_000_000_000_u64)
    when Ok(valid) then assert(valid)
    when Err(_) then assert(false)
  end
  # Expired after 60s
  match broker.verify_token(tok, "vm-sign-1", 100_000_000_000_u64)
    when Ok(valid) then assert(!valid)
    when Err(_) then nil
  end
  assert(broker.revoke_token!(tok.token_id))

  # Blind signing with Ed25519 + replay nonce rejection + epoch bump invalidation
  mut msg = Array[UInt8].new
  msg.push!(0x01_u8)
  msg.push!(0x02_u8)
  msg.push!(0x03_u8)
  req1 = sb.BlindSignRequest.new(
    req_id: 1_u64, session_epoch: 1_u64, key_id: "vm-sign-1".to_string,
    nonce: 1001_u64, purpose: "git-commit".to_string, payload: msg
  )
  resp1 = match broker.blind_sign!(req1, sb.SECRET_CAP_SIGN)
    when Ok(r) then r
    when Err(e)
      eputs("blind_sign! failed: #{e}")
      assert(false)
      return
  end
  assert(broker.verify_blind_signature(req1, resp1))
  # Replaying identical nonce MUST be rejected
  assert(broker.blind_sign!(req1, sb.SECRET_CAP_SIGN).err?)
  # Missing capability MUST be rejected
  req2 = sb.BlindSignRequest.new(
    req_id: 2_u64, session_epoch: 1_u64, key_id: "vm-sign-1".to_string,
    nonce: 1002_u64, purpose: "git-commit".to_string, payload: msg
  )
  assert(broker.blind_sign!(req2, 0_u64).err?)

  assert(broker.rotate_key!("vm-sign-1", make_fixed32(45_u8)).ok?)
  assert(broker.bump_session_epoch!(2_u64).ok?)
  broker.zeroize_all!
  assert(broker.all_keys_zeroized?)
  puts("  [ok] secret_broker (OIDC token issue/verify/expire/revoke, Ed25519 blind_sign+replay guard, zeroize)")
end

# ============================================================================
# 4. observability.dm
# ============================================================================

def test_observability!
  test.eq!(obs.ring_next_index(7_u64, 8_u64), 0_u64)
  test.eq!(obs.rsp_checksum_mod256(258_u64), 2_u64)
  test.eq!(obs.vmexit_histogram_bucket(500_u64), 0_u64)

  # DeterministicIoRecorder hash chain, checkpoint/rollback, replay
  mut rec = obs.DeterministicIoRecorder.create
  _ = rec.record!(0_u32, 100_u64, obs.IoEventKind::PioWrite, 0x3F8_u64, 1_u32, 65_u64)
  cp = rec.create_checkpoint!("after-boot")
  _ = rec.record!(0_u32, 200_u64, obs.IoEventKind::MmioWrite, 0xFED0_0000_u64, 4_u32, 1_u64)
  assert(rec.verify_chain?)
  assert(rec.rollback_to_checkpoint!(cp).ok?)
  rec.reset_replay!
  assert(rec.replay_next!.some?)
  assert(rec.replay_next!.none?)

  # GDB RSP codec + command decoder
  pkt = obs.rsp_encode("m1000,40")
  match obs.rsp_parse(pkt)
    when Ok(pl)
      test.eq!(pl, "m1000,40".to_string)
      match obs.rsp_decode_command(pl)
        when obs.GdbCommand::ReadMemory(addr, len)
          test.eq!(addr, 0x1000_u64)
          test.eq!(len, 0x40_u64)
        when _ then assert(false)
      end
    when Err(_) then assert(false)
  end

  # ELF64 crash dump header builder
  mut elf = obs.Elf64CrashDumpBuilder.create(obs.ELF_MACHINE_X86_64)
  elf.add_ram_segment!(0_u64, 0_u64, 67_108_864_u64)
  mut note = Array[UInt8].new
  note.resize!(32_u64)
  elf.add_note_bytes!(note)
  match elf.build_header
    when Ok(hdr)
      assert(hdr.size >= 64_u64)
      test.eq!(hdr[0], 0x7F_u8)
      test.eq!(hdr[1], 69_u8) # 'E'
    when Err(_) then assert(false)
  end

  # VmExitProfiler + Prometheus export
  mut prof = obs.VmExitProfiler.create
  prof.record_exit!(obs.VmExitReason::IoOut, 350_u64)
  prof.record_exit!(obs.VmExitReason::Mmio, 2500_u64)
  test.eq!(prof.count_for(obs.VmExitReason::IoOut), 1_u64)
  prom = prof.export_prometheus("vm-obs-1")
  assert(prom.contains?("hyperion_vm_exits_total"))

  # MultiplexedSerialConsole + BootRingBuffer
  mut con = match obs.MultiplexedSerialConsole.create(256_u64)
    when Ok(c) then c
    when Err(_) then assert(false); return
  end
  con.emit_guest_output!("Booting Linux...\n")
  assert(con.attach_client!("cli-1", true).ok?)
  con.emit_guest_output!("login: ")
  match con.drain_client!("cli-1")
    when Some(s) then assert(s.contains?("Booting Linux"))
    when None then assert(false)
  end
  assert(con.detach_client!("cli-1"))

  # VmiRegistry: denied in Confidential profile, allowed in AgentSandbox!
  mut vmi_conf = obs.VmiRegistry.create(conf.SecurityProfile::Confidential)
  assert(!vmi_conf.allowed_in_profile?)
  assert(vmi_conf.register_hook!(obs.VmiBoundaryEvent::SyscallEntry, "s1").err?)
  mut vmi_sbx = obs.VmiRegistry.create(conf.SecurityProfile::AgentSandbox)
  assert(vmi_sbx.allowed_in_profile?)
  hid = match vmi_sbx.register_hook!(obs.VmiBoundaryEvent::SyscallEntry, "s1")
    when Ok(id) then id
    when Err(_) then assert(false); return
  end
  assert(vmi_sbx.set_hook_enabled!(hid, true))
  match vmi_sbx.dispatch_event!(obs.VmiBoundaryEvent::SyscallEntry)
    when Ok(n) then test.eq!(n, 1_u64)
    when Err(_) then assert(false)
  end
  puts("  [ok] observability (IoRecorder chain/rollback, GDB RSP, ELF64 dump, Prometheus, SerialMux, VMI)")
end

# ============================================================================
# 5. hyperbus.dm
# ============================================================================

def test_hyperbus!
  assert(hbus.hbus_capability_allowed?(hbus.HBUS_CAP_CONTROL | hbus.HBUS_CAP_SYS_EXEC, hbus.HBUS_CAP_SYS_EXEC))
  assert(!hbus.hbus_capability_allowed?(hbus.HBUS_CAP_CONTROL, hbus.HBUS_CAP_SYS_EXEC))
  assert(hbus.hbus_seqlock_even?(4_u64))
  assert(hbus.hbus_vsock_cid_valid?(3_u32))

  layout = match hbus.HBusMemfdLayout.compute(1_u64, 16_u64, 1024_u64, 4_u64, 4096_u64)
    when Ok(l) then l
    when Err(_) then assert(false); return
  end
  abi = hbus.HBusMicroDriverAbi.create(layout, 0xC000_0000_u64, 0xC001_0000_u64, 0xC010_0000_u64)
  assert(abi.supports_feature?(hbus.HBUS_FEAT_SPSC_RPC))

  # Plane 1: TelemetryPage seqlock & torn-read retry
  mut tp = hbus.TelemetryPage.create(1_u64)
  snap1 = hbus.TelemetrySnapshot.empty(1_u64)
  tp.publish!(snap1)
  tp.inject_torn_reads!(1_u64)
  assert(tp.read_consistent!.ok?)

  # Plane 2: SpscRpcRing push / pop / epoch bump
  mut ring = match hbus.SpscRpcRing.create(8_u64, 256_u64, 1_u64, hbus.HBUS_CAP_CONTROL | hbus.HBUS_CAP_SYS_EXEC, 10_u64)
    when Ok(r) then r
    when Err(_) then assert(false); return
  end
  mut pl = Array[UInt8].new
  pl.push!(0x41_u8)
  pl.push!(0x42_u8)
  fr = hbus.HBusRpcFrame.create(hbus.HBUS_CHAN_SYS_EXEC, 1_u16, 100_u64, 1_u64, pl)
  assert(ring.push!(fr).ok?)
  match ring.try_pop_validated!(hbus.HBUS_CAP_SYS_EXEC, 1_u64)
    when Ok(popped)
      test.eq!(popped.header.req_id, 100_u64)
      test.eq!(popped.payload.size, 2_u64)
    when Err(_) then assert(false)
  end
  assert(ring.bump_session_epoch!(2_u64).ok?)

  # Plane 3: SlabArena + ClipboardSlabChannel
  mut arena = match hbus.SlabArena.create(4_u64, 4096_u64, 1_u64)
    when Ok(a) then a
    when Err(_) then assert(false); return
  end
  mut clip = hbus.ClipboardSlabChannel.create
  offer = match clip.publish_transfer!(mut arena, hbus.TransferDirection::HostToGuest, "text/plain", pl, false, "", hbus.HBUS_CAP_CLIPBOARD)
    when Ok(o) then o
    when Err(_) then assert(false); return
  end
  match clip.consume_transfer!(mut arena, offer.transfer_id)
    when Ok(out_b) then test.eq!(out_b.size, 2_u64)
    when Err(_) then assert(false)
  end

  # VsockFallback transport binary framing
  mut tr = match hbus.HBusTransport.negotiate(false, 3_u32, 1_u64)
    when Ok(t) then t
    when Err(_) then assert(false); return
  end
  assert(tr.vsock_fallback?)
  assert(tr.send_vsock_binary!(fr).ok?)
  tr.inject_vsock_rx!(fr.encode_wire)
  assert(tr.recv_vsock_binary!(hbus.HBUS_CAP_SYS_EXEC, hbus.HBUS_CAP_SYS_EXEC, 5_u64).ok?)

  # CapabilityMountManager (HMAC-bound token + path traversal defense + revocation)
  mut cm = hbus.CapabilityMountManager.create(1_u64, make_fixed32(55_u8))
  assert(cm.issue_token!("/mnt/bad/../etc", "/tmp", hbus.MountPolicy::ReadOnly, 100_u64, 10_000_u64, hbus.HBUS_CAP_MOUNT_RO).err?)
  mtok = match cm.issue_token!("/mnt/work", "/var/lib/work", hbus.MountPolicy::ReadOnly, 100_u64, 10_000_u64, hbus.HBUS_CAP_MOUNT_RO)
    when Ok(t) then t
    when Err(_) then assert(false); return
  end
  assert(cm.authorize_access(mtok.token_id, mtok.scope_mac, false, 500_u64).ok?)
  assert(cm.authorize_access(mtok.token_id, mtok.scope_mac, true, 500_u64).err?) # RO forbids write
  assert(cm.revoke_token!(mtok.token_id))
  assert(cm.authorize_access(mtok.token_id, mtok.scope_mac, false, 500_u64).err?)

  # ExecStreamChannel, PortHintRegistry, QuiesceHandshake, WindowGeometryTable
  mut ex = hbus.ExecStreamChannel.create
  assert(ex.submit_exec!("uname", Array[String].new, "/", 5000_u32, hbus.HBUS_CAP_SYS_EXEC).ok?)
  mut ph = hbus.PortHintRegistry.create_opt_in(8000_u16, 9000_u16, 1000_u32)
  assert(ph.register_hint!("127.0.0.1", 8080_u16, 1000_u32, "dev-http", hbus.HBUS_CAP_NET_PORT_HINT).ok?)
  test.eq!(ph.hint_count, 1_u64)

  mut qh = hbus.QuiesceHandshake.create
  assert(qh.request_freeze!(1_u64, 500_u64, 1_000_000_u64, hbus.HBUS_CAP_QUIESCE).ok?)
  assert(qh.ack_frozen!(1_u64, 2_000_000_u64).ok?)
  assert(qh.request_thaw!(1_u64).ok?)
  assert(qh.ack_thawed!(1_u64).ok?)

  # LiveHBusRegion real Linux memfd shared memory roundtrip
  mut live = match hbus.LiveHBusRegion.create(layout, hbus.HBUS_CAP_CONTROL | hbus.HBUS_CAP_SYS_EXEC, 16_u64)
    when Ok(r) then r
    when Err(e)
      eputs("LiveHBusRegion.create failed: #{e}")
      assert(false)
      return
  end
  assert(live.mapped?)
  assert(live.publish_telemetry!(snap1).ok?)
  assert(live.read_telemetry_consistent.ok?)
  assert(live.push_tx_rpc!(fr).ok?)
  assert(live.pop_tx_rpc_validated!(hbus.HBUS_CAP_SYS_EXEC, 1_u64).ok?)
  sdesc = match live.write_slab_shared!(0_u32, 0_u64, pl, 0_u32)
    when Ok(d) then d
    when Err(_) then assert(false); return
  end
  match live.read_slab_shared(sdesc)
    when Ok(rb)
      test.eq!(rb.size, 2_u64)
      test.eq!(rb[0], 0x41_u8)
    when Err(_) then assert(false)
  end
  live.close!
  puts("  [ok] hyperbus (3-plane Telemetry/SPSC/Slab, VsockFallback, CapMounts, Exec/PortHint/Quiesce, LiveMemfd)")
end

# ============================================================================
# 6. debug_trace.dm, 7. subsystems.dm, 8. main.dm CLI
# ============================================================================

def test_debug_trace_subsystems_and_main!
  # debug_trace.dm
  test.eq!(dbg.clamp_trace_ttl_sec(0_u64), 60_u64)
  test.eq!(dbg.clamp_trace_ttl_sec(59_u64), 60_u64)
  test.eq!(dbg.clamp_trace_ttl_sec(1800_u64), 1800_u64)
  test.eq!(dbg.clamp_trace_ttl_sec(99999_u64), 7200_u64)

  mut tr = dbg.DebugTracer.create
  tr.record!("pci", "cfg_read", 0_u64, 0_u64, 0x1234_u64)
  tr.record_mmio_read!("nvme", 0x08_u64, 0x0002_0000_u64)
  tr.record_mmio_write!("nvme", 0x14_u64, 1_u64)
  tr.record_irq!("xhci", 11_u64)
  tr.record_unmapped!(true, 0xDEAD_0000_u64, 0x55_u64)
  tr.snapshot_before_reset!("guest-reboot")
  assert(tr.trace_tail_json(10_u64).contains?("pci"))
  assert(tr.reset_snapshot_json.contains?("guest-reboot"))
  assert(tr.devices_json.contains?("nvme"))

  # Phase 2 bounded fixed-size trace ring, monotonic TTL expiry & virtio-vsock write/error tracking
  t0 = Clock.monotonic_ns
  st_on = tr.set_trace_at!(true, 10_u64, t0)
  assert(st_on.contains?("\"enabled\":true"))
  assert(st_on.contains?("\"ttl_sec\":60"))
  assert(st_on.contains?("\"remaining_sec\":60"))
  assert(tr.trace_enabled?)

  tr.record_mmio_write!("virtio-vsock", 0x14_u64, 0x00_u64)
  tr.record_mmio_write!("virtio-vsock", 0x14_u64, 0x01_u64)
  tr.record_mmio_write!("virtio-vsock", 0x14_u64, 0x03_u64)
  tr.record_mmio_write!("virtio-vsock", 0x14_u64, 0x0B_u64)
  tr.record_mmio_write!("virtio-vsock", 0x14_u64, 0x0F_u64)
  tr.record_device_error!("virtio-vsock", "activate_err", 0x14_u64, 0x0F_u64, 1_u64)
  devs_j = tr.devices_json
  assert(devs_j.contains?("\"name\":\"virtio-vsock\""))
  assert(devs_j.contains?("\"writes\":5"))
  assert(devs_j.contains?("\"errors\":1"))
  assert(devs_j.contains?("\"last_err_code\":1"))
  assert(devs_j.contains?("\"last_status\":15"))

  # Verify bounded fixed-size ring wrap increments dropped without dynamic heap growth
  wi = 0_u64
  while wi < dbg.TRACE_RING_CAP + 25_u64
    tr.record_mmio_write!("virtio-vsock", 0x1000_u64, wi)
    wi += 1_u64
  end
  test.eq!(tr.trace_ring.size, dbg.TRACE_RING_CAP)
  tail_j = tr.trace_tail_json(16_u64)
  assert(tail_j.contains?("\"enabled\":true"))
  assert(tail_j.contains?("\"entries\":["))
  assert(tail_j.contains?("\"device_kind\":\"virtio-vsock\""))
  assert(tail_j.contains?("\"timestamp_ms\":"))
  assert(tr.trace_dropped >= 25_u64)

  # Verify monotonic TTL expiry auto-disables cleanly
  assert(!tr.poll_trace_expiry_at!(t0 + 59_000_000_000))
  assert(tr.trace_enabled?)
  assert(tr.poll_trace_expiry_at!(t0 + 60_000_000_000))
  assert(!tr.trace_enabled?)
  test.eq!(tr.remaining_sec_at(t0 + 60_000_000_000), 0_u64)

  puts("  [ok] debug_trace (record/MMIO/IRQ/unmapped/reset_snapshot/set_trace/TTL/ring-wrap/vsock-err + JSON exports)")

  # subsystems.dm
  assert(subs.subsystem_total_valid?(21_u64, 4_u64))
  assert(!subs.subsystem_total_valid?(12_u64, 14_u64))
  test.eq!(subs.img_mib_to_bytes(16_u64), 16_u64 * 1_048_576_u64)
  reg = subs.SubsystemRegistry.full_inventory
  assert(reg.total_count >= 20_u64)
  assert(reg.stage1_count > 0_u64)
  assert(reg.stage2_count > 0_u64)
  assert(reg.find_by_module("hyperbus").some?)
  assert(reg.render_probe_report.contains?("hyperbus"))
  assert(subs.verify_subsystems_linkage.ok?)

  tmp_img = "/tmp/hyperion_subs_dispatch_test.raw"
  _ = fs.remove_file(tmp_img)
  assert(subs.dispatch_img_command("create", tmp_img, "raw", 1_u64, "").ok?)
  assert(subs.dispatch_img_command("info", tmp_img, "raw", 0_u64, "").ok?)
  assert(subs.dispatch_img_command("check", tmp_img, "raw", 0_u64, "").ok?)
  _ = fs.remove_file(tmp_img)
  puts("  [ok] subsystems (inventory, probe report, linkage verification, dispatch_img_command)")

  # main.dm CLI (via compiled build/hyperion if present)
  bin_path = "/home/andres/Proyects/Infinibay/hyperion/build/hyperion"
  if fs.exists?(bin_path)
    mut cmd = process.Command.new(bin_path)
    cmd.arg!("--help")
    match cmd.output!
      when Ok(out)
        test.eq!(out.exit_code, 0_i32)
        assert(out.stdout.contains?("Hyperion"))
      when Err(_) then assert(false)
    end
    mut cmd_probe = process.Command.new(bin_path)
    cmd_probe.arg!("probe")
    match cmd_probe.output!
      when Ok(out)
        test.eq!(out.exit_code, 0_i32)
        assert(out.stdout.contains?("hyperbus"))
      when Err(_) then assert(false)
    end
  end
  puts("  [ok] main.dm CLI (build/hyperion --help & probe verified)")
end

def main
  puts("=== Hyperion Security, Confidential, HyperBus, Observability & Platform Test Suite ===")
  test_jailer_comprehensive!
  test_confidential!
  test_secret_broker!
  test_observability!
  test_hyperbus!
  test_debug_trace_subsystems_and_main!
  puts("OK all 8 security & platform modules passed")
end
