# Hyperion — Stage 1 HyperBus & Secret Broker RSpec BDD Suite
#
# Run with: `dm test hyperion/spec/hyperbus_spec.dm`
#
# Covers:
#   - BUS-01: Unified PCIe Micro-Driver BAR0/BAR2/BAR4 ABI, session_epoch memfd layout,
#             4 KiB Telemetry Page seqlock (clean read, bounded <=3 retry recovery, livelock abort),
#             SPSC lock-free RPC rings (32-byte header, single-fetch anti-TOCTOU, capability & credit enforcement,
#             stale session_epoch rejection), Bulk Zero-Copy Slab Arena (CRC32C, generation/UAF/double-free),
#             and automatic binary `vhost-vsock` fallback transport.
#   - BUS-02: Host-Anchored Secret & Identity Broker (zero-disk Ed25519 keys, ephemeral OIDC/mTLS tokens,
#             TTL/expiry/revocation, blind-signing RPC w/ replay nonce & capability checks, volatile zeroize).
#   - BUS-03: On-Demand Capability Mounts (expiring scoped tokens, RO/RW policy, path-traversal guard,
#             MAC verification, revocation) & Zero-Copy Clipboard / DnD slab transfer.
#   - BUS-04: `vdi.computer_use` & Native DX (`sys.exec` binary stream, HFB0/UI-tree frame handle,
#             deterministic input frames, opt-in capability-gated `net.port_hint` loopback/port/UID allowlist).
#   - BUS-05: Collaborative Introspection (PSI pressure metrics -> Telemetry Page, sub-second VSS/`fsfreeze`
#             quiesce handshake & timeout fail-safe, window geometry table).

module HyperionHyperBusSpec

import std.test
import src.hyperbus as hbus
import src.secret_broker as sb

# ============================================================================
# Helpers & RSpec Factories / Trait Doubles
# ============================================================================

def make_seed(tag: UInt8) -> FixedArray[UInt8, 32]
  s = FixedArray[UInt8, 32].new(0_u8)
  i = 0_u64
  while i < 32_u64
    s[i] = ((tag.to_u64 + i * 7_u64 + 13_u64) & 0xFF_u64).to_u8
    i += 1_u64
  end
  s
end

def str_bytes(s: StrView) -> Array[UInt8]
  out = Array[UInt8].new
  i = 0
  while i < s.size
    out.push!(s[i])
    i += 1
  end
  out
end

struct GuestProfile
  vm_id: Int64
  guest_cid: UInt32
  session_epoch: UInt64
  granted_caps: UInt64
  credits: UInt64
end

#[cfg(test)]
factory GuestProfile do
  sequence(:vm_id) { |n| n }
  guest_cid     10_u32
  session_epoch 1_u64
  granted_caps  hbus.HBUS_CAP_CONTROL
  credits       64_u64

  trait :full_dx do
    granted_caps 0x0FFF_u64
  end

  trait :unprivileged do
    granted_caps 0_u64
    credits      0_u64
  end
end

trait DoorbellSink
  def notify_host!(channel: UInt16, req_id: UInt64) -> Bool
end

def dispatch_with_doorbell[D: DoorbellSink](
  mut ring: hbus.SpscRpcRing,
  frame: hbus.HBusRpcFrame,
  doorbell: D
) -> Result[UInt64, String]
  chan = frame.header.channel_id
  rid = frame.header.req_id
  seq = try ring.push!(frame)
  _ = doorbell.notify_host!(chan, rid)
  Ok(seq)
end

# ============================================================================
# BUS-01: HyperBus 3-Plane PCIe Fabric, Seqlock, SPSC Anti-TOCTOU, Slab & Vsock
# ============================================================================

#[cfg(test)]
describe "BUS-01: HyperBus (HBus) 3-Plane PCIe Fabric" do
  context "Unified Micro-Driver BAR0/BAR2/BAR4 ABI & session_epoch memfd layout" do
    it "computes verified memfd layout and exposes BAR0/BAR2/BAR4 descriptors" do
      layout = ok!(hbus.HBusMemfdLayout.compute(7_u64, 64_u64, 512_u64, 8_u64, 65536_u64))
      expect(layout.session_epoch).to_eq(7_u64)
      expect(layout.telemetry_offset).to_eq(0_u64)
      expect(layout.telemetry_size).to_eq(4096_u64)
      expect(layout.tx_ring_offset).to_eq(4096_u64)
      expect(layout.rx_ring_offset).to_eq(4096_u64 + 64_u64 * 512_u64)
      expect(layout.total_bytes).to_eq(4096_u64 + 2_u64 * 64_u64 * 512_u64 + 8_u64 * 65536_u64)

      abi = hbus.HBusMicroDriverAbi.create(layout, 0xC000_0000_u64, 0x40_0000_0000_u64, 0x40_1000_0000_u64)
      expect(abi.vendor_id).to_eq(0x4859_u16)
      expect(abi.device_id).to_eq(0x0300_u16)
      expect(abi.driver_win).to_eq("infinibay_bus.sys")
      expect(abi.driver_linux).to_eq("helios_shm")
      expect(abi.bar0.bar_index).to_eq(0_u8)
      expect(abi.bar0.is_64bit).to_eq(false)
      expect(abi.bar2.bar_index).to_eq(2_u8)
      expect(abi.bar2.is_64bit).to_eq(true)
      expect(abi.bar2.prefetchable).to_eq(true)
      expect(abi.bar4.bar_index).to_eq(4_u8)
      expect(abi.bar4.is_64bit).to_eq(true)
      expect(abi.supports_feature?(hbus.HBUS_FEAT_TELEMETRY_SEQLOCK)).to_eq(true)
      expect(abi.supports_feature?(hbus.HBUS_FEAT_VSOCK_FALLBACK)).to_eq(true)
      expect(abi.supports_feature?(hbus.HBUS_FEAT_SECRET_BROKER)).to_eq(true)
    end

    it "rejects zero session_epoch and out-of-bounds ring/slab geometry" do
      expect(hbus.HBusMemfdLayout.compute(0_u64, 64_u64, 512_u64, 8_u64, 4096_u64).err?).to_eq(true)
      expect(hbus.HBusMemfdLayout.compute(1_u64, 1_u64, 512_u64, 8_u64, 4096_u64).err?).to_eq(true)
      expect(hbus.HBusMemfdLayout.compute(1_u64, 64_u64, 16_u64, 8_u64, 4096_u64).err?).to_eq(true)
      expect(hbus.HBusMemfdLayout.compute(1_u64, 64_u64, 512_u64, 0_u64, 4096_u64).err?).to_eq(true)
    end
  end

  context "Plane 1: 4 KiB Telemetry Page seqlock with bounded <=3 retries" do
    it "publishes and reads consistent snapshots with 0 retries when uncontended" do
      mut page = hbus.TelemetryPage.create(3_u64)
      expect(page.page_bytes).to_eq(4096_u64)

      snap_in = hbus.TelemetrySnapshot.new(
        seq: 0_u64,
        session_epoch: 3_u64,
        host_monotonic_ns: 123_456_789_u64,
        guest_uptime_ns: 99_000_000_u64,
        cpu_pressure_avg10_ppm: 12500_u32,
        mem_pressure_avg10_ppm: 4200_u32,
        io_pressure_avg10_ppm: 800_u32,
        active_windows: 4_u32,
        vcpu_steal_ns: 55_000_u64,
        guest_free_mem_kb: 2_097_152_u64,
        quiesce_state: 0_u32,
        vsock_fallback_active: false
      )
      page.publish!(snap_in)
      expect(page.current_seq).to_eq(2_u64)

      got = ok!(page.read_consistent!)
      expect(got.seq).to_eq(2_u64)
      expect(got.session_epoch).to_eq(3_u64)
      expect(got.host_monotonic_ns).to_eq(123_456_789_u64)
      expect(got.cpu_pressure_avg10_ppm).to_eq(12500_u32)
      expect(got.active_windows).to_eq(4_u32)
      expect(page.total_retries).to_eq(0_u64)
    end

    it "recovers within <=2 torn reads and aborts at retry 3 to prevent livelock" do
      mut page = hbus.TelemetryPage.create(5_u64)
      page.publish!(hbus.TelemetrySnapshot.empty(5_u64))

      # 2 torn reads -> succeeds on 3rd attempt (attempt index 2 < 3)
      page.inject_torn_reads!(2_u64)
      res_ok = page.read_consistent!
      expect(res_ok.ok?).to_eq(true)
      expect(page.total_retries).to_eq(2_u64)

      # 3 torn reads -> exceeds bounded retry limit (<=3) and fails cleanly without livelock
      page.inject_torn_reads!(3_u64)
      res_err = page.read_consistent!
      expect(res_err.err?).to_eq(true)
      expect(page.total_retries).to_eq(5_u64)
    end
  end

  context "Plane 2: SPSC Lock-Free RPC Rings, Anti-TOCTOU, Capabilities & Credits" do
    it "encodes a fixed 32-byte header and dispatches frames with doorbell notification" do
      Factory.reset_sequences!
      prof = GuestProfile.factory(:full_dx)
      mut ring = ok!(hbus.SpscRpcRing.create(8_u64, 256_u64, prof.session_epoch, prof.granted_caps, prof.credits))

      frame = hbus.HBusRpcFrame.create(
        hbus.HBUS_CHAN_SYS_EXEC, 1_u16, 42_u64, prof.session_epoch, str_bytes("uname -a")
      )
      expect(frame.header.encode.size).to_eq(32_u64)

      sink = mock(DoorbellSink) do |m|
        m.expect(:notify_host!).with(hbus.HBUS_CHAN_SYS_EXEC, 42_u64).once.and_return(true)
      end

      seq_res = dispatch_with_doorbell(mut ring, frame, sink)
      expect(seq_res).to_be_ok_eq(0_u64)
      expect(ring.len).to_eq(1_u64)

      popped = ok!(ring.try_pop_validated!(hbus.HBUS_CAP_SYS_EXEC, 2_u64))
      expect(popped.header.req_id).to_eq(42_u64)
      expect(popped.payload.size).to_eq(8_u64)
      expect(ring.available_credits).to_eq(62_u64)
    end

    it "rejects capability denial, credit exhaustion, stale session_epoch, and TOCTOU slot mutation" do
      prof = GuestProfile.factory(:unprivileged)
      mut unpriv_ring = ok!(hbus.SpscRpcRing.create(4_u64, 128_u64, 1_u64, prof.granted_caps, 10_u64))
      f1 = hbus.HBusRpcFrame.create(hbus.HBUS_CHAN_SYS_EXEC, 1_u16, 1_u64, 1_u64, str_bytes("id"))
      expect(unpriv_ring.push!(f1).ok?).to_be_true
      expect(unpriv_ring.try_pop_validated!(hbus.HBUS_CAP_SYS_EXEC, 1_u64).err?).to_eq(true)

      # Credit exhaustion
      mut low_credit_ring = ok!(hbus.SpscRpcRing.create(4_u64, 128_u64, 1_u64, hbus.HBUS_CAP_SYS_EXEC, 1_u64))
      f2 = hbus.HBusRpcFrame.create(hbus.HBUS_CHAN_SYS_EXEC, 1_u16, 2_u64, 1_u64, str_bytes("ls"))
      expect(low_credit_ring.push!(f2).ok?).to_be_true
      expect(low_credit_ring.try_pop_validated!(hbus.HBUS_CAP_SYS_EXEC, 5_u64).err?).to_eq(true)

      # Stale session_epoch after bump
      mut ep_ring = ok!(hbus.SpscRpcRing.create(4_u64, 128_u64, 1_u64, hbus.HBUS_CAP_CONTROL, 10_u64))
      f3 = hbus.HBusRpcFrame.create(hbus.HBUS_CHAN_CONTROL, 1_u16, 3_u64, 1_u64, str_bytes("ping"))
      expect(ep_ring.push!(f3).ok?).to_be_true
      expect(ep_ring.bump_session_epoch!(2_u64).ok?).to_be_true
      expect(ep_ring.try_pop_validated!(hbus.HBUS_CAP_CONTROL, 1_u64).err?).to_eq(true)

      # Anti-TOCTOU: guest mutates payload_len in shared backing to exceed max_payload (96 bytes)
      mut toctou_ring = ok!(hbus.SpscRpcRing.create(4_u64, 128_u64, 1_u64, hbus.HBUS_CAP_CONTROL, 10_u64))
      f4 = hbus.HBusRpcFrame.create(hbus.HBUS_CHAN_CONTROL, 1_u16, 4_u64, 1_u64, str_bytes("ok"))
      expect(toctou_ring.push!(f4).ok?).to_be_true
      # Offset 12..15 is payload_len; write 0x00010000 (65536 > 96) directly into shared slot 0
      toctou_ring.raw_mutate_slot_byte!(0_u64, 14_u64, 1_u8)
      expect(toctou_ring.try_pop_validated!(hbus.HBUS_CAP_CONTROL, 1_u64).err?).to_eq(true)
      expect(toctou_ring.rejected_frames).to_eq(1_u64)

      # Valid frame popped is isolated from subsequent shared-memory overwrite
      f5 = hbus.HBusRpcFrame.create(hbus.HBUS_CHAN_CONTROL, 1_u16, 5_u64, 1_u64, str_bytes("safe"))
      expect(toctou_ring.push!(f5).ok?).to_be_true
      popped = ok!(toctou_ring.try_pop_validated!(hbus.HBUS_CAP_CONTROL, 1_u64))
      # Mutate slot 1 after pop; private copy in `popped` must be untouched
      toctou_ring.raw_mutate_slot_byte!(1_u64, 32_u64, 0xFF_u8)
      expect(popped.payload[0]).to_eq(115_u8) # 's'
    end
  end

  context "Plane 3: Bulk Zero-Copy Slab Arena & Automatic vhost-vsock Fallback" do
    it "allocates, verifies CRC32C, and prevents use-after-free & double-free via generation counters" do
      mut arena = ok!(hbus.SlabArena.create(2_u64, 4096_u64, 1_u64))
      mut desc = ok!(arena.alloc_slab!(16_u64))
      expect(arena.available_slabs).to_eq(1_u64)

      payload = str_bytes("zero-copy-slab!")
      expect(arena.write_slab!(mut desc, payload).ok?).to_be_true
      read_back = ok!(arena.read_slab(desc))
      expect(read_back.size).to_eq(15_u64)
      expect(read_back[0]).to_eq(122_u8) # 'z'

      # Free slab -> generation increments; old descriptor cannot be read or double-freed
      expect(arena.free_slab!(desc).ok?).to_be_true
      expect(arena.available_slabs).to_eq(2_u64)
      expect(arena.read_slab(desc).err?).to_eq(true)
      expect(arena.free_slab!(desc).err?).to_eq(true)
    end

    it "automatically falls back to binary vhost-vsock transport when PCIe is unavailable" do
      t_pcie = ok!(hbus.HBusTransport.negotiate(true, 10_u32, 4_u64))
      expect(t_pcie.pcie_direct?).to_eq(true)

      # Invalid CID (< 3) rejected when PCIe is unavailable
      expect(hbus.HBusTransport.negotiate(false, 2_u32, 4_u64).err?).to_eq(true)

      mut t_fb = ok!(hbus.HBusTransport.negotiate(false, 12_u32, 4_u64))
      expect(t_fb.vsock_fallback?).to_eq(true)
      expect(t_fb.fallback_reason).to_eq("pcie_bar_unavailable")

      frame = hbus.HBusRpcFrame.create(hbus.HBUS_CHAN_CONTROL, 9_u16, 77_u64, 4_u64, str_bytes("hello-vsock"))
      sent_len = ok!(t_fb.send_vsock_binary!(frame))
      expect(sent_len).to_eq(32_u64 + 11_u64)

      # Loopback wire bytes into RX and validate through verified validator
      t_fb.inject_vsock_rx!(frame.encode_wire)
      recvd = ok!(t_fb.recv_vsock_binary!(hbus.HBUS_CAP_CONTROL, hbus.HBUS_CAP_CONTROL, 5_u64))
      expect(recvd.header.req_id).to_eq(77_u64)
      expect(recvd.payload.size).to_eq(11_u64)
    end
  end
end

# ============================================================================
# BUS-02: Host-Anchored Secret & Identity Broker
# ============================================================================

#[cfg(test)]
describe "BUS-02: Host-Anchored Secret & Identity Broker" do
  it "issues & verifies ephemeral OIDC/mTLS tokens and enforces TTL, expiry & revocation" do
    mut broker = ok!(sb.SecretBroker.create(2_u64))
    expect(broker.register_key!("host-idp-1", make_seed(1_u8)).ok?).to_be_true

    now = 1_000_000_000_u64
    oidc = ok!(broker.issue_ephemeral_token!(
      "host-idp-1", sb.CredentialKind::OidcJwt,
      "vm:dev-42", "https://api.infinibay.local", 300_u64, now, sb.SECRET_CAP_TOKEN
    ))

    expect(broker.verify_token(oidc, "host-idp-1", now + 10_000_000_000_u64)).to_be_ok_eq(true)
    # Expired at now + 300s
    expect(broker.verify_token(oidc, "host-idp-1", now + 300_000_000_000_u64).err?).to_eq(true)

    # mTLS token issuance & explicit revocation
    mtls = ok!(broker.issue_ephemeral_token!(
      "host-idp-1", sb.CredentialKind::MtlsClientCert,
      "spiffe://infinibay/vm/42", "internal-mesh", 60_u64, now, sb.SECRET_CAP_TOKEN
    ))
    expect(broker.verify_token(mtls, "host-idp-1", now + 1_000_u64)).to_be_ok_eq(true)
    expect(broker.revoke_token!(mtls.token_id)).to_eq(true)
    expect(broker.verify_token(mtls, "host-idp-1", now + 2_000_u64).err?).to_eq(true)

    # Capability denial & excessive TTL (>3600s)
    expect(broker.issue_ephemeral_token!(
      "host-idp-1", sb.CredentialKind::OidcJwt, "a", "b", 60_u64, now, 0_u64
    ).err?).to_eq(true)
    expect(broker.issue_ephemeral_token!(
      "host-idp-1", sb.CredentialKind::OidcJwt, "a", "b", 7200_u64, now, sb.SECRET_CAP_TOKEN
    ).err?).to_eq(true)
  end

  it "performs blind Ed25519 signing, blocks replay nonces, and zeroizes all keys on seal" do
    mut broker = ok!(sb.SecretBroker.create(9_u64))
    expect(broker.register_key!("ssh-agent-key", make_seed(42_u8)).ok?).to_be_true

    req = sb.BlindSignRequest.new(
      req_id: 101_u64,
      session_epoch: 9_u64,
      key_id: "ssh-agent-key".to_string,
      nonce: 9001_u64,
      purpose: "git-commit-sign".to_string,
      payload: str_bytes("sha256:deadbeefcafebabe")
    )

    # Capability denied without SECRET_CAP_SIGN
    expect(broker.blind_sign!(req, sb.SECRET_CAP_TOKEN).err?).to_eq(true)

    # Succeeds with SECRET_CAP_SIGN and verifies cryptographically
    resp = ok!(broker.blind_sign!(req, sb.SECRET_CAP_SIGN))
    expect(broker.verify_blind_signature(req, resp)).to_eq(true)

    # Replay with same nonce is rejected
    expect(broker.blind_sign!(req, sb.SECRET_CAP_SIGN).err?).to_eq(true)

    # Volatile zeroize wipes all host seeds and seals the broker
    broker.zeroize_all!
    expect(broker.sealed?).to_eq(true)
    expect(broker.all_keys_zeroized?).to_eq(true)

    req2 = sb.BlindSignRequest.new(
      req_id: 102_u64,
      session_epoch: 9_u64,
      key_id: "ssh-agent-key".to_string,
      nonce: 9002_u64,
      purpose: "post-seal".to_string,
      payload: str_bytes("blocked")
    )
    expect(broker.blind_sign!(req2, sb.SECRET_CAP_SIGN).err?).to_eq(true)
  end
end

# ============================================================================
# BUS-03: On-Demand Capability Mounts & Zero-Copy Clipboard / DnD Slab
# ============================================================================

#[cfg(test)]
describe "BUS-03: On-Demand Capability Mounts & Zero-Copy Clipboard / DnD" do
  it "enforces expiring scoped mount tokens, RO/RW policy, MAC integrity, revocation & path traversal" do
    mut mgr = hbus.CapabilityMountManager.create(1_u64, make_seed(99_u8))
    now = 500_000_u64

    # Path traversal rejected
    expect(mgr.issue_token!("/mnt/../etc", "/srv/work", hbus.MountPolicy::ReadOnly, now, 1000_u64, hbus.HBUS_CAP_MOUNT_RO).err?).to_eq(true)

    # ReadOnly token allows read, denies write, denies after expiry
    ro = ok!(mgr.issue_token!("/mnt/docs", "/srv/tenant/docs", hbus.MountPolicy::ReadOnly, now, 1000_u64, hbus.HBUS_CAP_MOUNT_RO))
    expect(mgr.authorize_access(ro.token_id, ro.scope_mac, false, now + 500_u64)).to_be_ok_eq("/srv/tenant/docs")
    expect(mgr.authorize_access(ro.token_id, ro.scope_mac, true, now + 500_u64).err?).to_eq(true)
    expect(mgr.authorize_access(ro.token_id, ro.scope_mac, false, now + 1000_u64).err?).to_eq(true)

    # Tampered MAC rejected
    bad_mac = make_seed(7_u8)
    expect(mgr.authorize_access(ro.token_id, bad_mac, false, now + 100_u64).err?).to_eq(true)

    # ReadWrite token requires HBUS_CAP_MOUNT_RW and respects revocation
    expect(mgr.issue_token!("/mnt/rw", "/srv/rw", hbus.MountPolicy::ReadWrite, now, 1000_u64, hbus.HBUS_CAP_MOUNT_RO).err?).to_eq(true)
    rw = ok!(mgr.issue_token!("/mnt/rw", "/srv/rw", hbus.MountPolicy::ReadWrite, now, 1000_u64, hbus.HBUS_CAP_MOUNT_RW))
    expect(mgr.authorize_access(rw.token_id, rw.scope_mac, true, now + 100_u64)).to_be_ok_eq("/srv/rw")
    expect(mgr.revoke_token!(rw.token_id)).to_eq(true)
    expect(mgr.authorize_access(rw.token_id, rw.scope_mac, true, now + 200_u64).err?).to_eq(true)
  end

  it "transfers clipboard & DnD payloads zero-copy via SlabArena and frees slab on consume" do
    mut arena = ok!(hbus.SlabArena.create(4_u64, 4096_u64, 1_u64))
    mut clip = hbus.ClipboardSlabChannel.create

    # Capability denied without HBUS_CAP_CLIPBOARD
    expect(clip.publish_transfer!(
      mut arena, hbus.TransferDirection::HostToGuest, "text/plain", str_bytes("hi"), false, "", 0_u64
    ).err?).to_eq(true)

    # DnD path traversal filename rejected
    expect(clip.publish_transfer!(
      mut arena, hbus.TransferDirection::HostToGuest, "application/octet-stream", str_bytes("x"), true, "../evil.sh", hbus.HBUS_CAP_DND
    ).err?).to_eq(true)

    offer = ok!(clip.publish_transfer!(
      mut arena, hbus.TransferDirection::HostToGuest, "text/plain", str_bytes("HyperBus Clipboard!"), false, "", hbus.HBUS_CAP_CLIPBOARD
    ))
    expect(arena.available_slabs).to_eq(3_u64)

    received = ok!(clip.consume_transfer!(mut arena, offer.transfer_id))
    expect(received.size).to_eq(19_u64)
    expect(arena.available_slabs).to_eq(4_u64)
  end
end

# ============================================================================
# BUS-04: `vdi.computer_use` & Native DX Channel
# ============================================================================

#[cfg(test)]
describe "BUS-04: vdi.computer_use & Native DX Channel" do
  it "streams sys.exec requests, HFB0/UI-tree frames, and monotonic deterministic input" do
    mut exec_ch = hbus.ExecStreamChannel.create
    args = Array[String].new
    args.push!("-la".to_string)

    expect(exec_ch.submit_exec!("ls", args, "/workspace", 500_u32, 0_u64).err?).to_eq(true)
    req = ok!(exec_ch.submit_exec!("ls", args, "/workspace", 500_u32, hbus.HBUS_CAP_SYS_EXEC))
    expect(req.exec_id).to_eq(1_u64)
    exec_ch.push_chunk!(hbus.ExecChunk.new(exec_id: req.exec_id, stream_id: 1_u8, seq: 0_u32, data: str_bytes("ok\n"), eof: true))
    exec_ch.finish_exec!(hbus.ExecExit.new(exec_id: req.exec_id, exit_code: 0_i32, elapsed_us: 320_u64))
    expect(exec_ch.chunk_count).to_eq(1_u64)
    expect(exec_ch.exit_count).to_eq(1_u64)

    mut cu = hbus.ComputerUseChannel.create
    mut arena = ok!(hbus.SlabArena.create(2_u64, 4096_u64, 1_u64))
    desc = ok!(arena.alloc_slab!(1024_u64))
    hfb = hbus.Hfb0FrameHandle.new(
      frame_seq: 10_u64, width: 1920_u32, height: 1080_u32, stride: 7680_u32,
      format_fourcc: 0x34325241_u32, slab_desc: desc,
      damage_x: 0_u32, damage_y: 0_u32, damage_w: 1920_u32, damage_h: 1080_u32
    )
    nodes = Array[hbus.UiTreeNode].new
    nodes.push!(hbus.UiTreeNode.new(
      node_id: 1_u64, parent_id: 0_u64, role: "button".to_string, name: "Run".to_string,
      x: 100_i32, y: 200_i32, width: 80_u32, height: 32_u32, focused: true, enabled: true
    ))
    tree = hbus.UiTreeSnapshot.new(frame_seq: 10_u64, captured_at_ns: 1000_u64, nodes: nodes)

    expect(cu.register_frame!(hfb, tree, 0_u64).err?).to_eq(true)
    expect(cu.register_frame!(hfb, tree, hbus.HBUS_CAP_COMPUTER_USE).ok?).to_eq(true)
    expect(cu.ui_node_count).to_eq(1_u64)

    in1 = hbus.DeterministicInputFrame.new(
      seq: 1_u64, target_frame_seq: 10_u64, timestamp_ns: 1100_u64,
      kind: hbus.InputKind::PointerMoveAbs, code: 0_u32, x: 140_i32, y: 216_i32, value: 0_i32
    )
    expect(cu.submit_input!(in1, hbus.HBUS_CAP_COMPUTER_USE).ok?).to_eq(true)
    # Non-monotonic seq rejected
    expect(cu.submit_input!(in1, hbus.HBUS_CAP_COMPUTER_USE).err?).to_eq(true)
    expect(cu.input_count).to_eq(1_u64)
  end

  it "gates net.port_hint by opt-in, capability, loopback-only, port range, and UID allowlist" do
    mut disabled = hbus.PortHintRegistry.create_disabled
    expect(disabled.register_hint!("127.0.0.1", 3000_u16, 1000_u32, "dev", hbus.HBUS_CAP_NET_PORT_HINT).err?).to_eq(true)

    mut reg = hbus.PortHintRegistry.create_opt_in(3000_u16, 8999_u16, 1000_u32)
    # Missing capability
    expect(reg.register_hint!("127.0.0.1", 3000_u16, 1000_u32, "dev", 0_u64).err?).to_eq(true)
    # Non-loopback address rejected
    expect(reg.register_hint!("0.0.0.0", 3000_u16, 1000_u32, "dev", hbus.HBUS_CAP_NET_PORT_HINT).err?).to_eq(true)
    # Port outside allowlist rejected
    expect(reg.register_hint!("127.0.0.1", 22_u16, 1000_u32, "ssh", hbus.HBUS_CAP_NET_PORT_HINT).err?).to_eq(true)
    # Wrong UID rejected
    expect(reg.register_hint!("127.0.0.1", 3000_u16, 0_u32, "root-svc", hbus.HBUS_CAP_NET_PORT_HINT).err?).to_eq(true)
    # Valid loopback + allowlisted port + UID + capability succeeds (IPv4 & IPv6 loopback)
    expect(reg.register_hint!("127.0.0.1", 3000_u16, 1000_u32, "vite", hbus.HBUS_CAP_NET_PORT_HINT).ok?).to_eq(true)
    expect(reg.register_hint!("::1", 8080_u16, 1000_u32, "api", hbus.HBUS_CAP_NET_PORT_HINT).ok?).to_eq(true)
    expect(reg.hint_count).to_eq(2_u64)
  end
end

# ============================================================================
# BUS-05: Collaborative Introspection (PSI, Sub-Second Quiesce, Window Geometry)
# ============================================================================

#[cfg(test)]
describe "BUS-05: Collaborative Introspection" do
  it "executes sub-second VSS/fsfreeze quiesce handshake and aborts on timeout" do
    mut q = hbus.QuiesceHandshake.create
    # Timeout > 1000ms rejected (must be sub-second)
    expect(q.request_freeze!(1_u64, 2500_u64, 1_000_000_u64, hbus.HBUS_CAP_QUIESCE).err?).to_eq(true)
    # Capability denied
    expect(q.request_freeze!(1_u64, 500_u64, 1_000_000_u64, 0_u64).err?).to_eq(true)

    # Sub-second freeze -> ack within 120ms -> thaw -> running
    expect(q.request_freeze!(1_u64, 500_u64, 10_000_000_u64, hbus.HBUS_CAP_QUIESCE).ok?).to_eq(true)
    dur_us = ok!(q.ack_frozen!(1_u64, 130_000_000_u64))
    expect(dur_us).to_eq(120_000_u64)
    expect(q.state_code).to_eq(2_u32) # Frozen
    expect(q.request_thaw!(1_u64).ok?).to_eq(true)
    expect(q.ack_thawed!(1_u64).ok?).to_eq(true)
    expect(q.state_code).to_eq(0_u32) # Running

    # Timeout fail-safe
    expect(q.request_freeze!(2_u64, 200_u64, 1_000_000_000_u64, hbus.HBUS_CAP_QUIESCE).ok?).to_eq(true)
    expect(q.check_timeout!(1_250_000_000_u64)).to_eq(true)
    expect(q.state_code).to_eq(4_u32) # Failed
  end

  it "tracks window geometry metadata and publishes PSI + introspection to TelemetryPage" do
    mut wt = hbus.WindowGeometryTable.create
    wt.upsert!(hbus.WindowGeometry.new(
      window_id: 10_u64, pid: 400_u32, title: "Terminal".to_string, app_id: "foot".to_string,
      x: 0_i32, y: 0_i32, width: 1280_u32, height: 720_u32, z_order: 1_i32, focused: false, visible: true
    ))
    wt.upsert!(hbus.WindowGeometry.new(
      window_id: 20_u64, pid: 500_u32, title: "Editor".to_string, app_id: "zed".to_string,
      x: 100_i32, y: 50_i32, width: 1440_u32, height: 900_u32, z_order: 2_i32, focused: true, visible: true
    ))
    expect(wt.count).to_eq(2_u64)
    expect(wt.focused_window_id).to_eq(Some(20_u64))

    psi = hbus.PsiSnapshot.new(
      cpu: hbus.PsiMetric.new(some_avg10_ppm: 25000_u32, some_avg60_ppm: 18000_u32, some_avg300_ppm: 10000_u32, full_avg10_ppm: 0_u32, full_total_us: 0_u64),
      memory: hbus.PsiMetric.new(some_avg10_ppm: 5000_u32, some_avg60_ppm: 4000_u32, some_avg300_ppm: 2000_u32, full_avg10_ppm: 1000_u32, full_total_us: 500_u64),
      io: hbus.PsiMetric.new(some_avg10_ppm: 1200_u32, some_avg60_ppm: 900_u32, some_avg300_ppm: 600_u32, full_avg10_ppm: 200_u32, full_total_us: 100_u64),
      captured_at_ns: 9_000_000_u64
    )
    q = hbus.QuiesceHandshake.create
    mut page = hbus.TelemetryPage.create(6_u64)

    hbus.publish_introspection_to_telemetry!(
      mut page, psi, q, wt, false, 6_u64, 9_000_000_u64, 5_000_000_u64, 12_000_u64, 4_000_000_u64
    )
    snap = ok!(page.read_consistent!)
    expect(snap.cpu_pressure_avg10_ppm).to_eq(25000_u32)
    expect(snap.mem_pressure_avg10_ppm).to_eq(5000_u32)
    expect(snap.io_pressure_avg10_ppm).to_eq(1200_u32)
    expect(snap.active_windows).to_eq(2_u32)
    expect(snap.quiesce_state).to_eq(0_u32)

    expect(wt.remove!(20_u64)).to_eq(true)
    expect(wt.count).to_eq(1_u64)
    expect(wt.focused_window_id).to_eq(None)
  end
end

# ============================================================================
# WAVE A LIVE KERNEL TESTS: Dual-Mapped Linux `memfd_create` + `MAP_SHARED`
# ============================================================================

#[cfg(test)]
describe "WAVE A LIVE: Kernel memfd Dual-Mapping, Path-Segment Guard & Bounded Nonce Window" do
  it "transfers Telemetry seqlock, SPSC RPC frames & Slab Arena zero-copy across two distinct mmap views of one memfd" do
    layout = ok!(hbus.HBusMemfdLayout.compute(11_u64, 16_u64, 256_u64, 4_u64, 4096_u64))
    caps = hbus.HBUS_CAP_SYS_EXEC | hbus.HBUS_CAP_CONTROL

    mut host_view = ok!(hbus.LiveHBusRegion.create(layout, caps, 32_u64))
    mut guest_view = ok!(hbus.LiveHBusRegion.attach_fd(host_view.raw_fd, layout, caps, 32_u64))

    expect(host_view.mapped?).to_eq(true)
    expect(guest_view.mapped?).to_eq(true)
    # Two independent virtual address mappings backed by the exact same kernel memfd!
    expect(host_view.base_addr != guest_view.base_addr).to_eq(true)

    # 1. Plane 1: Host publishes TelemetrySnapshot via Release-fenced seqlock; Guest reads via Acquire-fenced seqlock
    snap_in = hbus.TelemetrySnapshot.new(
      seq: 0_u64, session_epoch: 11_u64, host_monotonic_ns: 777_000_000_u64,
      guest_uptime_ns: 555_000_000_u64, cpu_pressure_avg10_ppm: 9900_u32,
      mem_pressure_avg10_ppm: 3300_u32, io_pressure_avg10_ppm: 1100_u32,
      active_windows: 3_u32, vcpu_steal_ns: 4096_u64, guest_free_mem_kb: 1_048_576_u64,
      quiesce_state: 0_u32, vsock_fallback_active: false
    )
    seq_out = ok!(host_view.publish_telemetry!(snap_in))
    expect(seq_out).to_eq(2_u64)

    got_snap = ok!(guest_view.read_telemetry_consistent)
    expect(got_snap.seq).to_eq(2_u64)
    expect(got_snap.session_epoch).to_eq(11_u64)
    expect(got_snap.host_monotonic_ns).to_eq(777_000_000_u64)
    expect(got_snap.cpu_pressure_avg10_ppm).to_eq(9900_u32)
    expect(got_snap.active_windows).to_eq(3_u32)

    # 2. Plane 2: Guest pushes SPSC RPC frame into shared memfd; Host pops & validates single-fetch copy
    tx_frame = hbus.HBusRpcFrame.create(
      hbus.HBUS_CHAN_SYS_EXEC, 7_u16, 1234_u64, 11_u64, str_bytes("live-memfd-rpc")
    )
    pushed_seq = ok!(guest_view.push_tx_rpc!(tx_frame))
    expect(pushed_seq).to_eq(0_u64)

    popped = ok!(host_view.pop_tx_rpc_validated!(hbus.HBUS_CAP_SYS_EXEC, 3_u64))
    expect(popped.header.req_id).to_eq(1234_u64)
    expect(popped.payload.size).to_eq(14_u64)
    expect(popped.payload[0]).to_eq(108_u8) # 'l'
    expect(host_view.available_credits).to_eq(29_u64)

    # 3. Plane 3: Guest writes zero-copy Bulk Slab Arena in shared memfd; Host reads & verifies CRC32C
    slab_data = str_bytes("Zero-Copy Kernel memfd Slab Payload!")
    desc = ok!(guest_view.write_slab_shared!(2_u32, 64_u64, slab_data, 1_u32))
    host_read = ok!(host_view.read_slab_shared(desc))
    expect(host_read.size).to_eq(36_u64)
    expect(host_read[0]).to_eq(90_u8) # 'Z'
    expect(host_read[35]).to_eq(33_u8) # '!'

    guest_view.close!
    host_view.close!
  end

  it "allows benign filenames containing '..' while strictly rejecting '..' path traversal segments" do
    mut mgr = hbus.CapabilityMountManager.create(1_u64, make_seed(55_u8))
    # Benign filename with double-dot inside segment is allowed
    ok_tok = mgr.issue_token!("/mnt/a..b.txt", "/srv/work/file..v2.bin", hbus.MountPolicy::ReadOnly, 100_u64, 500_u64, hbus.HBUS_CAP_MOUNT_RO)
    expect(ok_tok.ok?).to_eq(true)

    # Actual traversal segments are strictly rejected
    expect(mgr.issue_token!("..", "/srv/work", hbus.MountPolicy::ReadOnly, 100_u64, 500_u64, hbus.HBUS_CAP_MOUNT_RO).err?).to_eq(true)
    expect(mgr.issue_token!("../secret", "/srv/work", hbus.MountPolicy::ReadOnly, 100_u64, 500_u64, hbus.HBUS_CAP_MOUNT_RO).err?).to_eq(true)
    expect(mgr.issue_token!("/mnt/sub/..", "/srv/work", hbus.MountPolicy::ReadOnly, 100_u64, 500_u64, hbus.HBUS_CAP_MOUNT_RO).err?).to_eq(true)
  end

  it "bounds SecretBroker replay-nonce tracking with a fixed circular eviction window" do
    mut broker = ok!(sb.SecretBroker.create(3_u64, 4_u64))
    expect(broker.register_key!("k1", make_seed(77_u8)).ok?).to_be_true

    # Sign 6 distinct nonces into a window of size 4 -> tracked count stays capped at 4
    n = 1_u64
    while n <= 6_u64
      req = sb.BlindSignRequest.new(
        req_id: n, session_epoch: 3_u64, key_id: "k1".to_string,
        nonce: n, purpose: "win-test".to_string, payload: str_bytes("msg")
      )
      expect(broker.blind_sign!(req, sb.SECRET_CAP_SIGN).ok?).to_eq(true)
      n += 1_u64
    end
    expect(broker.tracked_nonce_count).to_eq(4_u64)

    # Recent nonce 6 is still in the window -> replay rejected
    dup_recent = sb.BlindSignRequest.new(
      req_id: 99_u64, session_epoch: 3_u64, key_id: "k1".to_string,
      nonce: 6_u64, purpose: "win-test".to_string, payload: str_bytes("msg")
    )
    expect(broker.blind_sign!(dup_recent, sb.SECRET_CAP_SIGN).err?).to_eq(true)
  end
end
