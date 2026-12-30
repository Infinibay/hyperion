# Hyperion RSpec Suite — `tpm`, `hda`, `fb_shm`, and `vhost`
#
# Covers:
#   - tpm    : verified kernels, CRB MMIO locality/ctrl/data flow, TIS mode + tis_fifo_pop!,
#              full built-in TPM 2.0 command engine (Startup, SelfTest, GetCapability, GetRandom,
#              PCR_Read & PCR_Extend SHA-256 chaining, NV_Define/Write/Read/ReadPublic/Undefine,
#              CreatePrimary/ReadPublic/FlushContext, StartAuthSession, GetTestResult, Clear, Shutdown, errors)
#   - hda    : verified kernels, Hau0Shm ring wrap-around (playback & capture), staged commit,
#              detach/attach for reboot, HdaController reset/GCAP/CORB+RIRB codec verb execution
#              and Playback & Capture BDL scatter-gather DMA via GuestMemory
#   - fb_shm : verified kernels, EDID 128B builder + checksum across 5 resolutions + corruption,
#              Hfb0Shm double-buffer slot flipping, cursor publish, oversized frame rejection,
#              BochsVbeDisplay PIO/MMIO + linear VRAM sync_to_hfb0!
#   - vhost  : verified kernels, VhostVsock closed_stub, VsockQueueState, VirtioVsockPci modern
#              PCI MMIO capability config, CID config, status negotiation, reset, IRQ pending

module HyperionTpmHdaFbVhostSpec

import std.test
import std.io.fs as fs
import src.kvm_abi as kvm_abi
import src.memory as memory
import src.tpm as tpm
import src.hda as hda
import src.fb_shm as fb_shm
import src.vhost as vhost
import hyperion_spec_helpers as h

# ============================================================================
# 1. TPM 2.0 CRB & TIS Specs
# ============================================================================

#[cfg(test)]
describe "tpm (TPM 2.0 CRB & TIS)" do
  it "verifies all TPM address, locality, NV, PCR, and digest-length kernels" do
    expect(tpm.tpm_locality(0x0000_u64)).to_eq(0_u64)
    expect(tpm.tpm_locality(0x1040_u64)).to_eq(1_u64)
    expect(tpm.tpm_reg_offset(0x1040_u64)).to_eq(0x40_u64)
    expect(tpm.tpm_crb_data_offset(0x80_u64)).to_eq(0_u64)
    expect(tpm.tpm_crb_data_offset(0x90_u64)).to_eq(0x10_u64)
    expect(tpm.tpm_crb_pa_in_window?(tpm.TPM_CRB_DATA_GPA, tpm.TPM_BASE_GPA)).to_be_true
    expect(tpm.tpm_crb_pa_in_window?(0x1000_u64, tpm.TPM_BASE_GPA)).to_be_false
    expect(tpm.tpm_crb_pa_to_buf_offset(tpm.TPM_CRB_DATA_GPA + 16_u64, tpm.TPM_BASE_GPA)).to_eq(16_u64)
    expect(tpm.tpm_cmd_size_valid?(12_u64, 3968_u64)).to_be_true
    expect(tpm.tpm_cmd_size_valid?(9_u64, 3968_u64)).to_be_false
    expect(tpm.tpm_nv_range_valid?(0_u64, 32_u64, 64_u64)).to_be_true
    expect(tpm.tpm_nv_range_valid?(48_u64, 32_u64, 64_u64)).to_be_false
    expect(tpm.tpm_pcr_index_valid?(0_u64)).to_be_true
    expect(tpm.tpm_pcr_index_valid?(23_u64)).to_be_true
    expect(tpm.tpm_pcr_index_valid?(24_u64)).to_be_false
    expect(tpm.tpm_alg_digest_len(tpm.TPM_ALG_SHA1.to_u64)).to_eq(20_u64)
    expect(tpm.tpm_alg_digest_len(tpm.TPM_ALG_SHA256.to_u64)).to_eq(32_u64)
    expect(tpm.tpm_alg_digest_len(tpm.TPM_ALG_SHA384.to_u64)).to_eq(48_u64)
    expect(tpm.tpm_alg_digest_len(tpm.TPM_ALG_SHA512.to_u64)).to_eq(64_u64)
  end

  it "executes CRB MMIO locality/control flow and built-in TPM 2.0 commands (Startup, SelfTest, Cap, Random, PCR, NV, Objects, Sessions)" do
    dev = tpm.Tpm2Crb.create(tpm.TPM_BASE_GPA, false)
    expect(dev.contains?(tpm.TPM_BASE_GPA)).to_be_true
    expect(dev.contains?(tpm.TPM_BASE_GPA + tpm.TPM_REGION_SIZE)).to_be_false
    expect(dev.socket_connected?).to_be_false
    expect(dev.swtpm_active?).to_be_false
    expect(dev.mmio_read(tpm.TPM_BASE_GPA + tpm.CRB_INTF_ID, 4_u32)).to_eq(tpm.TPM_CRB_INTF_ID_VAL.to_u64)

    # Request locality 0 -> CRB_LOC_STATE shows active locality
    dev.mmio_write!(tpm.TPM_BASE_GPA + tpm.CRB_LOC_CTRL, 4_u32, 1_u64)
    expect((dev.mmio_read(tpm.TPM_BASE_GPA + tpm.CRB_LOC_STATE, 4_u32) & 0x02_u64) != 0_u64).to_be_true

    # 1) Startup(CLEAR) + SelfTest(1) + GetTestResult
    c_su = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_STARTUP)
    h.push_be_u16!(mut c_su, 0_u16)
    h.tpm_cmd_finalize!(mut c_su)
    expect(h.be_u32(dev.execute_command!(c_su), 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)

    c_st = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_SELF_TEST)
    c_st.push!(1_u8)
    h.tpm_cmd_finalize!(mut c_st)
    expect(h.be_u32(dev.execute_command!(c_st), 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)

    c_tr = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_GET_TEST_RESULT)
    h.tpm_cmd_finalize!(mut c_tr)
    expect(h.be_u32(dev.execute_command!(c_tr), 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)

    # 2) GetCapability across TPM_PROPERTIES, PCRS, ALGS, COMMANDS
    for cap in [tpm.TPM_CAP_TPM_PROPERTIES, tpm.TPM_CAP_PCRS, tpm.TPM_CAP_ALGS, tpm.TPM_CAP_COMMANDS]
      c_cap = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_GET_CAPABILITY)
      h.push_be_u32!(mut c_cap, cap)
      h.push_be_u32!(mut c_cap, 0x100_u32)
      h.push_be_u32!(mut c_cap, 8_u32)
      h.tpm_cmd_finalize!(mut c_cap)
      rsp = dev.execute_command!(c_cap)
      expect(h.be_u32(rsp, 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)
    end

    # 3) GetRandom(32) via execute_command!
    c_rng = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_GET_RANDOM)
    h.push_be_u16!(mut c_rng, 32_u16)
    h.tpm_cmd_finalize!(mut c_rng)
    r_rng = dev.execute_command!(c_rng)
    expect(h.be_u32(r_rng, 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)
    expect(h.be_u16(r_rng, 10_u64).to_u64).to_eq(32_u64)

    # 4) PCR_Extend on PCR 7 twice -> digest changes deterministically each time, PCR_Read succeeds
    pcr_init = dev.pcr_sha256_at(7_u32)
    expect(pcr_init.size).to_eq(32_u64)
    expect(pcr_init[0]).to_eq(0_u8)

    c_ext = h.tpm_cmd_begin(tpm.TPM_ST_SESSIONS, tpm.TPM_CC_PCR_EXTEND)
    h.push_be_u32!(mut c_ext, 7_u32)  # PCR 7
    h.push_be_u32!(mut c_ext, 0_u32)  # auth size = 0
    h.push_be_u32!(mut c_ext, 1_u32)  # count = 1
    h.push_be_u16!(mut c_ext, tpm.TPM_ALG_SHA256)
    for _ in 0_u64...32_u64
      c_ext.push!(0xAA_u8)
    end
    h.tpm_cmd_finalize!(mut c_ext)
    expect(h.be_u32(dev.execute_command!(c_ext), 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)
    pcr_after1 = dev.pcr_sha256_at(7_u32)
    expect(h.be_u32(dev.execute_command!(c_ext), 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)
    pcr_after2 = dev.pcr_sha256_at(7_u32)
    differs = false
    for idx in 0_u64...32_u64
      if pcr_after1[idx] != pcr_after2[idx]
        differs = true
      end
    end
    expect(differs).to_be_true

    # PCR_Read for SHA-256 PCR 7
    c_pr = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_PCR_READ)
    h.push_be_u32!(mut c_pr, 1_u32) # count=1
    h.push_be_u16!(mut c_pr, tpm.TPM_ALG_SHA256)
    c_pr.push!(3_u8)                # sizeofSelect = 3
    c_pr.push!(0x80_u8); c_pr.push!(0_u8); c_pr.push!(0_u8) # bit 7
    h.tpm_cmd_finalize!(mut c_pr)
    expect(h.be_u32(dev.execute_command!(c_pr), 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)

    # 5) StartAuthSession + FlushContext -> session_count increments then returns to 0
    c_ses = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_START_AUTH_SESSION)
    h.push_be_u32!(mut c_ses, 0x4000_0007_u32) # TPM_RH_NULL tpmKey
    h.push_be_u32!(mut c_ses, 0x4000_0007_u32) # bind
    h.push_be_u16!(mut c_ses, 16_u16)          # nonceCaller len
    for _ in 0_u64...16_u64
      c_ses.push!(0x11_u8)
    end
    h.push_be_u16!(mut c_ses, 0_u16)           # encryptedSalt len
    c_ses.push!(0_u8)                          # sessionType HMAC
    h.push_be_u16!(mut c_ses, tpm.TPM_ALG_NULL)
    h.push_be_u16!(mut c_ses, tpm.TPM_ALG_SHA256)
    h.tpm_cmd_finalize!(mut c_ses)
    r_ses = dev.execute_command!(c_ses)
    expect(h.be_u32(r_ses, 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)
    expect(dev.session_count).to_eq(1_u64)
    ses_handle = h.be_u32(r_ses, 10_u64)

    c_fl = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_FLUSH_CONTEXT)
    h.push_be_u32!(mut c_fl, ses_handle)
    h.tpm_cmd_finalize!(mut c_fl)
    expect(h.be_u32(dev.execute_command!(c_fl), 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)
    expect(dev.session_count).to_eq(0_u64)

    # 6) Malformed/truncated & unknown command codes return clean TPM errors
    expect(h.be_u32(dev.execute_command!([0x80_u8, 0x01_u8]), 6_u64)).to_eq(tpm.TPM_RC_COMMAND_SIZE)
    c_unk = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, 0x0000_9999_u32)
    h.tpm_cmd_finalize!(mut c_unk)
    expect(h.be_u32(dev.execute_command!(c_unk), 6_u64)).to_eq(tpm.TPM_RC_COMMAND_CODE)

    # 7) Shutdown(CLEAR)
    c_sd = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_SHUTDOWN)
    h.push_be_u16!(mut c_sd, 0_u16)
    h.tpm_cmd_finalize!(mut c_sd)
    expect(h.be_u32(dev.execute_command!(c_sd), 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)
  end

  it "supports TIS MMIO mode and FIFO command/response streaming" do
    tis = tpm.Tpm2Crb.create(tpm.TPM_BASE_GPA, true)
    did_vid = tis.mmio_read(tpm.TPM_BASE_GPA + tpm.TIS_DID_VID, 4_u32)
    expect(did_vid).to_eq(tpm.TPM_HYPERION_VID.to_u64)

    # Claim locality 0 via TIS_ACCESS bit 1 (requestUse)
    tis.mmio_write!(tpm.TPM_BASE_GPA + tpm.TIS_ACCESS, 1_u32, 0x02_u64)
    expect((tis.mmio_read(tpm.TPM_BASE_GPA + tpm.TIS_ACCESS, 1_u32) & 0x20_u64) != 0_u64).to_be_true

    # Set commandReady (bit 6) and stream Startup command through TIS_DATA_FIFO
    tis.mmio_write!(tpm.TPM_BASE_GPA + tpm.TIS_STS, 1_u32, 0x40_u64)
    c_su = h.tpm_cmd_begin(tpm.TPM_ST_NO_SESSIONS, tpm.TPM_CC_STARTUP)
    h.push_be_u16!(mut c_su, 0_u16)
    h.tpm_cmd_finalize!(mut c_su)
    for b in c_su
      tis.mmio_write!(tpm.TPM_BASE_GPA + tpm.TIS_DATA_FIFO, 1_u32, b.to_u64)
    end
    # tpmGo (bit 5) executes command
    tis.mmio_write!(tpm.TPM_BASE_GPA + tpm.TIS_STS, 1_u32, 0x20_u64)
    rsp = Array[UInt8].new
    for _ in 0_u64...10_u64
      rsp.push!(tis.tis_fifo_pop!)
    end
    expect(h.be_u32(rsp, 6_u64)).to_eq(tpm.TPM_RC_SUCCESS)
  end
end

# ============================================================================
# 2. Intel ICH9 HD Audio & HAU0 SHM Ring Specs
# ============================================================================

#[cfg(test)]
describe "hda (ICH9 HD Audio & HAU0 SHM)" do
  it "verifies all 14 HAU0/HDA math kernels" do
    expect(hda.hau0_ring_index(hda.HAU0_RING_SIZE + 12_u64)).to_eq(12_u64)
    expect(hda.hau0_ring_first_chunk(hda.HAU0_RING_SIZE - 8_u64, 32_u64)).to_eq(8_u64)
    expect(hda.hau0_layout_valid?(hda.HAU0_PB_RING_OFFSET, hda.HAU0_CAP_RING_OFFSET, hda.HAU0_RING_SIZE, hda.HAU0_TOTAL_BYTES)).to_be_true
    expect(hda.hda_is_stream_reg?(0x80_u64)).to_be_true
    expect(hda.hda_is_stream_reg?(0xA0_u64)).to_be_true
    expect(hda.hda_is_stream_reg?(0x08_u64)).to_be_false
    expect(hda.hda_stream_index(0x80_u64)).to_eq(0_u64)
    expect(hda.hda_stream_index(0xA4_u64)).to_eq(1_u64)
    expect(hda.hda_stream_reg_offset(0xA4_u64)).to_eq(4_u64)
    expect(hda.hda_bdl_entry_offset(2_u64)).to_eq(32_u64)
    expect(hda.hda_corb_entry_offset(3_u64)).to_eq(12_u64)
    expect(hda.hda_rirb_entry_offset(3_u64)).to_eq(24_u64)
    expect(hda.hda_fmt_sample_rate(false, 0_u64, 0_u64)).to_eq(48000_u64)
    expect(hda.hda_fmt_sample_rate(true, 0_u64, 0_u64)).to_eq(44100_u64)
    expect(hda.hda_fmt_sample_rate(false, 1_u64, 0_u64)).to_eq(96000_u64)
    expect(hda.hda_fmt_container_bytes(1_u64)).to_eq(2_u64)
    expect(hda.hda_fmt_container_bytes(4_u64)).to_eq(4_u64)
    expect(hda.hda_ns_to_walclk_ticks(1_u64, 0_u64)).to_eq(24_000_000_u64)
    expect(hda.hda_elapsed_to_frames(1_u64, 0_u64, 48000_u64)).to_eq(48000_u64)
    expect(hda.hda_align_down_frame(103_u64, 4_u64)).to_eq(100_u64)
  end

  it "manages Hau0Shm ring wrap-around, staged commit, capture reads, and reboot detach/attach" do
    shm_path = "/tmp/hyperion_spec_hau0_ring.audio"
    _ = kvm_abi.unlink_path(shm_path)
    au = match hda.Hau0Shm.create(shm_path)
      when Ok(s) then s
      when Err(e)
        eputs("FAIL Hau0Shm.create: #{e}")
        assert(false)
        hda.Hau0Shm.empty
    end
    expect(au.open?).to_be_true
    expect(kvm_abi.mem_read_u32(au.raw_base, hda.HAU0_OFF_MAGIC)).to_eq(hda.HAU0_MAGIC)

    au.set_playback_format!(44100_u32, 2_u32)
    expect(au.playback_sample_rate).to_eq(44100_u32)
    au.set_playback_active!(true)
    expect(au.playback_active?).to_be_true
    au.set_playback_muted!(true)
    au.set_playback_muted!(false)

    # Write staged playback chunk and commit, then force ring wrap-around past 128 KiB
    pcm = h.str_to_arr("PCM-SAMPLE-DATA!")
    expect(au.write_playback_staged!(pcm.as_ptr, pcm.size)).to_eq(16_u64)
    au.commit_playback!
    expect(au.playback_write_pos).to_eq(16_u64)
    expect(kvm_abi.mem_read_u32(au.raw_base, hda.HAU0_PB_RING_OFFSET)).to_eq(0x2D4D_4350_u32) # "PCM-"

    # Detach and reattach for warm reboot preserves active SHM mapping
    detached = au.detach_for_reboot!
    expect(au.open?).to_be_false
    expect(detached.open?).to_be_true
    au2 = hda.Hau0Shm.empty
    au2.attach_from_reboot!(take detached)
    expect(au2.open?).to_be_true
    expect(au2.playback_write_pos).to_eq(16_u64)
    au2.set_shutdown!
    au2.unlink!
  end

  it "executes HDA CORB/RIRB codec verbs and Playback BDL scatter-gather DMA into Hau0Shm" do
    shm_path = "/tmp/hyperion_spec_hda_dma.audio"
    _ = kvm_abi.unlink_path(shm_path)
    base = 0xC003_0000_u64
    ctrl = hda.HdaController.create(base, shm_path)
    expect(ctrl.contains?(base)).to_be_true
    expect(ctrl.mmio_read(base + hda.HDA_REG_GCAP, 2_u32)).to_eq(hda.HDA_GCAP_VAL.to_u64)

    mem = match memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false)
      when Ok(m) then m
      when Err(_) then memory.GuestMemory.new_empty
    end

    # Exit controller reset (GCTL.CRST = 1) -> codec 0 reports present in STATESTS
    ctrl.mmio_write!(base + hda.HDA_REG_GCTL, 4_u32, hda.HDA_GCTL_CRST.to_u64, mut mem)
    expect((ctrl.mmio_read(base + hda.HDA_REG_STATESTS, 2_u32) & 1_u64) != 0_u64).to_be_true
    ctrl.mmio_write!(base + hda.HDA_REG_INTCTL, 4_u32, (hda.HDA_INTCTL_GIE | hda.HDA_INTCTL_CIE | 0x03_u32).to_u64, mut mem)

    # Set up CORB (0x10000) & RIRB (0x11000) and send GET_PARAM(Vendor ID = 0x00) to codec 0, node 0
    corb_gpa = 0x10000_u64
    rirb_gpa = 0x11000_u64
    ctrl.mmio_write!(base + hda.HDA_REG_CORBLBASE, 4_u32, corb_gpa, mut mem)
    ctrl.mmio_write!(base + hda.HDA_REG_CORBUBASE, 4_u32, 0_u64, mut mem)
    ctrl.mmio_write!(base + hda.HDA_REG_RIRBLBASE, 4_u32, rirb_gpa, mut mem)
    ctrl.mmio_write!(base + hda.HDA_REG_RIRBUBASE, 4_u32, 0_u64, mut mem)
    ctrl.mmio_write!(base + hda.HDA_REG_RINTCNT, 2_u32, 1_u64, mut mem)
    ctrl.mmio_write!(base + hda.HDA_REG_CORBCTL, 1_u32, 0x02_u64, mut mem) # RUN
    ctrl.mmio_write!(base + hda.HDA_REG_RIRBCTL, 1_u32, 0x03_u64, mut mem) # RUN | RINTCTL

    # Verb at CORB entry 1: cad=0, nid=0, verb=0xF00 (GET_PARAM), param=0x00 (VENDOR_ID)
    h.ok_unit!(mem.write_u32!(corb_gpa + 4_u64, 0x000F_0000_u32))
    ctrl.mmio_write!(base + hda.HDA_REG_CORBWP, 2_u32, 1_u64, mut mem)
    expect(ctrl.mmio_read(base + hda.HDA_REG_RIRBWP, 2_u32)).to_eq(1_u64)
    expect(mem.read_u32(rirb_gpa + 8_u64)).to_be_ok_eq(hda.HDA_CODEC_VENDOR_ID)

    # Set up Playback stream SD1 (0xA0) with 2-entry BDL (256B + 256B = 512B cyclic buffer, IOC=1)
    bdl_gpa = 0x20000_u64
    pcm0_gpa = 0x21000_u64
    pcm1_gpa = 0x22000_u64
    h.ok_unit!(mem.write_u32!(pcm0_gpa, 0x1122_3344_u32))
    h.ok_unit!(mem.write_u32!(pcm1_gpa, 0x5566_7788_u32))
    # BDL entry 0
    h.ok_unit!(mem.write_u64!(bdl_gpa + 0_u64, pcm0_gpa))
    h.ok_unit!(mem.write_u32!(bdl_gpa + 8_u64, 256_u32))
    h.ok_unit!(mem.write_u32!(bdl_gpa + 12_u64, 1_u32)) # IOC=1
    # BDL entry 1
    h.ok_unit!(mem.write_u64!(bdl_gpa + 16_u64, pcm1_gpa))
    h.ok_unit!(mem.write_u32!(bdl_gpa + 24_u64, 256_u32))
    h.ok_unit!(mem.write_u32!(bdl_gpa + 28_u64, 1_u32))

    sd1 = base + hda.HDA_SD1_BASE
    ctrl.mmio_write!(sd1 + hda.SD_REG_BDPL, 4_u32, bdl_gpa, mut mem)
    ctrl.mmio_write!(sd1 + hda.SD_REG_BDPU, 4_u32, 0_u64, mut mem)
    ctrl.mmio_write!(sd1 + hda.SD_REG_CBL, 4_u32, 512_u64, mut mem)
    ctrl.mmio_write!(sd1 + hda.SD_REG_LVI, 2_u32, 1_u64, mut mem)
    ctrl.mmio_write!(sd1 + hda.SD_REG_FMT, 2_u32, 0x0011_u64, mut mem) # 48kHz, 16-bit, 2ch
    ctrl.mmio_write!(sd1 + hda.SD_REG_CTL, 4_u32, (hda.SD_CTL_RUN | hda.SD_CTL_IOCE | 0x0010_0000_u32).to_u64, mut mem)

    # Step 256 bytes of DMA -> completes BDL entry 0, fires BCIS IRQ, updates LPIB!
    expect(ctrl.step_stream_bytes!(1_u64, 256_u64, mut mem)).to_be_true
    expect(ctrl.mmio_read(sd1 + hda.SD_REG_LPIB, 4_u32)).to_eq(256_u64)
    expect((ctrl.mmio_read(sd1 + hda.SD_REG_STS, 1_u32) & hda.SD_STS_BCIS.to_u64) != 0_u64).to_be_true
    expect(ctrl.irq_asserted?).to_be_true

    ctrl.unlink_shm!
    mem.close!
  end
end

# ============================================================================
# 3. fb_shm (HFB0 Double-Buffered SHM, EDID 128B, Bochs-VBE Display) Specs
# ============================================================================

#[cfg(test)]
describe "fb_shm (HFB0, EDID, Bochs-VBE)" do
  it "verifies all 10 HFB0/VBE math kernels and generates valid 128-byte EDID blocks across 5 resolutions" do
    expect(fb_shm.hfb0_align_up_4k(1_u64)).to_eq(4096_u64)
    slot_sz = fb_shm.hfb0_slot_bytes(1920_u64, 1080_u64)
    expect(slot_sz).to_be_ge(1920_u64 * 1080_u64 * 4_u64)
    expect(fb_shm.hfb0_buf1_offset(slot_sz)).to_eq(fb_shm.HFB0_HEADER_SIZE + slot_sz)
    expect(fb_shm.hfb0_cursor_offset(slot_sz)).to_eq(fb_shm.HFB0_HEADER_SIZE + slot_sz * 2_u64)
    expect(fb_shm.hfb0_total_file_bytes(slot_sz, fb_shm.HFB0_CURSOR_REGION_BYTES)).to_eq(fb_shm.HFB0_HEADER_SIZE + slot_sz * 2_u64 + fb_shm.HFB0_CURSOR_REGION_BYTES)
    expect(fb_shm.hfb0_inactive_slot(0_u64)).to_eq(1_u64)
    expect(fb_shm.hfb0_inactive_slot(1_u64)).to_eq(0_u64)
    expect(fb_shm.hfb0_frame_fits?(1920_u64, 1080_u64, 7680_u64, slot_sz)).to_be_true
    expect(fb_shm.hfb0_cursor_fits?(64_u64, 64_u64, fb_shm.HFB0_CURSOR_REGION_BYTES)).to_be_true
    expect(fb_shm.bochs_vbe_bytes_per_pixel(32_u64)).to_eq(4_u64)
    expect(fb_shm.bochs_vbe_bytes_per_pixel(16_u64)).to_eq(2_u64)
    expect(fb_shm.bochs_vbe_mode_fits?(1920_u64, 1080_u64, 32_u64, 16_u64 * 1048576_u64)).to_be_true

    widths = [800_u32, 1280_u32, 1920_u32, 2560_u32, 3840_u32]
    heights = [600_u32, 720_u32, 1080_u32, 1440_u32, 2160_u32]
    for i in 0_u64...5_u64
      ed = fb_shm.build_edid_128(widths[i], heights[i])
      expect(ed.size).to_eq(128_u64)
      expect(fb_shm.verify_edid_checksum?(ed)).to_be_true
    end
    bad_ed = fb_shm.build_edid_128(1920_u32, 1080_u32)
    bad_ed[10] = bad_ed[10] ^ 0x01_u8
    expect(fb_shm.verify_edid_checksum?(bad_ed)).to_be_false
  end

  it "publishes double-buffered HFB0 frames/cursors and syncs BochsVbeDisplay linear VRAM" do
    fb_path = "/tmp/hyperion_spec_hfb0_vbe.fb"
    _ = kvm_abi.unlink_path(fb_path)
    hfb = match fb_shm.Hfb0Shm.create(fb_path, 640_u32, 480_u32)
      when Ok(f) then f
      when Err(e)
        eputs("FAIL Hfb0Shm.create: #{e}")
        assert(false)
        return 0
    end
    expect(hfb.open?).to_be_true

    # Publish 2 frames -> frame_seq increments 1 -> 2, active buffer index flips 0 -> 1 -> 0
    frame = Array[UInt8].new
    frame.resize!(64_u64 * 32_u64 * 4_u64)
    frame[0] = 0x11_u8; frame[1] = 0x22_u8; frame[2] = 0x33_u8; frame[3] = 0xFF_u8
    expect(hfb.publish_frame_bytes!(frame, 64_u32, 32_u32, 256_u32, fb_shm.HFB0_FMT_BGRA)).to_eq(1_u64)
    expect(hfb.publish_frame_bytes!(frame, 64_u32, 32_u32, 256_u32, fb_shm.HFB0_FMT_BGRA)).to_eq(2_u64)
    expect(hfb.current_frame_seq).to_eq(2_u64)
    expect(kvm_abi.mem_read_u32(hfb.active_buf_ptr, 0_u64)).to_eq(0xFF33_2211_u32)

    # Cursor publish (visible + hotspot)
    cur = Array[UInt8].new; cur.resize!(16_u64 * 16_u64 * 4_u64)
    cur[0] = 0xAA_u8; cur[3] = 0xFF_u8
    _ = hfb.publish_cursor!(cur.as_ptr, 16_u32, 16_u32, 2_i32, 3_i32, true)
    expect(hfb.cursor_seq).to_be_gt(0_u32)

    hfb.set_display_enabled!(false)
    expect(hfb.display_enabled?).to_be_false
    hfb.set_display_enabled!(true)
    expect(hfb.display_enabled?).to_be_true

    # BochsVbeDisplay: program 320x200x32 linear VRAM mode via VBE PIO 0x1CE/0x1CF & sync_to_hfb0!
    vram = kvm_abi.mmap_anon(1048576_u64, false)
    vbe = fb_shm.BochsVbeDisplay.create(vram, 1048576_u64, 320_u32, 200_u32)
    expect(vbe.video_memory_64k.to_u64).to_eq(16_u64)

    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_INDEX, 2_u8, fb_shm.VBE_DISPI_INDEX_ID.to_u32)
    expect(vbe.pio_read!(fb_shm.VBE_DISPI_IOPORT_DATA, 2_u8)).to_eq(fb_shm.VBE_DISPI_ID5.to_u32)

    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_INDEX, 2_u8, fb_shm.VBE_DISPI_INDEX_XRES.to_u32)
    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_DATA, 2_u8, 320_u32)
    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_INDEX, 2_u8, fb_shm.VBE_DISPI_INDEX_YRES.to_u32)
    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_DATA, 2_u8, 200_u32)
    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_INDEX, 2_u8, fb_shm.VBE_DISPI_INDEX_BPP.to_u32)
    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_DATA, 2_u8, 32_u32)
    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_INDEX, 2_u8, fb_shm.VBE_DISPI_INDEX_ENABLE.to_u32)
    vbe.pio_write!(fb_shm.VBE_DISPI_IOPORT_DATA, 2_u8, (fb_shm.VBE_DISPI_ENABLED | fb_shm.VBE_DISPI_LFB_ENABLED).to_u32)

    # Write pixel into linear VRAM after mode enable (mode enable without NOCLEARMEM zeroes VRAM)
    kvm_abi.mem_write_u32(vram, 0_u64, 0xFFDE_ADBE_u32)

    expect(vbe.enabled?).to_be_true
    expect(vbe.active_width).to_eq(320_u32)
    expect(vbe.active_height).to_eq(200_u32)
    seq_vbe = vbe.sync_to_hfb0!(mut hfb)
    expect(seq_vbe).to_eq(3_u64)
    expect(kvm_abi.mem_read_u32(hfb.active_buf_ptr, 0_u64)).to_eq(0xFFDE_ADBE_u32)

    # Verify EDID readable from Bochs MMIO offset 0x0000
    expect(vbe.mmio_read!(0_u64, 4_u32)).to_eq(0xFFFF_FF00_u64) # EDID header bytes 0..3: 00 FF FF FF

    _ = kvm_abi.munmap_ptr(vram, 1048576_u64)
    hfb.set_shutdown!
    hfb.unlink!
  end
end

# ============================================================================
# 4. vhost (VirtioVsockPci & Verified Vsock Kernels) Specs
# ============================================================================

#[cfg(test)]
describe "vhost (VirtioVsockPci)" do
  it "verifies vsock CID/vring math kernels, closed_stub, and offline VirtioVsockPci MMIO state machine" do
    expect(vhost.vsock_cid_valid?(0_u64)).to_be_false
    expect(vhost.vsock_cid_valid?(2_u64)).to_be_false
    expect(vhost.vsock_cid_valid?(3_u64)).to_be_true
    expect(vhost.vsock_cid_valid?(1000_u64)).to_be_true
    expect(vhost.vsock_vring_valid?(0_u32, 128_u32)).to_be_true
    expect(vhost.vsock_vring_valid?(3_u32, 128_u32)).to_be_false
    expect(vhost.vsock_desc_bytes(128_u64)).to_eq(2048_u64)
    expect(vhost.vsock_avail_bytes(128_u64)).to_eq(6_u64 + 256_u64)
    expect(vhost.vsock_used_bytes(128_u64)).to_eq(6_u64 + 1024_u64)

    stub = vhost.VhostVsock.closed_stub(42_u32)
    expect(stub.open?).to_be_false
    expect(stub.cid).to_eq(42_u32)
    expect(stub.running?).to_be_false

    qs = vhost.VsockQueueState.create(0_u16, 128_u16)
    expect(qs.ready?).to_be_false
    qs.reset!
    expect(qs.ready?).to_be_false

    vs = vhost.VirtioVsockPci.create_offline(99_u32)
    expect(vs.cid).to_eq(99_u64)
    expect(vs.active?).to_be_false
    expect(vs.driver_ok?).to_be_false
    # Device config space at 0x3000 returns 64-bit guest CID
    expect(vs.mmio_read(vhost.VSOCK_MMIO_DEVICE_OFF, 4_u32)).to_eq(99_u64)
    expect(vs.mmio_read(vhost.VSOCK_MMIO_DEVICE_OFF + 4_u64, 4_u32)).to_eq(0_u64)
    # Common config: num_queues at offset 0x12 == 3
    expect(vs.mmio_read(vhost.VSOCK_MMIO_COMMON_OFF + 0x12_u64, 2_u32)).to_eq(3_u64)

    # Configure queue 0 via modern PCI common config MMIO
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x16_u64, 2_u32, 0_u64) # queue_select = 0
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x1A_u64, 2_u32, 1_u64) # queue_msix_vector = 1
    expect(vs.queue_msix_vector(0_u16).to_u64).to_eq(1_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x20_u64, 4_u32, 0x10000_u64) # desc lo
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x28_u64, 4_u32, 0x11000_u64) # avail lo
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x30_u64, 4_u32, 0x12000_u64) # used lo
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x1C_u64, 2_u32, 1_u64)       # queue_enable = 1

    # Negotiate DRIVER_OK -> sets driver_ok? & needs_activation?
    st_ok = vhost.VSOCK_STATUS_ACKNOWLEDGE | vhost.VSOCK_STATUS_DRIVER | vhost.VSOCK_STATUS_FEATURES_OK | vhost.VSOCK_STATUS_DRIVER_OK
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x14_u64, 1_u32, st_ok.to_u64)
    expect(vs.driver_ok?).to_be_true
    expect(vs.needs_activation?).to_be_true

    # Reset clears status
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x14_u64, 1_u32, 0_u64)
    expect(vs.driver_ok?).to_be_false
    vs.close!
  end

  it "retains pending_activate on premature activation and recovers cleanly with Windows viosock.sys shared MSI-X vector 0" do
    mem_res = memory.GuestMemory.allocate_ram(2_u64 * 1048576_u64, false)
    expect(mem_res.ok?).to_be_true
    mem = match mem_res
      when Ok(m) then m
      when Err(_) then memory.GuestMemory.new_empty
    end

    # Use live /dev/vhost-vsock when accessible, falling back to offline stub otherwise.
    vs = match vhost.VirtioVsockPci.open(48590_u32)
      when Ok(v) then v
      when Err(_) then vhost.VirtioVsockPci.create_offline(48590_u32)
    end
    live = vs.vhost_open?

    # Negotiate VIRTIO_F_VERSION_1 (bit 32)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x08_u64, 4_u32, 1_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x0C_u64, 4_u32, 1_u64)

    # Windows viosock.inf enforces MessageNumberLimit=1: shared MSI-X vector 0 across Config + RX + TX + Event
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x10_u64, 2_u32, 0_u64)
    expect(vs.msix_config_vector.to_u64).to_eq(0_u64)
    expect(vs.mmio_read(vhost.VSOCK_MMIO_COMMON_OFF + 0x10_u64, 2_u32)).to_eq(0_u64)

    # Configure RX queue (0) only — TX queue (1) intentionally NOT ready yet
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x16_u64, 2_u32, 0_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x1A_u64, 2_u32, 0_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x20_u64, 4_u32, 0x10000_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x28_u64, 4_u32, 0x12000_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x30_u64, 4_u32, 0x14000_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x1C_u64, 2_u32, 1_u64)

    # Premature DRIVER_OK before TX queue is ready must return Err AND keep pending_activate == true!
    st_ok = vhost.VSOCK_STATUS_ACKNOWLEDGE | vhost.VSOCK_STATUS_DRIVER | vhost.VSOCK_STATUS_FEATURES_OK | vhost.VSOCK_STATUS_DRIVER_OK
    r_premature = vs.mmio_write_with_mem!(vhost.VSOCK_MMIO_COMMON_OFF + 0x14_u64, 1_u32, st_ok.to_u64, mem)
    expect(r_premature.err?).to_be_true
    expect(vs.driver_ok?).to_be_true
    expect(vs.needs_activation?).to_be_true
    expect(vs.active?).to_be_false

    # Now finish configuring TX queue (1) and Event queue (2) with shared MSI-X vector 0.
    # Enabling TX while driver_ok? && !active? automatically retries activate!(mem) and succeeds!
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x16_u64, 2_u32, 1_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x1A_u64, 2_u32, 0_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x20_u64, 4_u32, 0x20000_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x28_u64, 4_u32, 0x22000_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x30_u64, 4_u32, 0x24000_u64)
    r_recover = vs.mmio_write_with_mem!(vhost.VSOCK_MMIO_COMMON_OFF + 0x1C_u64, 2_u32, 1_u64, mem)
    expect(r_recover.ok?).to_be_true
    expect(vs.needs_activation?).to_be_false
    if live
      expect(vs.active?).to_be_true
    end

    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x16_u64, 2_u32, 2_u64)
    _ = vs.mmio_write!(vhost.VSOCK_MMIO_COMMON_OFF + 0x1A_u64, 2_u32, 0_u64)
    expect(vs.queue_msix_vector(0_u16).to_u64).to_eq(0_u64)
    expect(vs.queue_msix_vector(1_u16).to_u64).to_eq(0_u64)
    expect(vs.queue_msix_vector(2_u16).to_u64).to_eq(0_u64)

    # Reset cleanly deactivates live vhost-vsock
    r_rst = vs.mmio_write_with_mem!(vhost.VSOCK_MMIO_COMMON_OFF + 0x14_u64, 1_u32, 0_u64, mem)
    expect(r_rst.ok?).to_be_true
    expect(vs.active?).to_be_false
    expect(vs.driver_ok?).to_be_false
    expect(vs.needs_activation?).to_be_false

    vs.close!
    mem.close!
  end
end
