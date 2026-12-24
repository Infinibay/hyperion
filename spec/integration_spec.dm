# Hyperion — Full Stage-1 & Stage-2 Subsystem Integration RSpec BDD Suite
#
# Verifies unified subsystem registry across all 25 new modules, cross-module
# linkage, `hyperion probe` inventory rendering, and `hyperion img` CLI dispatch.

module HyperionIntegrationSpec

import std.test
import std.io.fs as fs
import src.subsystems as subs

def has_substr?(haystack: StrView, needle: StrView) -> Bool
  haystack.find(needle).some?
end

trait ProbeSink
  def emit_report(report: StrView) -> Result[UInt64, String]
end

def publish_probe_inventory[S: ProbeSink](sink: S) -> Result[UInt64, String]
  reg = subs.SubsystemRegistry.full_inventory
  report = reg.render_probe_report
  sink.emit_report(report)
end

struct ImgCliRequest
  op: String
  path: String
  fmt: String
  size_mib: UInt64
  extra: String
end

#[cfg(test)]
factory ImgCliRequest do
  op "create"
  sequence(:path) { |n| "/tmp/hyperion_int_disk-#{n}.qcow2" }
  fmt "qcow2"
  size_mib 16_u64
  extra ""

  trait :raw do
    fmt "raw"
  end

  trait :convert_dst do
    op "convert"
    fmt "raw"
    extra "/tmp/hyperion_int_out.raw"
  end
end

#[cfg(test)]
describe "Hyperion Unified Subsystem Integration" do
  context "SubsystemRegistry inventory & cross-module linkage" do
    it "registers all 21 Stage-1 and 4 Stage-2 modules (25 total) and verifies live linkage" do
      reg = subs.SubsystemRegistry.full_inventory
      expect(reg.stage1_count).to_eq(21_u64)
      expect(reg.stage2_count).to_eq(4_u64)
      expect(reg.total_count).to_eq(25_u64)

      # Spot-check lookup across Stage-1 and Stage-2 modules
      expect(reg.find_by_module("hyperbus").some?).to_be_true
      expect(reg.find_by_module("jailer").some?).to_be_true
      expect(reg.find_by_module("confidential").some?).to_be_true
      expect(reg.find_by_module("observability").some?).to_be_true
      expect(reg.find_by_module("io_uring").some?).to_be_true
      expect(reg.find_by_module("net_firewall").some?).to_be_true
      expect(reg.find_by_module("vfio").some?).to_be_true
      expect(reg.find_by_module("ctl_v2").some?).to_be_true
      expect(reg.find_by_module("arch_arm64").some?).to_be_true
      expect(reg.find_by_module("arch_riscv").some?).to_be_true
      expect(reg.find_by_module("legacy_hw").some?).to_be_true
      expect(reg.find_by_module("disk_formats").some?).to_be_true
      expect(reg.find_by_module("nonexistent_mod").none?).to_be_true

      # Live cross-module verified-kernel linkage check
      expect(subs.verify_subsystems_linkage).to_be_ok_eq(25_u64)
    end

    it "renders the full Stage-1 and Stage-2 probe inventory report" do
      reg = subs.SubsystemRegistry.full_inventory
      report = reg.render_probe_report
      expect(has_substr?(report, "Stage 1: 21 modules / 56 features")).to_be_true
      expect(has_substr?(report, "Stage 2: 4 modules / 3 features")).to_be_true
      expect(has_substr?(report, "[S1] confidential")).to_be_true
      expect(has_substr?(report, "[S2] disk_formats")).to_be_true

      sink = mock(ProbeSink) do |m|
        m.expect(:emit_report).once.and_return(Ok(25_u64))
      end
      expect(publish_probe_inventory(sink)).to_be_ok_eq(25_u64)
    end
  end

  context "hyperion img CLI dispatcher (backed by real on-disk ctl_v2)" do
    it "handles real on-disk create, info, check, snapshot, convert, and rejects missing files" do
      Factory.reset_sequences!
      req = Factory.build(ImgCliRequest)
      _ = fs.remove_file(req.path)
      _ = fs.remove_file("/tmp/hyperion_int_out.raw")

      # Missing file must fail
      expect(subs.dispatch_img_command("info", req.path).err?).to_be_true

      c_res = subs.dispatch_img_command(req.op, req.path, req.fmt, req.size_mib, req.extra)
      expect(c_res.ok?).to_be_true
      expect(has_substr?(c_res.unwrap, "hyperion_int_disk-1.qcow2")).to_be_true
      expect(fs.exists?(req.path)).to_be_true

      chk = subs.dispatch_img_command("check", req.path, "qcow2", 16_u64, "")
      expect(chk.ok?).to_be_true
      expect(has_substr?(chk.unwrap, "\"ok\":true")).to_be_true

      snap = subs.dispatch_img_command("snapshot", req.path, "qcow2", 16_u64, "pre-upgrade")
      expect(snap.ok?).to_be_true
      expect(has_substr?(snap.unwrap, "pre-upgrade")).to_be_true

      conv = subs.dispatch_img_command("convert", req.path, "raw", 16_u64, "/tmp/hyperion_int_out.raw")
      expect(conv.ok?).to_be_true
      expect(fs.exists?("/tmp/hyperion_int_out.raw")).to_be_true

      _ = fs.remove_file(req.path)
      _ = fs.remove_file("/tmp/hyperion_int_out.raw")

      # Invalid format & unknown op fail cleanly
      expect(subs.dispatch_img_command("create", "/tmp/a.img", "vmdk-invalid", 64_u64, "").err?).to_be_true
      expect(subs.dispatch_img_command("explode", "/tmp/a.img", "raw", 64_u64, "").err?).to_be_true
    end
  end
end
