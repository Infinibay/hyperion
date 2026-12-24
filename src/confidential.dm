# Hyperion — Pure Demantoid Confidential Computing, Attestation, Profiles & Disk Encryption
#
# Implements Stage 1 Security features:
# - SEC-02: `strict-verified` Profile & Combined Attestation (Hardware TEE quote
#   bound with `specs.lock` SHA-256 formal-verification digest + Ed25519 signature).
# - SEC-03: Confidential Computing (AMD SEV-SNP & Intel TDX `guest_memfd` policy/ioctl
#   descriptors, private-vs-shared page conversion tracker, encrypted vTPM binding).
# - SEC-05: Dual Security Profiles (`Confidential` Zero-Trust Host vs `AgentSandbox`
#   Zero-Trust Guest) with mutually-exclusive invariant validation and Out-of-Band
#   Capability Guardrails (Disk I/O, Network, Host Mount, HyperBus RPC).
# - SEC-06: Disk Encryption at Rest (AES-XTS sector tweak/keyslot manager via `std.crypto`)
#   and Volatile RAM Zeroize Guard (`impl Drop` + `crypto.zeroize!`).

module HyperionConfidential

import std.crypto as crypto

# ============================================================================
# Confidential Computing & Disk Crypto Constants
# ============================================================================

pub const KVM_CREATE_GUEST_MEMFD: UInt64  = 0xC010_AED4_u64
pub const KVM_MEMORY_ENCRYPT_OP: UInt64   = 0xC008_AEBA_u64

# AMD SEV-SNP Guest Policy bits (SEV-SNP ABI Spec)
pub const SEV_SNP_POLICY_ABI_MINOR_MASK: UInt64 = 0x00FF_u64
pub const SEV_SNP_POLICY_ABI_MAJOR_MASK: UInt64 = 0xFF00_u64
pub const SEV_SNP_POLICY_SMT: UInt64            = 1_u64 << 16_u64
pub const SEV_SNP_POLICY_RESERVED_ONE: UInt64   = 1_u64 << 17_u64
pub const SEV_SNP_POLICY_MIGRATE_MA: UInt64     = 1_u64 << 18_u64
pub const SEV_SNP_POLICY_DEBUG: UInt64          = 1_u64 << 19_u64
pub const SEV_SNP_POLICY_SINGLE_SOCKET: UInt64  = 1_u64 << 20_u64

# Intel TDX TD Attributes bits
pub const TDX_ATTR_DEBUG: UInt64     = 1_u64 << 0_u64
pub const TDX_ATTR_SEPT_VE: UInt64   = 1_u64 << 28_u64
pub const TDX_ATTR_PKS: UInt64       = 1_u64 << 30_u64
pub const TDX_ATTR_PERFMON: UInt64   = 1_u64 << 63_u64

pub const MAX_KEYSLOTS: UInt64 = 8_u64

# ============================================================================
# Formally Verified Confidential & Crypto Kernels (`dm verify`)
# ============================================================================

pub verified total def guest_memfd_range_valid?(gfn_start: UInt64, page_count: UInt64, total_pages: UInt64) -> res: Bool
  ensures res == (page_count >= 1 && gfn_start <= total_pages && page_count <= total_pages - gfn_start)

  page_count >= 1_u64 && gfn_start <= total_pages && page_count <= total_pages - gfn_start
end

pub verified total def sev_snp_policy_valid?(policy: UInt64, require_no_debug: Bool) -> res: Bool
  ensures res == (((policy & 131072) != 0) && (!require_no_debug || (policy & 524288) == 0))

  ((policy & 131072_u64) != 0_u64) && (!require_no_debug || (policy & 524288_u64) == 0_u64)
end

pub verified total def tdx_attributes_valid?(attrs: UInt64, require_no_debug: Bool) -> res: Bool
  ensures res == (!require_no_debug || (attrs & 1) == 0)

  !require_no_debug || (attrs & 1_u64) == 0_u64
end

# Mutual exclusion invariant between Confidential (Zero-Trust Host) and AgentSandbox (Zero-Trust Guest)
pub verified total def profile_invariants_valid?(
  is_confidential: Bool,
  allow_vmi: Bool,
  allow_host_ram_read: Bool,
  allow_debug_gdb: Bool,
  require_tee: Bool
) -> res: Bool
  ensures res == (is_confidential ==> (!allow_vmi && !allow_host_ram_read && !allow_debug_gdb && require_tee))

  if is_confidential
    !allow_vmi && !allow_host_ram_read && !allow_debug_gdb && require_tee
  else
    true
  end
end

pub verified total def xts_sector_valid?(sector_size: UInt64, offset: UInt64, len: UInt64) -> res: Bool
  ensures res == ((sector_size == 512 || sector_size == 4096) && (offset % sector_size == 0) && (len % sector_size == 0) && len > 0)

  (sector_size == 512_u64 || sector_size == 4096_u64) &&
  (offset % sector_size == 0_u64) &&
  (len % sector_size == 0_u64) &&
  len > 0_u64
end

pub verified total def xts_keyslot_index_valid?(slot: UInt64, max_slots: UInt64) -> res: Bool
  ensures res == (slot < max_slots && max_slots <= 8)

  slot < max_slots && max_slots <= 8_u64
end

# ============================================================================
# Shared Helpers
# ============================================================================

def push_u64_le!(mut out: Array[UInt8], v: UInt64)
  out.push!((v & 0xFF_u64).to_u8)
  out.push!(((v >> 8_u64) & 0xFF_u64).to_u8)
  out.push!(((v >> 16_u64) & 0xFF_u64).to_u8)
  out.push!(((v >> 24_u64) & 0xFF_u64).to_u8)
  out.push!(((v >> 32_u64) & 0xFF_u64).to_u8)
  out.push!(((v >> 40_u64) & 0xFF_u64).to_u8)
  out.push!(((v >> 48_u64) & 0xFF_u64).to_u8)
  out.push!(((v >> 56_u64) & 0xFF_u64).to_u8)
end

def push_u32_le!(mut out: Array[UInt8], v: UInt32)
  out.push!((v & 0xFF_u32).to_u8)
  out.push!(((v >> 8_u32) & 0xFF_u32).to_u8)
  out.push!(((v >> 16_u32) & 0xFF_u32).to_u8)
  out.push!(((v >> 24_u32) & 0xFF_u32).to_u8)
end

def push_str_bytes!(mut out: Array[UInt8], s: StrView)
  i = 0
  while i < s.byte_len
    out.push!(s[i])
    i += 1
  end
end

def str_to_bytes(s: StrView) -> Array[UInt8]
  out = Array[UInt8].new
  push_str_bytes!(mut out, s)
  out
end

def fixed32_to_array(f: FixedArray[UInt8, 32]) -> Array[UInt8]
  out = Array[UInt8].new
  i = 0_u64
  while i < 32_u64
    out.push!(f[i])
    i += 1_u64
  end
  out
end

def array_to_fixed32(arr: Array[UInt8], offset: UInt64) -> FixedArray[UInt8, 32]
  out: FixedArray[UInt8, 32] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 32_u64 && offset + i < arr.size
    out[i] = arr[offset + i]
    i += 1_u64
  end
  out
end

def hash_array_sha256(data: Array[UInt8]) -> FixedArray[UInt8, 32]
  h = crypto.Sha256Hasher.new
  i = 0_u64
  while i < data.size
    h.update_byte!(data[i])
    i += 1_u64
  end
  h.finalize
end

def path_has_dotdot?(p: StrView) -> Bool
  return true if p.byte_len == 0
  n = p.byte_len
  i = 0
  while i + 1 < n
    if p[i] == 46_u8 && p[i + 1] == 46_u8
      prev_sep = i == 0 || p[i - 1] == 47_u8
      next_sep = (i + 2 == n) || p[i + 2] == 47_u8
      return true if prev_sep && next_sep
    end
    i += 1
  end
  false
end

# ============================================================================
# SEC-02: `strict-verified` Profile & Combined Attestation
# ============================================================================

pub enum TeeKind = NoneTee | AmdSevSnp | IntelTdx | VirtualTpmOnly

pub def tee_kind_code(kind: TeeKind) -> UInt32
  match kind
    when TeeKind::NoneTee        then 0_u32
    when TeeKind::AmdSevSnp      then 1_u32
    when TeeKind::IntelTdx       then 2_u32
    when TeeKind::VirtualTpmOnly then 3_u32
  end
end

pub struct SpecsLockDigest
  spec_version: String
  verified_modules: UInt32
  verified_theorems: UInt32
  sha256: FixedArray[UInt8, 32]
end

pub struct TeeQuote
  tee_kind: TeeKind
  report_version: UInt32
  measurement: FixedArray[UInt8, 32]
  report_data: FixedArray[UInt8, 64]
  pcr_digest: FixedArray[UInt8, 32]
  tcb_version: UInt64
end

pub struct CombinedAttestationBundle
  vm_id: String
  strict_verified: Bool
  nonce: FixedArray[UInt8, 32]
  tee_quote: TeeQuote
  specs_lock: SpecsLockDigest
  binding_hash: FixedArray[UInt8, 32]
  signer_pubkey: FixedArray[UInt8, 32]
  signature: FixedArray[UInt8, 64]
end

pub def compute_attestation_binding(
  vm_id: StrView,
  strict_verified: Bool,
  nonce: FixedArray[UInt8, 32],
  quote: TeeQuote,
  specs: SpecsLockDigest
) -> FixedArray[UInt8, 32]
  h = crypto.Sha256Hasher.new
  tag = "HYPERION-ATTEST-V1:"
  ti = 0
  while ti < tag.byte_len
    h.update_byte!(tag[ti])
    ti += 1
  end
  vi = 0
  while vi < vm_id.byte_len
    h.update_byte!(vm_id[vi])
    vi += 1
  end
  h.update_byte!(if strict_verified then 1_u8 else 0_u8 end)

  # Nonce
  ni = 0_u64
  while ni < 32_u64
    h.update_byte!(nonce[ni])
    ni += 1_u64
  end

  # TEE quote fields
  tk = tee_kind_code(quote.tee_kind)
  h.update_byte!((tk & 0xFF_u32).to_u8)
  h.update_byte!(((quote.report_version >> 0_u32) & 0xFF_u32).to_u8)
  h.update_byte!(((quote.tcb_version >> 0_u64) & 0xFF_u64).to_u8)
  mi = 0_u64
  while mi < 32_u64
    h.update_byte!(quote.measurement[mi])
    mi += 1_u64
  end
  pi = 0_u64
  while pi < 32_u64
    h.update_byte!(quote.pcr_digest[pi])
    pi += 1_u64
  end
  ri = 0_u64
  while ri < 64_u64
    h.update_byte!(quote.report_data[ri])
    ri += 1_u64
  end

  # specs.lock formal verification digest
  si = 0_u64
  while si < 32_u64
    h.update_byte!(specs.sha256[si])
    si += 1_u64
  end
  h.update_byte!((specs.verified_modules & 0xFF_u32).to_u8)
  h.update_byte!((specs.verified_theorems & 0xFF_u32).to_u8)
  h.finalize
end

pub def create_attestation_bundle(
  vm_id: StrView,
  strict_verified: Bool,
  nonce: FixedArray[UInt8, 32],
  quote: TeeQuote,
  specs: SpecsLockDigest,
  signer_seed: FixedArray[UInt8, 32]
) -> CombinedAttestationBundle
  binding = compute_attestation_binding(vm_id, strict_verified, nonce, quote, specs)
  binding_arr = fixed32_to_array(binding)
  pubkey = crypto.ed25519_public_key(signer_seed)
  sig = crypto.ed25519_sign(signer_seed, binding_arr.as_bytes)
  CombinedAttestationBundle.new(
    vm_id: vm_id.to_string,
    strict_verified: strict_verified,
    nonce: nonce,
    tee_quote: quote,
    specs_lock: specs,
    binding_hash: binding,
    signer_pubkey: pubkey,
    signature: sig
  )
end

pub def verify_attestation_bundle(
  bundle: CombinedAttestationBundle,
  expected_nonce: FixedArray[UInt8, 32],
  expected_specs_sha256: FixedArray[UInt8, 32],
  require_hw_tee: Bool
) -> Result[Unit, String]
  if !bundle.strict_verified
    return Err("attestation bundle is not marked strict-verified")
  end
  if bundle.specs_lock.verified_theorems == 0_u32
    return Err("specs.lock reports zero verified theorems")
  end
  if require_hw_tee
    is_hw = match bundle.tee_quote.tee_kind
      when TeeKind::AmdSevSnp then true
      when TeeKind::IntelTdx  then true
      when _                  then false
    end
    if !is_hw
      return Err("strict hardware TEE required (SEV-SNP or TDX)")
    end
  end
  if !crypto.ct_eq_fixed32?(bundle.nonce, expected_nonce)
    return Err("attestation nonce mismatch (possible replay)")
  end
  if !crypto.ct_eq_fixed32?(bundle.specs_lock.sha256, expected_specs_sha256)
    return Err("specs.lock SHA-256 formal verification digest mismatch")
  end

  recomputed = compute_attestation_binding(
    bundle.vm_id,
    bundle.strict_verified,
    bundle.nonce,
    bundle.tee_quote,
    bundle.specs_lock
  )
  if !crypto.ct_eq_fixed32?(bundle.binding_hash, recomputed)
    return Err("combined attestation binding hash mismatch")
  end

  binding_arr = fixed32_to_array(bundle.binding_hash)
  if !crypto.ed25519_verify(bundle.signer_pubkey, binding_arr.as_bytes, bundle.signature)
    return Err("Ed25519 attestation signature verification failed")
  end

  Ok(Unit)
end

# ============================================================================
# SEC-03: Confidential Computing (SEV-SNP / TDX guest_memfd + Page Tracker + vTPM)
# ============================================================================

pub struct GuestMemfdDesc
  flags: UInt64
  size_bytes: UInt64
  page_size: UInt64
  tee_kind: TeeKind
  sev_policy: UInt64
  tdx_attributes: UInt64
  kvm_ioctl_nr: UInt64
end

impl GuestMemfdDesc
  pub def for_sev_snp(size_bytes: UInt64, allow_smt: Bool = true, allow_debug: Bool = false) -> Result[GuestMemfdDesc, String]
    if size_bytes == 0_u64 || (size_bytes % 4096_u64) != 0_u64
      return Err("guest_memfd size must be non-zero and 4KiB page-aligned")
    end
    mut pol = SEV_SNP_POLICY_RESERVED_ONE | 0x0000_0001_u64 # ABI major=0, minor=1
    pol = pol | SEV_SNP_POLICY_SMT if allow_smt
    pol = pol | SEV_SNP_POLICY_DEBUG if allow_debug
    if !sev_snp_policy_valid?(pol, !allow_debug)
      return Err("invalid SEV-SNP guest policy")
    end
    Ok(GuestMemfdDesc.new(
      flags: 0_u64,
      size_bytes: size_bytes,
      page_size: 4096_u64,
      tee_kind: TeeKind::AmdSevSnp,
      sev_policy: pol,
      tdx_attributes: 0_u64,
      kvm_ioctl_nr: KVM_CREATE_GUEST_MEMFD
    ))
  end

  pub def for_intel_tdx(size_bytes: UInt64, allow_debug: Bool = false) -> Result[GuestMemfdDesc, String]
    if size_bytes == 0_u64 || (size_bytes % 4096_u64) != 0_u64
      return Err("guest_memfd size must be non-zero and 4KiB page-aligned")
    end
    mut attrs = TDX_ATTR_SEPT_VE
    attrs = attrs | TDX_ATTR_DEBUG if allow_debug
    if !tdx_attributes_valid?(attrs, !allow_debug)
      return Err("invalid Intel TDX attributes")
    end
    Ok(GuestMemfdDesc.new(
      flags: 0_u64,
      size_bytes: size_bytes,
      page_size: 4096_u64,
      tee_kind: TeeKind::IntelTdx,
      sev_policy: 0_u64,
      tdx_attributes: attrs,
      kvm_ioctl_nr: KVM_CREATE_GUEST_MEMFD
    ))
  end
end

pub enum PageState = Private | Shared

pub struct PageConversionTracker
  total_pages: UInt64
  states: Array[UInt8] # 1 = Private, 0 = Shared
  private_count: UInt64
  shared_count: UInt64
  conversions: UInt64
end

impl PageConversionTracker
  pub def create(total_pages: UInt64) -> PageConversionTracker
    st = Array[UInt8].new
    i = 0_u64
    while i < total_pages
      st.push!(1_u8) # Confidential memory starts encrypted/private
      i += 1_u64
    end
    PageConversionTracker.new(
      total_pages: total_pages,
      states: st,
      private_count: total_pages,
      shared_count: 0_u64,
      conversions: 0_u64
    )
  end

  pub def convert_to_shared!(gfn_start: UInt64, page_count: UInt64) -> Result[UInt64, String]
    if !guest_memfd_range_valid?(gfn_start, page_count, @total_pages)
      return Err("page conversion range out of bounds")
    end
    changed = 0_u64
    i = 0_u64
    while i < page_count
      gfn = gfn_start + i
      if @states[gfn] == 1_u8
        @states[gfn] = 0_u8
        @private_count -= 1_u64
        @shared_count += 1_u64
        changed += 1_u64
      end
      i += 1_u64
    end
    @conversions += 1_u64
    Ok(changed)
  end

  pub def convert_to_private!(gfn_start: UInt64, page_count: UInt64) -> Result[UInt64, String]
    if !guest_memfd_range_valid?(gfn_start, page_count, @total_pages)
      return Err("page conversion range out of bounds")
    end
    changed = 0_u64
    i = 0_u64
    while i < page_count
      gfn = gfn_start + i
      if @states[gfn] == 0_u8
        @states[gfn] = 1_u8
        @shared_count -= 1_u64
        @private_count += 1_u64
        changed += 1_u64
      end
      i += 1_u64
    end
    @conversions += 1_u64
    Ok(changed)
  end

  pub def page_state(gfn: UInt64) -> Option[PageState]
    return None if gfn >= @total_pages
    if @states[gfn] == 1_u8
      Some(PageState::Private)
    else
      Some(PageState::Shared)
    end
  end
end

pub struct EncryptedVtpmBinding
  vm_id: String
  tee_kind: TeeKind
  pcr_lock_mask: UInt32
  nonce: FixedArray[UInt8, 12]
  sealed_seed: Array[UInt8]
  auth_tag: FixedArray[UInt8, 16]
end

def vtpm_binding_aad(vm_id: StrView, tee_kind: TeeKind, pcr_lock_mask: UInt32) -> Array[UInt8]
  aad = Array[UInt8].new
  push_str_bytes!(mut aad, "HYPERION-VTPM-SEAL:")
  push_str_bytes!(mut aad, vm_id)
  push_u32_le!(mut aad, tee_kind_code(tee_kind))
  push_u32_le!(mut aad, pcr_lock_mask)
  aad
end

pub def seal_vtpm_seed(
  vm_id: StrView,
  tee_kind: TeeKind,
  wrapping_key: FixedArray[UInt8, 32],
  nonce: FixedArray[UInt8, 12],
  raw_seed: Array[UInt8],
  pcr_lock_mask: UInt32
) -> EncryptedVtpmBinding
  aad = vtpm_binding_aad(vm_id, tee_kind, pcr_lock_mask)
  ct = crypto.aes256_gcm_encrypt(wrapping_key, nonce, aad.as_bytes, raw_seed.as_bytes)
  EncryptedVtpmBinding.new(
    vm_id: vm_id.to_string,
    tee_kind: tee_kind,
    pcr_lock_mask: pcr_lock_mask,
    nonce: nonce,
    sealed_seed: ct.ciphertext,
    auth_tag: ct.tag
  )
end

pub def unseal_vtpm_seed(
  binding: EncryptedVtpmBinding,
  wrapping_key: FixedArray[UInt8, 32]
) -> Result[Array[UInt8], String]
  aad = vtpm_binding_aad(binding.vm_id, binding.tee_kind, binding.pcr_lock_mask)
  match crypto.aes256_gcm_decrypt(wrapping_key, binding.nonce, aad.as_bytes, binding.sealed_seed.as_bytes, binding.auth_tag)
    when Ok(pt) then Ok(pt)
    when Err(_) then Err("encrypted vTPM unseal failed: authentication tag mismatch")
  end
end

# ============================================================================
# SEC-05: Dual Security Profiles & Out-of-Band Capability Guardrails
# ============================================================================

pub enum SecurityProfile = Confidential | AgentSandbox

pub struct ProfileCapabilities
  profile: SecurityProfile
  allow_vmi: Bool
  allow_host_ram_read: Bool
  allow_debug_gdb: Bool
  allow_out_of_band_io_guard: Bool
  allow_net_allowlist: Bool
  allow_mount_guard: Bool
  allow_hyperbus_policy: Bool
  require_tee_encryption: Bool
  require_zeroize_on_exit: Bool
end

impl ProfileCapabilities
  pub def confidential_default -> ProfileCapabilities
    ProfileCapabilities.new(
      profile: SecurityProfile::Confidential,
      allow_vmi: false,
      allow_host_ram_read: false,
      allow_debug_gdb: false,
      allow_out_of_band_io_guard: false,
      allow_net_allowlist: false,
      allow_mount_guard: false,
      allow_hyperbus_policy: false,
      require_tee_encryption: true,
      require_zeroize_on_exit: true
    )
  end

  pub def agent_sandbox_default -> ProfileCapabilities
    ProfileCapabilities.new(
      profile: SecurityProfile::AgentSandbox,
      allow_vmi: true,
      allow_host_ram_read: true,
      allow_debug_gdb: true,
      allow_out_of_band_io_guard: true,
      allow_net_allowlist: true,
      allow_mount_guard: true,
      allow_hyperbus_policy: true,
      require_tee_encryption: false,
      require_zeroize_on_exit: true
    )
  end

  pub def validate -> Result[Unit, String]
    is_conf = match @profile
      when SecurityProfile::Confidential then true
      when SecurityProfile::AgentSandbox then false
    end
    if !profile_invariants_valid?(is_conf, @allow_vmi, @allow_host_ram_read, @allow_debug_gdb, @require_tee_encryption)
      return Err("Confidential profile violates zero-trust-host mutual exclusion invariant")
    end
    Ok(Unit)
  end
end

pub enum GuardResource = DiskIo | NetworkDomain | HostMount | HyperBusRpc

pub enum GuardDecision = Permit | Deny(String)

pub struct CapabilityPolicy
  profile: SecurityProfile
  allowed_domains: Array[String]
  allowed_mounts: Array[String]
  allowed_hyperbus_ops: Array[String]
  max_io_bytes_per_op: UInt64
  read_only_mounts: Bool
end

def list_contains?(list: Array[String], needle: StrView) -> Bool
  i = 0_u64
  while i < list.size
    return true if list[i] == needle
    i += 1_u64
  end
  false
end

impl CapabilityPolicy
  pub def create(profile: SecurityProfile, max_io_bytes_per_op: UInt64 = 4_194_304_u64) -> CapabilityPolicy
    CapabilityPolicy.new(
      profile: profile,
      allowed_domains: Array[String].new,
      allowed_mounts: Array[String].new,
      allowed_hyperbus_ops: Array[String].new,
      max_io_bytes_per_op: max_io_bytes_per_op,
      read_only_mounts: true
    )
  end

  pub def allow_domain!(domain: StrView)
    @allowed_domains.push!(domain.to_string)
  end

  pub def allow_mount!(path: StrView)
    @allowed_mounts.push!(path.to_string)
  end

  pub def allow_hyperbus_op!(op: StrView)
    @allowed_hyperbus_ops.push!(op.to_string)
  end

  pub def evaluate(resource: GuardResource, target: StrView, size_bytes: UInt64, write_op: Bool) -> GuardDecision
    match @profile
      when SecurityProfile::Confidential
        # In Confidential mode, host cannot inspect guest internals or inject AgentSandbox host mounts
        match resource
          when GuardResource::HostMount
            return GuardDecision::Deny("host capability mounts forbidden in Confidential profile")
          when _
            return GuardDecision::Permit
        end
      when SecurityProfile::AgentSandbox
        match resource
          when GuardResource::DiskIo
            if size_bytes > @max_io_bytes_per_op
              GuardDecision::Deny("disk I/O size #{size_bytes} exceeds cap #{@max_io_bytes_per_op}")
            else
              GuardDecision::Permit
            end
          when GuardResource::NetworkDomain
            if list_contains?(@allowed_domains, target)
              GuardDecision::Permit
            else
              GuardDecision::Deny("egress domain '#{target}' not in AgentSandbox allowlist")
            end
          when GuardResource::HostMount
            if path_has_dotdot?(target)
              GuardDecision::Deny("mount path traversal rejected: #{target}")
            elsif write_op && @read_only_mounts
              GuardDecision::Deny("write denied on read-only capability mount: #{target}")
            elsif list_contains?(@allowed_mounts, target)
              GuardDecision::Permit
            else
              GuardDecision::Deny("host mount '#{target}' not in AgentSandbox allowlist")
            end
          when GuardResource::HyperBusRpc
            if list_contains?(@allowed_hyperbus_ops, target)
              GuardDecision::Permit
            else
              GuardDecision::Deny("HyperBus RPC '#{target}' denied by capability guardrail")
            end
        end
    end
  end
end

# ============================================================================
# SEC-06: Genuine IEEE 1619 AES-256-XTS Block Cipher, Keyslots & RAM Zeroize
# ============================================================================

# Standard Rijndael / FIPS-197 AES S-Box (256 entries)
def aes_sbox(x: UInt8) -> UInt8
  tbl = [
    0x63_u8, 0x7c_u8, 0x77_u8, 0x7b_u8, 0xf2_u8, 0x6b_u8, 0x6f_u8, 0xc5_u8, 0x30_u8, 0x01_u8, 0x67_u8, 0x2b_u8, 0xfe_u8, 0xd7_u8, 0xab_u8, 0x76_u8,
    0xca_u8, 0x82_u8, 0xc9_u8, 0x7d_u8, 0xfa_u8, 0x59_u8, 0x47_u8, 0xf0_u8, 0xad_u8, 0xd4_u8, 0xa2_u8, 0xaf_u8, 0x9c_u8, 0xa4_u8, 0x72_u8, 0xc0_u8,
    0xb7_u8, 0xfd_u8, 0x93_u8, 0x26_u8, 0x36_u8, 0x3f_u8, 0xf7_u8, 0xcc_u8, 0x34_u8, 0xa5_u8, 0xe5_u8, 0xf1_u8, 0x71_u8, 0xd8_u8, 0x31_u8, 0x15_u8,
    0x04_u8, 0xc7_u8, 0x23_u8, 0xc3_u8, 0x18_u8, 0x96_u8, 0x05_u8, 0x9a_u8, 0x07_u8, 0x12_u8, 0x80_u8, 0xe2_u8, 0xeb_u8, 0x27_u8, 0xb2_u8, 0x75_u8,
    0x09_u8, 0x83_u8, 0x2c_u8, 0x1a_u8, 0x1b_u8, 0x6e_u8, 0x5a_u8, 0xa0_u8, 0x52_u8, 0x3b_u8, 0xd6_u8, 0xb3_u8, 0x29_u8, 0xe3_u8, 0x2f_u8, 0x84_u8,
    0x53_u8, 0xd1_u8, 0x00_u8, 0xed_u8, 0x20_u8, 0xfc_u8, 0xb1_u8, 0x5b_u8, 0x6a_u8, 0xcb_u8, 0xbe_u8, 0x39_u8, 0x4a_u8, 0x4c_u8, 0x58_u8, 0xcf_u8,
    0xd0_u8, 0xef_u8, 0xaa_u8, 0xfb_u8, 0x43_u8, 0x4d_u8, 0x33_u8, 0x85_u8, 0x45_u8, 0xf9_u8, 0x02_u8, 0x7f_u8, 0x50_u8, 0x3c_u8, 0x9f_u8, 0xa8_u8,
    0x51_u8, 0xa3_u8, 0x40_u8, 0x8f_u8, 0x92_u8, 0x9d_u8, 0x38_u8, 0xf5_u8, 0xbc_u8, 0xb6_u8, 0xda_u8, 0x21_u8, 0x10_u8, 0xff_u8, 0xf3_u8, 0xd2_u8,
    0xcd_u8, 0x0c_u8, 0x13_u8, 0xec_u8, 0x5f_u8, 0x97_u8, 0x44_u8, 0x17_u8, 0xc4_u8, 0xa7_u8, 0x7e_u8, 0x3d_u8, 0x64_u8, 0x5d_u8, 0x19_u8, 0x73_u8,
    0x60_u8, 0x81_u8, 0x4f_u8, 0xdc_u8, 0x22_u8, 0x2a_u8, 0x90_u8, 0x88_u8, 0x46_u8, 0xee_u8, 0xb8_u8, 0x14_u8, 0xde_u8, 0x5e_u8, 0x0b_u8, 0xdb_u8,
    0xe0_u8, 0x32_u8, 0x3a_u8, 0x0a_u8, 0x49_u8, 0x06_u8, 0x24_u8, 0x5c_u8, 0xc2_u8, 0xd3_u8, 0xac_u8, 0x62_u8, 0x91_u8, 0x95_u8, 0xe4_u8, 0x79_u8,
    0xe7_u8, 0xc8_u8, 0x37_u8, 0x6d_u8, 0x8d_u8, 0xd5_u8, 0x4e_u8, 0xa9_u8, 0x6c_u8, 0x56_u8, 0xf4_u8, 0xea_u8, 0x65_u8, 0x7a_u8, 0xae_u8, 0x08_u8,
    0xba_u8, 0x78_u8, 0x25_u8, 0x2e_u8, 0x1c_u8, 0xa6_u8, 0xb4_u8, 0xc6_u8, 0xe8_u8, 0xdd_u8, 0x74_u8, 0x1f_u8, 0x4b_u8, 0xbd_u8, 0x8b_u8, 0x8a_u8,
    0x70_u8, 0x3e_u8, 0xb5_u8, 0x66_u8, 0x48_u8, 0x03_u8, 0xf6_u8, 0x0e_u8, 0x61_u8, 0x35_u8, 0x57_u8, 0xb9_u8, 0x86_u8, 0xc1_u8, 0x1d_u8, 0x9e_u8,
    0xe1_u8, 0xf8_u8, 0x98_u8, 0x11_u8, 0x69_u8, 0xd9_u8, 0x8e_u8, 0x94_u8, 0x9b_u8, 0x1e_u8, 0x87_u8, 0xe9_u8, 0xce_u8, 0x55_u8, 0x28_u8, 0xdf_u8,
    0x8c_u8, 0xa1_u8, 0x89_u8, 0x0d_u8, 0xbf_u8, 0xe6_u8, 0x42_u8, 0x68_u8, 0x41_u8, 0x99_u8, 0x2d_u8, 0x0f_u8, 0xb0_u8, 0x54_u8, 0xbb_u8, 0x16_u8
  ]
  tbl[x.to_u64]
end

# Standard Rijndael / FIPS-197 AES Inverse S-Box (256 entries)
def aes_inv_sbox(x: UInt8) -> UInt8
  tbl = [
    0x52_u8, 0x09_u8, 0x6a_u8, 0xd5_u8, 0x30_u8, 0x36_u8, 0xa5_u8, 0x38_u8, 0xbf_u8, 0x40_u8, 0xa3_u8, 0x9e_u8, 0x81_u8, 0xf3_u8, 0xd7_u8, 0xfb_u8,
    0x7c_u8, 0xe3_u8, 0x39_u8, 0x82_u8, 0x9b_u8, 0x2f_u8, 0xff_u8, 0x87_u8, 0x34_u8, 0x8e_u8, 0x43_u8, 0x44_u8, 0xc4_u8, 0xde_u8, 0xe9_u8, 0xcb_u8,
    0x54_u8, 0x7b_u8, 0x94_u8, 0x32_u8, 0xa6_u8, 0xc2_u8, 0x23_u8, 0x3d_u8, 0xee_u8, 0x4c_u8, 0x95_u8, 0x0b_u8, 0x42_u8, 0xfa_u8, 0xc3_u8, 0x4e_u8,
    0x08_u8, 0x2e_u8, 0xa1_u8, 0x66_u8, 0x28_u8, 0xd9_u8, 0x24_u8, 0xb2_u8, 0x76_u8, 0x5b_u8, 0xa2_u8, 0x49_u8, 0x6d_u8, 0x8b_u8, 0xd1_u8, 0x25_u8,
    0x72_u8, 0xf8_u8, 0xf6_u8, 0x64_u8, 0x86_u8, 0x68_u8, 0x98_u8, 0x16_u8, 0xd4_u8, 0xa4_u8, 0x5c_u8, 0xcc_u8, 0x5d_u8, 0x65_u8, 0xb6_u8, 0x92_u8,
    0x6c_u8, 0x70_u8, 0x48_u8, 0x50_u8, 0xfd_u8, 0xed_u8, 0xb9_u8, 0xda_u8, 0x5e_u8, 0x15_u8, 0x46_u8, 0x57_u8, 0xa7_u8, 0x8d_u8, 0x9d_u8, 0x84_u8,
    0x90_u8, 0xd8_u8, 0xab_u8, 0x00_u8, 0x8c_u8, 0xbc_u8, 0xd3_u8, 0x0a_u8, 0xf7_u8, 0xe4_u8, 0x58_u8, 0x05_u8, 0xb8_u8, 0xb3_u8, 0x45_u8, 0x06_u8,
    0xd0_u8, 0x2c_u8, 0x1e_u8, 0x8f_u8, 0xca_u8, 0x3f_u8, 0x0f_u8, 0x02_u8, 0xc1_u8, 0xaf_u8, 0xbd_u8, 0x03_u8, 0x01_u8, 0x13_u8, 0x8a_u8, 0x6b_u8,
    0x3a_u8, 0x91_u8, 0x11_u8, 0x41_u8, 0x4f_u8, 0x67_u8, 0xdc_u8, 0xea_u8, 0x97_u8, 0xf2_u8, 0xcf_u8, 0xce_u8, 0xf0_u8, 0xb4_u8, 0xe6_u8, 0x73_u8,
    0x96_u8, 0xac_u8, 0x74_u8, 0x22_u8, 0xe7_u8, 0xad_u8, 0x35_u8, 0x85_u8, 0xe2_u8, 0xf9_u8, 0x37_u8, 0xe8_u8, 0x1c_u8, 0x75_u8, 0xdf_u8, 0x6e_u8,
    0x47_u8, 0xf1_u8, 0x1a_u8, 0x71_u8, 0x1d_u8, 0x29_u8, 0xc5_u8, 0x89_u8, 0x6f_u8, 0xb7_u8, 0x62_u8, 0x0e_u8, 0xaa_u8, 0x18_u8, 0xbe_u8, 0x1b_u8,
    0xfc_u8, 0x56_u8, 0x3e_u8, 0x4b_u8, 0xc6_u8, 0xd2_u8, 0x79_u8, 0x20_u8, 0x9a_u8, 0xdb_u8, 0xc0_u8, 0xfe_u8, 0x78_u8, 0xcd_u8, 0x5a_u8, 0xf4_u8,
    0x1f_u8, 0xdd_u8, 0xa8_u8, 0x33_u8, 0x88_u8, 0x07_u8, 0xc7_u8, 0x31_u8, 0xb1_u8, 0x12_u8, 0x10_u8, 0x59_u8, 0x27_u8, 0x80_u8, 0xec_u8, 0x5f_u8,
    0x60_u8, 0x51_u8, 0x7f_u8, 0xa9_u8, 0x19_u8, 0xb5_u8, 0x4a_u8, 0x0d_u8, 0x2d_u8, 0xe5_u8, 0x7a_u8, 0x9f_u8, 0x93_u8, 0xc9_u8, 0x9c_u8, 0xef_u8,
    0xa0_u8, 0xe0_u8, 0x3b_u8, 0x4d_u8, 0xae_u8, 0x2a_u8, 0xf5_u8, 0xb0_u8, 0xc8_u8, 0xeb_u8, 0xbb_u8, 0x3c_u8, 0x83_u8, 0x53_u8, 0x99_u8, 0x61_u8,
    0x17_u8, 0x2b_u8, 0x04_u8, 0x7e_u8, 0xba_u8, 0x77_u8, 0xd6_u8, 0x26_u8, 0xe1_u8, 0x69_u8, 0x14_u8, 0x63_u8, 0x55_u8, 0x21_u8, 0x0c_u8, 0x7d_u8
  ]
  tbl[x.to_u64]
end

def gf256_xtime(a: UInt8) -> UInt8
  hi = (a >> 7_u8) & 1_u8
  res = (a << 1_u8) & 0xFF_u8
  if hi != 0_u8 then res ^ 0x1B_u8 else res end
end

def gf256_mul(a: UInt8, b: UInt8) -> UInt8
  p = 0_u8
  aa = a
  bb = b
  i = 0_u64
  while i < 8_u64
    if (bb & 1_u8) != 0_u8
      p = p ^ aa
    end
    aa = gf256_xtime(aa)
    bb = bb >> 1_u8
    i += 1_u64
  end
  p
end

# AES-256 Key Expansion: 32-byte key -> 240-byte expanded round keys (15 rounds x 16 bytes)
def aes256_expand_key(key: FixedArray[UInt8, 32]) -> Array[UInt8]
  rk = Array[UInt8].new
  rk.resize!(240_u64)
  i = 0_u64
  while i < 32_u64
    rk[i] = key[i]
    i += 1_u64
  end
  rcon = [0x01_u8, 0x02_u8, 0x04_u8, 0x08_u8, 0x10_u8, 0x20_u8, 0x40_u8]
  bytes_gen = 32_u64
  rcon_idx = 0_u64
  while bytes_gen < 240_u64
    t0 = rk[bytes_gen - 4_u64]
    t1 = rk[bytes_gen - 3_u64]
    t2 = rk[bytes_gen - 2_u64]
    t3 = rk[bytes_gen - 1_u64]
    if (bytes_gen % 32_u64) == 0_u64
      # RotWord + SubWord + Rcon
      nt0 = aes_sbox(t1) ^ rcon[rcon_idx]
      nt1 = aes_sbox(t2)
      nt2 = aes_sbox(t3)
      nt3 = aes_sbox(t0)
      t0 = nt0
      t1 = nt1
      t2 = nt2
      t3 = nt3
      rcon_idx += 1_u64
    elsif (bytes_gen % 32_u64) == 16_u64
      # SubWord only (AES-256 extra step)
      t0 = aes_sbox(t0)
      t1 = aes_sbox(t1)
      t2 = aes_sbox(t2)
      t3 = aes_sbox(t3)
    end
    rk[bytes_gen + 0_u64] = rk[bytes_gen - 32_u64] ^ t0
    rk[bytes_gen + 1_u64] = rk[bytes_gen - 31_u64] ^ t1
    rk[bytes_gen + 2_u64] = rk[bytes_gen - 30_u64] ^ t2
    rk[bytes_gen + 3_u64] = rk[bytes_gen - 29_u64] ^ t3
    bytes_gen += 4_u64
  end
  rk
end

pub def aes256_encrypt_block(key: FixedArray[UInt8, 32], input: FixedArray[UInt8, 16]) -> FixedArray[UInt8, 16]
  rk = aes256_expand_key(key)
  st: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 16_u64
    st[i] = input[i] ^ rk[i]
    i += 1_u64
  end

  round = 1_u64
  while round <= 14_u64
    # SubBytes
    k = 0_u64
    while k < 16_u64
      st[k] = aes_sbox(st[k])
      k += 1_u64
    end
    # ShiftRows (column-major state)
    t1 = st[1]; st[1] = st[5]; st[5] = st[9]; st[9] = st[13]; st[13] = t1
    t2 = st[2]; st[2] = st[10]; st[10] = t2
    t6 = st[6]; st[6] = st[14]; st[14] = t6
    t3 = st[15]; st[15] = st[11]; st[11] = st[7]; st[7] = st[3]; st[3] = t3

    # MixColumns (all rounds except final round 14)
    if round < 14_u64
      c = 0_u64
      while c < 4_u64
        b = c * 4_u64
        s0 = st[b + 0_u64]; s1 = st[b + 1_u64]; s2 = st[b + 2_u64]; s3 = st[b + 3_u64]
        st[b + 0_u64] = gf256_xtime(s0) ^ (gf256_xtime(s1) ^ s1) ^ s2 ^ s3
        st[b + 1_u64] = s0 ^ gf256_xtime(s1) ^ (gf256_xtime(s2) ^ s2) ^ s3
        st[b + 2_u64] = s0 ^ s1 ^ gf256_xtime(s2) ^ (gf256_xtime(s3) ^ s3)
        st[b + 3_u64] = (gf256_xtime(s0) ^ s0) ^ s1 ^ s2 ^ gf256_xtime(s3)
        c += 1_u64
      end
    end

    # AddRoundKey
    rk_off = round * 16_u64
    m = 0_u64
    while m < 16_u64
      st[m] = st[m] ^ rk[rk_off + m]
      m += 1_u64
    end
    round += 1_u64
  end
  st
end

pub def aes256_decrypt_block(key: FixedArray[UInt8, 32], input: FixedArray[UInt8, 16]) -> FixedArray[UInt8, 16]
  rk = aes256_expand_key(key)
  st: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
  i = 0_u64
  while i < 16_u64
    st[i] = input[i] ^ rk[224_u64 + i]
    i += 1_u64
  end

  round = 13_u64
  while true
    # InvShiftRows
    t13 = st[13]; st[13] = st[9]; st[9] = st[5]; st[5] = st[1]; st[1] = t13
    t2 = st[2]; st[2] = st[10]; st[10] = t2
    t6 = st[6]; st[6] = st[14]; st[14] = t6
    t3 = st[3]; st[3] = st[7]; st[7] = st[11]; st[11] = st[15]; st[15] = t3

    # InvSubBytes
    k = 0_u64
    while k < 16_u64
      st[k] = aes_inv_sbox(st[k])
      k += 1_u64
    end

    # AddRoundKey
    rk_off = round * 16_u64
    m = 0_u64
    while m < 16_u64
      st[m] = st[m] ^ rk[rk_off + m]
      m += 1_u64
    end

    break if round == 0_u64

    # InvMixColumns
    c = 0_u64
    while c < 4_u64
      b = c * 4_u64
      s0 = st[b + 0_u64]; s1 = st[b + 1_u64]; s2 = st[b + 2_u64]; s3 = st[b + 3_u64]
      st[b + 0_u64] = gf256_mul(s0, 0x0e_u8) ^ gf256_mul(s1, 0x0b_u8) ^ gf256_mul(s2, 0x0d_u8) ^ gf256_mul(s3, 0x09_u8)
      st[b + 1_u64] = gf256_mul(s0, 0x09_u8) ^ gf256_mul(s1, 0x0e_u8) ^ gf256_mul(s2, 0x0b_u8) ^ gf256_mul(s3, 0x0d_u8)
      st[b + 2_u64] = gf256_mul(s0, 0x0d_u8) ^ gf256_mul(s1, 0x09_u8) ^ gf256_mul(s2, 0x0e_u8) ^ gf256_mul(s3, 0x0b_u8)
      st[b + 3_u64] = gf256_mul(s0, 0x0b_u8) ^ gf256_mul(s1, 0x0d_u8) ^ gf256_mul(s2, 0x09_u8) ^ gf256_mul(s3, 0x0e_u8)
      c += 1_u64
    end

    round -= 1_u64
  end
  st
end

# GF(2^128) XTS tweak multiplication by primitive element alpha (x^128 + x^7 + x^2 + x + 1)
pub def xts_gf128_mul_alpha(tweak: FixedArray[UInt8, 16]) -> FixedArray[UInt8, 16]
  out: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
  carry = 0_u8
  i = 0_u64
  while i < 16_u64
    b = tweak[i]
    next_carry = (b >> 7_u8) & 1_u8
    out[i] = ((b << 1_u8) | carry) & 0xFF_u8
    carry = next_carry
    i += 1_u64
  end
  if carry != 0_u8
    out[0] = out[0] ^ 0x87_u8
  end
  out
end

# IEEE 1619 initial sector tweak: T_0 = AES-256-Encrypt(K2, LE128(sector_num))
def derive_sector_tweak(tweak_key: FixedArray[UInt8, 32], sector_num: UInt64) -> FixedArray[UInt8, 16]
  iv: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
  iv[0] = (sector_num & 0xFF_u64).to_u8
  iv[1] = ((sector_num >> 8_u64) & 0xFF_u64).to_u8
  iv[2] = ((sector_num >> 16_u64) & 0xFF_u64).to_u8
  iv[3] = ((sector_num >> 24_u64) & 0xFF_u64).to_u8
  iv[4] = ((sector_num >> 32_u64) & 0xFF_u64).to_u8
  iv[5] = ((sector_num >> 40_u64) & 0xFF_u64).to_u8
  iv[6] = ((sector_num >> 48_u64) & 0xFF_u64).to_u8
  iv[7] = ((sector_num >> 56_u64) & 0xFF_u64).to_u8
  aes256_encrypt_block(tweak_key, iv)
end

pub struct KeySlot
  slot_id: UInt32
  active: Bool
  salt: FixedArray[UInt8, 16]
  kdf_iterations: Int64
  nonce: FixedArray[UInt8, 12]
  wrapped_master_key: Array[UInt8]
  tag: FixedArray[UInt8, 16]
end

pub struct DiskCryptoManager
  cipher_name: String
  sector_size: UInt64
  slots: Array[KeySlot]
  unlocked: Bool
  data_key: FixedArray[UInt8, 32]
  tweak_key: FixedArray[UInt8, 32]
end

impl Drop for DiskCryptoManager
  def drop!
    lock_and_zeroize!
  end
end

impl DiskCryptoManager
  pub def create(sector_size: UInt64 = 512_u64) -> Result[DiskCryptoManager, String]
    if sector_size != 512_u64 && sector_size != 4096_u64
      return Err("AES-XTS sector size must be 512 or 4096")
    end
    slots = Array[KeySlot].new
    i = 0_u64
    while i < MAX_KEYSLOTS
      z16: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
      z12: FixedArray[UInt8, 12] = FixedArray.filled(0_u8)
      ztag: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
      slots.push!(KeySlot.new(
        slot_id: i.to_u32,
        active: false,
        salt: z16,
        kdf_iterations: 0,
        nonce: z12,
        wrapped_master_key: Array[UInt8].new,
        tag: ztag
      ))
      i += 1_u64
    end
    dk: FixedArray[UInt8, 32] = FixedArray.filled(0_u8)
    tk: FixedArray[UInt8, 32] = FixedArray.filled(0_u8)
    Ok(DiskCryptoManager.new(
      cipher_name: "aes-256-xts-plain64".to_string,
      sector_size: sector_size,
      slots: slots,
      unlocked: false,
      data_key: dk,
      tweak_key: tk
    ))
  end

  pub def add_keyslot!(
    slot_id: UInt64,
    passphrase: StrView,
    salt: FixedArray[UInt8, 16],
    nonce: FixedArray[UInt8, 12],
    master_key_64: Array[UInt8],
    kdf_iterations: Int64 = 1000
  ) -> Result[Unit, String]
    if !xts_keyslot_index_valid?(slot_id, MAX_KEYSLOTS)
      return Err("keyslot index #{slot_id} out of range 0..7")
    end
    if master_key_64.size != 64_u64
      return Err("AES-256-XTS requires a 64-byte split master key (32B data + 32B tweak)")
    end
    if kdf_iterations < 100
      return Err("KDF iteration count too low")
    end

    pw_bytes = str_to_bytes(passphrase)
    salt_arr = Array[UInt8].new
    si = 0_u64
    while si < 16_u64
      salt_arr.push!(salt[si])
      si += 1_u64
    end
    kek_arr = crypto.pbkdf2_sha256(pw_bytes.as_bytes, salt_arr.as_bytes, kdf_iterations, 32)
    kek = array_to_fixed32(kek_arr, 0_u64)

    aad = str_to_bytes("HYPERION-LUKS-XTS-SLOT")
    ct = crypto.aes256_gcm_encrypt(kek, nonce, aad.as_bytes, master_key_64.as_bytes)

    @slots[slot_id] = KeySlot.new(
      slot_id: slot_id.to_u32,
      active: true,
      salt: salt,
      kdf_iterations: kdf_iterations,
      nonce: nonce,
      wrapped_master_key: ct.ciphertext,
      tag: ct.tag
    )
    Ok(Unit)
  end

  pub def unlock_with_passphrase!(slot_id: UInt64, passphrase: StrView) -> Result[Unit, String]
    if !xts_keyslot_index_valid?(slot_id, MAX_KEYSLOTS)
      return Err("keyslot index #{slot_id} out of range")
    end
    slot = @slots[slot_id]
    if !slot.active
      return Err("keyslot #{slot_id} is inactive")
    end

    pw_bytes = str_to_bytes(passphrase)
    salt_arr = Array[UInt8].new
    si = 0_u64
    while si < 16_u64
      salt_arr.push!(slot.salt[si])
      si += 1_u64
    end
    kek_arr = crypto.pbkdf2_sha256(pw_bytes.as_bytes, salt_arr.as_bytes, slot.kdf_iterations, 32)
    kek = array_to_fixed32(kek_arr, 0_u64)

    aad = str_to_bytes("HYPERION-LUKS-XTS-SLOT")
    match crypto.aes256_gcm_decrypt(kek, slot.nonce, aad.as_bytes, slot.wrapped_master_key.as_bytes, slot.tag)
      when Ok(mk)
        if mk.size != 64_u64
          return Err("unwrapped master key has invalid length")
        end
        @data_key = array_to_fixed32(mk, 0_u64)
        @tweak_key = array_to_fixed32(mk, 32_u64)
        @unlocked = true
        Ok(Unit)
      when Err(_)
        Err("passphrase rejected for keyslot #{slot_id}")
    end
  end

  pub def lock_and_zeroize!
    crypto.zeroize_fixed32!(mut @data_key)
    crypto.zeroize_fixed32!(mut @tweak_key)
    @unlocked = false
  end

  pub def keys_zeroized? -> Bool
    i = 0_u64
    while i < 32_u64
      return false if @data_key[i] != 0_u8 || @tweak_key[i] != 0_u8
      i += 1_u64
    end
    true
  end

  # Genuine IEEE 1619 AES-256-XTS sector encryption:
  # T_0 = AES256_Enc(K2, LE128(sector_num)); C_j = AES256_Enc(K1, P_j ^ T_j) ^ T_j; T_{j+1} = alpha * T_j
  pub def encrypt_sector(sector_num: UInt64, plaintext: Array[UInt8]) -> Result[Array[UInt8], String]
    if !@unlocked
      return Err("DiskCryptoManager is locked")
    end
    if !xts_sector_valid?(@sector_size, 0_u64, plaintext.size)
      return Err("sector buffer length #{plaintext.size} is not aligned to #{@sector_size}")
    end

    mut out = Array[UInt8].new
    out.resize!(plaintext.size)

    tweak = derive_sector_tweak(@tweak_key, sector_num)
    blocks = plaintext.size / 16_u64
    b = 0_u64
    while b < blocks
      pp: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
      j = 0_u64
      while j < 16_u64
        pp[j] = plaintext[b * 16_u64 + j] ^ tweak[j]
        j += 1_u64
      end
      cc = aes256_encrypt_block(@data_key, pp)
      k = 0_u64
      while k < 16_u64
        out[b * 16_u64 + k] = cc[k] ^ tweak[k]
        k += 1_u64
      end
      tweak = xts_gf128_mul_alpha(tweak)
      b += 1_u64
    end
    Ok(out)
  end

  # Genuine IEEE 1619 AES-256-XTS sector decryption:
  # T_0 = AES256_Enc(K2, LE128(sector_num)); P_j = AES256_Dec(K1, C_j ^ T_j) ^ T_j; T_{j+1} = alpha * T_j
  pub def decrypt_sector(sector_num: UInt64, ciphertext: Array[UInt8]) -> Result[Array[UInt8], String]
    if !@unlocked
      return Err("DiskCryptoManager is locked")
    end
    if !xts_sector_valid?(@sector_size, 0_u64, ciphertext.size)
      return Err("sector buffer length #{ciphertext.size} is not aligned to #{@sector_size}")
    end

    mut out = Array[UInt8].new
    out.resize!(ciphertext.size)

    tweak = derive_sector_tweak(@tweak_key, sector_num)
    blocks = ciphertext.size / 16_u64
    b = 0_u64
    while b < blocks
      cc: FixedArray[UInt8, 16] = FixedArray.filled(0_u8)
      j = 0_u64
      while j < 16_u64
        cc[j] = ciphertext[b * 16_u64 + j] ^ tweak[j]
        j += 1_u64
      end
      pp = aes256_decrypt_block(@data_key, cc)
      k = 0_u64
      while k < 16_u64
        out[b * 16_u64 + k] = pp[k] ^ tweak[k]
        k += 1_u64
      end
      tweak = xts_gf128_mul_alpha(tweak)
      b += 1_u64
    end
    Ok(out)
  end
end

pub struct VolatileRamGuard
  region_name: String
  buf: Array[UInt8]
  zeroized: Bool
end

impl Drop for VolatileRamGuard
  def drop!
    zeroize_now!
  end
end

impl VolatileRamGuard
  pub def allocate(region_name: StrView, size_bytes: UInt64) -> VolatileRamGuard
    b = Array[UInt8].new
    b.resize!(size_bytes)
    VolatileRamGuard.new(
      region_name: region_name.to_string,
      buf: b,
      zeroized: false
    )
  end

  pub def write_byte!(offset: UInt64, val: UInt8) -> Bool
    return false if offset >= @buf.size
    @buf[offset] = val
    @zeroized = false
    true
  end

  pub def zeroize_now!
    crypto.zeroize!(mut @buf)
    @zeroized = true
  end

  pub def all_zero? -> Bool
    i = 0_u64
    while i < @buf.size
      return false if @buf[i] != 0_u8
      i += 1_u64
    end
    true
  end
end
