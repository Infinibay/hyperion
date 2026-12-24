# Hyperion — Host-Anchored Secret & Identity Broker (BUS-02)
#
# Pure Demantoid implementation:
# - Zero-disk credentials: host signing seeds & ephemeral token secrets live exclusively
#   in volatile RAM and are wiped via `crypto.zeroize_fixed32!` / `crypto.zeroize!`
#   on rotation, revocation, explicit seal, and deterministic RAII `Drop`.
# - Ephemeral OIDC & mTLS token issuance (audience-scoped, session-epoch-bound, TTL-capped).
# - Blind-signing request/response protocol over the HyperBus capability channel
#   (`HBUS_CHAN_SECRET_BROKER`, `HBUS_CAP_SECRET_SIGN`) using real Ed25519 signatures.
# - Formally verified contracts (`dm verify`) for TTL bounds, token liveness, epoch
#   matching, and blind-signing authorization.

module HyperionSecretBroker

import std.crypto as crypto
import std.crypto.encoding as encoding

# ============================================================================
# Constants & Opcodes
# ============================================================================

pub const SECRET_OP_ISSUE_OIDC: UInt16   = 0x0001_u16
pub const SECRET_OP_ISSUE_MTLS: UInt16   = 0x0002_u16
pub const SECRET_OP_BLIND_SIGN: UInt16   = 0x0003_u16
pub const SECRET_OP_REVOKE_TOKEN: UInt16 = 0x0004_u16

pub const SECRET_MAX_TTL_SEC: UInt64          = 3600_u64    # 1 hour max ephemeral lifetime
pub const SECRET_MAX_SIGN_PAYLOAD: UInt64     = 4096_u64    # 4 KiB max blind-sign payload
pub const SECRET_CAP_TOKEN: UInt64            = 1_u64 << 1_u64
pub const SECRET_CAP_SIGN: UInt64             = 1_u64 << 2_u64
pub const SECRET_NONCE_WINDOW: UInt64         = 1024_u64    # Bounded circular replay window

# ============================================================================
# Formally Verified Security Contracts (`dm verify` — 0 errors)
# ============================================================================

pub verified total def secret_ttl_valid?(ttl_sec: UInt64, max_ttl_sec: UInt64) -> res: Bool
  ensures res == (max_ttl_sec > 0_u64 && ttl_sec >= 1_u64 && ttl_sec <= max_ttl_sec)

  max_ttl_sec > 0_u64 && ttl_sec >= 1_u64 && ttl_sec <= max_ttl_sec
end

pub verified total def secret_token_active?(
  now_ns: UInt64,
  issued_at_ns: UInt64,
  expires_at_ns: UInt64,
  revoked: Bool
) -> res: Bool
  ensures res == (!revoked && now_ns >= issued_at_ns && now_ns < expires_at_ns)

  !revoked && now_ns >= issued_at_ns && now_ns < expires_at_ns
end

pub verified total def secret_epoch_matches?(req_epoch: UInt64, broker_epoch: UInt64) -> res: Bool
  ensures res == (broker_epoch > 0_u64 && req_epoch == broker_epoch)

  broker_epoch > 0_u64 && req_epoch == broker_epoch
end

pub verified total def secret_blind_sign_allowed?(
  granted_caps: UInt64,
  required_cap: UInt64,
  payload_len: UInt64,
  max_payload: UInt64,
  key_active: Bool,
  sealed: Bool
) -> res: Bool
  ensures res == (!sealed && key_active && required_cap != 0_u64 && (granted_caps & required_cap) == required_cap && payload_len > 0_u64 && payload_len <= max_payload)

  !sealed &&
    key_active &&
    required_cap != 0_u64 &&
    (granted_caps & required_cap) == required_cap &&
    payload_len > 0_u64 &&
    payload_len <= max_payload
end

pub verified total def secret_nonce_slot(cursor: UInt64, capacity: UInt64) -> res: UInt64
  requires capacity >= 1_u64 && capacity <= 4096_u64
  ensures  res < capacity && res == cursor % capacity

  cursor % capacity
end

# ============================================================================
# Host-Anchored Zero-Disk Key Material (RAII Volatile Zeroize)
# ============================================================================

pub struct HostSecretKey
  key_id: String
  seed: FixedArray[UInt8, 32]
  pub_key: FixedArray[UInt8, 32]
  active: Bool
  sign_count: UInt64
end

impl Drop for HostSecretKey
  def drop!
    zeroize!
  end
end

impl HostSecretKey
  pub def from_seed(key_id: StrView, seed: FixedArray[UInt8, 32]) -> HostSecretKey
    pk = crypto.ed25519_public_key(seed)
    HostSecretKey.new(
      key_id: key_id.to_string,
      seed: seed,
      pub_key: pk,
      active: true,
      sign_count: 0_u64
    )
  end

  pub def zeroize!
    crypto.zeroize_fixed32!(mut @seed)
    @active = false
  end

  pub def seed_all_zero? -> Bool
    i = 0_u64
    while i < 32_u64
      return false if @seed[i] != 0_u8
      i += 1_u64
    end
    true
  end
end

# ============================================================================
# Ephemeral OIDC & mTLS Credentials
# ============================================================================

pub enum CredentialKind = OidcJwt | MtlsClientCert

pub struct EphemeralToken
  token_id: UInt64
  kind: CredentialKind
  subject: String
  audience: String
  issued_at_ns: UInt64
  expires_at_ns: UInt64
  session_epoch: UInt64
  revoked: Bool
  secret_bytes: Array[UInt8]
  signature: FixedArray[UInt8, 64]
end

impl Drop for EphemeralToken
  def drop!
    zeroize!
  end
end

impl EphemeralToken
  pub def zeroize!
    crypto.zeroize!(mut @secret_bytes)
    crypto.zeroize_fixed64!(mut @signature)
    @revoked = true
  end

  pub def secret_all_zero? -> Bool
    i = 0_u64
    while i < @secret_bytes.size
      return false if @secret_bytes[i] != 0_u8
      i += 1_u64
    end
    true
  end
end

# ============================================================================
# Blind-Signing Request / Response Protocol
# ============================================================================

pub struct BlindSignRequest
  req_id: UInt64
  session_epoch: UInt64
  key_id: String
  nonce: UInt64
  purpose: String
  payload: Array[UInt8]
end

pub struct BlindSignResponse
  req_id: UInt64
  session_epoch: UInt64
  key_id: String
  pub_key: FixedArray[UInt8, 32]
  signature: FixedArray[UInt8, 64]
end

# ============================================================================
# SecretBroker — Host-Anchored Identity & Blind-Signing Engine
# ============================================================================

pub struct SecretBroker
  session_epoch: UInt64
  sealed: Bool
  next_token_id: UInt64
  keys: Array[HostSecretKey]
  tokens: Array[EphemeralToken]
  nonce_ring: Array[UInt64]
  nonce_cap: UInt64
  nonce_cursor: UInt64
  nonce_count: UInt64
end

impl Drop for SecretBroker
  def drop!
    zeroize_all!
  end
end

def clone_u8_array(src: Array[UInt8]) -> Array[UInt8]
  out = Array[UInt8].new
  out.resize!(src.size)
  i = 0_u64
  while i < src.size
    out[i] = src[i]
    i += 1_u64
  end
  out
end

def str_to_u8_array(s: StrView) -> Array[UInt8]
  out = Array[UInt8].new
  i = 0
  while i < s.size
    out.push!(s[i])
    i += 1
  end
  out
end

impl SecretBroker
  pub def create(session_epoch: UInt64 = 1_u64, nonce_window: UInt64 = SECRET_NONCE_WINDOW) -> Result[SecretBroker, String]
    return Err("session_epoch must be >= 1") if session_epoch == 0_u64
    cap = if nonce_window < 1_u64 then 1_u64 elsif nonce_window > 4096_u64 then 4096_u64 else nonce_window end
    ring = Array[UInt64].new
    ring.resize!(cap)
    Ok(SecretBroker.new(
      session_epoch: session_epoch,
      sealed: false,
      next_token_id: 1_u64,
      keys: Array[HostSecretKey].new,
      tokens: Array[EphemeralToken].new,
      nonce_ring: ring,
      nonce_cap: cap,
      nonce_cursor: 0_u64,
      nonce_count: 0_u64
    ))
  end

  pub def sealed? -> Bool = @sealed
  pub def key_count -> UInt64 = @keys.size
  pub def token_count -> UInt64 = @tokens.size
  pub def tracked_nonce_count -> UInt64 = @nonce_count

  pub def register_key!(key_id: StrView, seed: FixedArray[UInt8, 32]) -> Result[FixedArray[UInt8, 32], String]
    return Err("SecretBroker is sealed") if @sealed
    return Err("key_id must not be empty") if key_id.size == 0
    i = 0_u64
    while i < @keys.size
      return Err("duplicate key_id") if @keys[i].key_id == key_id
      i += 1_u64
    end
    k = HostSecretKey.from_seed(key_id, seed)
    pk = k.pub_key
    @keys.push!(take k)
    Ok(pk)
  end

  pub def rotate_key!(key_id: StrView, new_seed: FixedArray[UInt8, 32]) -> Result[FixedArray[UInt8, 32], String]
    return Err("SecretBroker is sealed") if @sealed
    i = 0_u64
    while i < @keys.size
      if @keys[i].key_id == key_id
        @keys[i].zeroize!
        @keys[i].seed = new_seed
        @keys[i].pub_key = crypto.ed25519_public_key(new_seed)
        @keys[i].active = true
        return Ok(@keys[i].pub_key)
      end
      i += 1_u64
    end
    Err("unknown key_id")
  end

  pub def bump_session_epoch!(new_epoch: UInt64) -> Result[Unit, String]
    return Err("new_epoch must strictly increase") if new_epoch <= @session_epoch
    @session_epoch = new_epoch
    @nonce_cursor = 0_u64
    @nonce_count = 0_u64
    Ok(Unit)
  end

  def nonce_seen?(nonce: UInt64) -> Bool
    limit = if @nonce_count < @nonce_cap then @nonce_count else @nonce_cap end
    i = 0_u64
    while i < limit
      return true if @nonce_ring[i] == nonce
      i += 1_u64
    end
    false
  end

  def record_nonce!(nonce: UInt64)
    slot = secret_nonce_slot(@nonce_cursor, @nonce_cap)
    @nonce_ring[slot] = nonce
    @nonce_cursor += 1_u64
    if @nonce_count < @nonce_cap
      @nonce_count += 1_u64
    end
  end

  # Issue an ephemeral, zero-disk OIDC JWT or mTLS client identity token signed by a host key.
  pub def issue_ephemeral_token!(
    key_id: StrView,
    kind: CredentialKind,
    subject: StrView,
    audience: StrView,
    ttl_sec: UInt64,
    now_ns: UInt64,
    granted_caps: UInt64
  ) -> Result[EphemeralToken, String]
    return Err("SecretBroker is sealed") if @sealed
    return Err("capability denied for secret token issuance") unless (granted_caps & SECRET_CAP_TOKEN) == SECRET_CAP_TOKEN
    return Err("TTL out of bounds (1..=3600s)") unless secret_ttl_valid?(ttl_sec, SECRET_MAX_TTL_SEC)
    return Err("subject and audience must be non-empty") if subject.size == 0 || audience.size == 0

    k_idx = @keys.size
    i = 0_u64
    while i < @keys.size
      if @keys[i].key_id == key_id
        k_idx = i
      end
      i += 1_u64
    end
    return Err("unknown signing key_id") if k_idx >= @keys.size
    return Err("signing key is inactive") unless @keys[k_idx].active

    tid = @next_token_id
    @next_token_id += 1_u64
    exp_ns = now_ns + ttl_sec * 1_000_000_000_u64
    kind_tag = match kind
      when CredentialKind::OidcJwt then "oidc"
      when CredentialKind::MtlsClientCert then "mtls"
    end
    claims = "v1|#{kind_tag}|ep=#{@session_epoch}|tid=#{tid}|sub=#{subject}|aud=#{audience}|iat=#{now_ns}|exp=#{exp_ns}"
    claims_b64 = encoding.base64url_encode(claims.as_bytes)
    sig = crypto.ed25519_sign(@keys[k_idx].seed, claims_b64.as_bytes)
    @keys[k_idx].sign_count += 1_u64

    secret_arr = str_to_u8_array(claims_b64)
    stored_arr = clone_u8_array(secret_arr)

    @tokens.push!(EphemeralToken.new(
      token_id: tid,
      kind: kind,
      subject: subject.to_string,
      audience: audience.to_string,
      issued_at_ns: now_ns,
      expires_at_ns: exp_ns,
      session_epoch: @session_epoch,
      revoked: false,
      secret_bytes: stored_arr,
      signature: sig
    ))

    Ok(EphemeralToken.new(
      token_id: tid,
      kind: kind,
      subject: subject.to_string,
      audience: audience.to_string,
      issued_at_ns: now_ns,
      expires_at_ns: exp_ns,
      session_epoch: @session_epoch,
      revoked: false,
      secret_bytes: secret_arr,
      signature: sig
    ))
  end

  pub def verify_token(token: EphemeralToken, key_id: StrView, now_ns: UInt64) -> Result[Bool, String]
    return Err("SecretBroker is sealed") if @sealed
    return Err("token session_epoch mismatch") unless secret_epoch_matches?(token.session_epoch, @session_epoch)

    # Check broker-side revocation ledger
    revoked = token.revoked
    i = 0_u64
    while i < @tokens.size
      if @tokens[i].token_id == token.token_id
        revoked = revoked || @tokens[i].revoked
      end
      i += 1_u64
    end

    if !secret_token_active?(now_ns, token.issued_at_ns, token.expires_at_ns, revoked)
      return Err("token expired or revoked")
    end

    k_idx = @keys.size
    j = 0_u64
    while j < @keys.size
      if @keys[j].key_id == key_id
        k_idx = j
      end
      j += 1_u64
    end
    return Err("unknown verification key_id") if k_idx >= @keys.size

    ok = crypto.ed25519_verify(@keys[k_idx].pub_key, token.secret_bytes.as_bytes, token.signature)
    Ok(ok)
  end

  pub def revoke_token!(token_id: UInt64) -> Bool
    i = 0_u64
    while i < @tokens.size
      if @tokens[i].token_id == token_id
        @tokens[i].zeroize!
        return true
      end
      i += 1_u64
    end
    false
  end

  # Blind-signing RPC handler: signs guest-provided digest/payload with host-anchored Ed25519 key
  # without ever exposing the private seed to the guest.
  pub def blind_sign!(req: BlindSignRequest, granted_caps: UInt64) -> Result[BlindSignResponse, String]
    return Err("blind-sign session_epoch mismatch") unless secret_epoch_matches?(req.session_epoch, @session_epoch)
    return Err("blind-sign replay nonce detected") if nonce_seen?(req.nonce)

    k_idx = @keys.size
    i = 0_u64
    while i < @keys.size
      if @keys[i].key_id == req.key_id
        k_idx = i
      end
      i += 1_u64
    end
    return Err("unknown key_id") if k_idx >= @keys.size

    allowed = secret_blind_sign_allowed?(
      granted_caps,
      SECRET_CAP_SIGN,
      req.payload.size,
      SECRET_MAX_SIGN_PAYLOAD,
      @keys[k_idx].active,
      @sealed
    )
    if !allowed
      return Err("blind-sign rejected: sealed, inactive key, capability denied, or invalid payload length")
    end

    # Domain-separate blind-sign payload with purpose + epoch + nonce so signatures cannot be replayed cross-context
    domain_msg = Array[UInt8].new
    prefix = "hbus-blind-v1|ep=#{@session_epoch}|n=#{req.nonce}|p=#{req.purpose}|"
    pi = 0
    while pi < prefix.size
      domain_msg.push!(prefix[pi])
      pi += 1
    end
    bi = 0_u64
    while bi < req.payload.size
      domain_msg.push!(req.payload[bi])
      bi += 1_u64
    end

    sig = crypto.ed25519_sign(@keys[k_idx].seed, domain_msg.as_bytes)
    @keys[k_idx].sign_count += 1_u64
    record_nonce!(req.nonce)

    Ok(BlindSignResponse.new(
      req_id: req.req_id,
      session_epoch: @session_epoch,
      key_id: req.key_id.clone,
      pub_key: @keys[k_idx].pub_key,
      signature: sig
    ))
  end

  pub def verify_blind_signature(req: BlindSignRequest, resp: BlindSignResponse) -> Bool
    return false if req.session_epoch != resp.session_epoch
    domain_msg = Array[UInt8].new
    prefix = "hbus-blind-v1|ep=#{resp.session_epoch}|n=#{req.nonce}|p=#{req.purpose}|"
    pi = 0
    while pi < prefix.size
      domain_msg.push!(prefix[pi])
      pi += 1
    end
    bi = 0_u64
    while bi < req.payload.size
      domain_msg.push!(req.payload[bi])
      bi += 1_u64
    end
    crypto.ed25519_verify(resp.pub_key, domain_msg.as_bytes, resp.signature)
  end

  # Volatile zeroize of all keys & issued tokens (e.g., on VM teardown or security seal)
  pub def zeroize_all!
    i = 0_u64
    while i < @keys.size
      @keys[i].zeroize!
      i += 1_u64
    end
    j = 0_u64
    while j < @tokens.size
      @tokens[j].zeroize!
      j += 1_u64
    end
    @sealed = true
  end

  pub def all_keys_zeroized? -> Bool
    i = 0_u64
    while i < @keys.size
      return false unless @keys[i].seed_all_zero?
      i += 1_u64
    end
    true
  end
end
