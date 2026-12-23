type encryption_policy =
  | Require_encrypted
  | Prefer_encrypted
  | Allow_plaintext

module Blocklist : sig
  type t

  val empty : t
  val size : t -> int
  val add_rule : t -> string -> (t, string) result
  val load_rules : string -> t * int
  val is_blocked_ip : t -> string -> bool
  val is_blocked_endpoint : t -> string -> bool
  val is_private_or_loopback_ip : string -> bool
end

module Crypto : sig
  type role = Initiator | Responder
  type dh_keypair
  type cipher_pair

  val generate_dh_keypair : unit -> dh_keypair
  val public_key_bytes : dh_keypair -> string
  val compute_shared_secret : dh_keypair -> remote_pub_bytes:string -> (string, string) result
  val derive_ciphers : role:role -> shared_secret:string -> info_hash_raw:string -> cipher_pair
  val encrypt : cipher_pair -> string -> string
  val decrypt : cipher_pair -> string -> string
  val peek_decrypt_keystream8 : cipher_pair -> string
  val enforce_policy : policy:encryption_policy -> is_encrypted:bool -> (unit, string) result
end
