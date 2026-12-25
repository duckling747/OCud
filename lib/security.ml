type encryption_policy =
  | Require_encrypted
  | Prefer_encrypted
  | Allow_plaintext

module Blocklist = struct
  (* 16-byte big-endian unsigned 128-bit integer representation *)
  type u128 = string

  type interval = {
    lo : u128;
    hi : u128;
  }

  type t = interval array

  let empty = [||]
  let size t = Array.length t

  let u128_of_v6 v6 = Ipaddr.V6.to_octets v6

  let u128_of_ip (ip : Ipaddr.t) : u128 =
    match ip with
    | Ipaddr.V4 v4 -> u128_of_v6 (Ipaddr.v6_of_v4 v4)
    | Ipaddr.V6 v6 -> u128_of_v6 v6

  let cmp128 (a : u128) (b : u128) = String.compare a b
  let max128 a b = if cmp128 a b >= 0 then a else b

  let add_one (a : u128) : u128 =
    let buf = Bytes.of_string a in
    let rec carry i =
      if i >= 0 then
        let v = Char.code (Bytes.get buf i) + 1 in
        if v <= 255 then Bytes.set buf i (Char.chr v)
        else (
          Bytes.set buf i '\x00';
          carry (i - 1))
    in
    carry 15;
    Bytes.unsafe_to_string buf

  let is_max128 a = String.for_all (fun c -> c = '\xff') a

  let merge_intervals (items : interval list) : t =
    let sorted = List.sort (fun a b -> cmp128 a.lo b.lo) items in
    let rec loop acc = function
      | [] -> Array.of_list (List.rev acc)
      | cur :: rest -> (
          match acc with
          | prev :: tail when (not (is_max128 prev.hi)) && cmp128 cur.lo (add_one prev.hi) <= 0 ->
              loop ({ lo = prev.lo; hi = max128 prev.hi cur.hi } :: tail) rest
          | prev :: tail when is_max128 prev.hi ->
              loop (prev :: tail) rest
          | _ -> loop (cur :: acc) rest)
    in
    loop [] sorted

  let parse_cidr_or_ip s =
    let s = String.trim s in
    match Ipaddr.V4.Prefix.of_string s with
    | Ok pfx4 ->
        let net = Ipaddr.V4 (Ipaddr.V4.Prefix.network pfx4) in
        let bcast = Ipaddr.V4 (Ipaddr.V4.Prefix.broadcast pfx4) in
        Ok { lo = u128_of_ip net; hi = u128_of_ip bcast }
    | Error _ -> (
        match Ipaddr.Prefix.of_string s with
        | Ok pfx ->
            let net = Ipaddr.Prefix.network pfx in
            let bcast = Ipaddr.Prefix.last pfx in
            Ok { lo = u128_of_ip net; hi = u128_of_ip bcast }
    | Error _ -> (
        match Ipaddr.of_string s with
        | Ok ip ->
            let u = u128_of_ip ip in
            Ok { lo = u; hi = u }
        | Error (`Msg m) -> Error m))

  let parse_rule line =
    let trimmed = String.trim line in
    if trimmed = "" || String.starts_with ~prefix:"#" trimmed || String.starts_with ~prefix:"//" trimmed then
      Error "comment/empty"
    else
      (* Support PeerGuardian .p2p format: Description:start_ip-end_ip *)
      let range_part =
        match String.rindex_opt trimmed ':' with
        | Some idx when not (String.contains trimmed '/') ->
            let after = String.sub trimmed (idx + 1) (String.length trimmed - idx - 1) in
            if String.contains after '-' then after else trimmed
        | _ -> trimmed
      in
      match String.split_on_char '-' range_part with
      | [ a; b ] -> (
          match (Ipaddr.of_string (String.trim a), Ipaddr.of_string (String.trim b)) with
          | Ok ip1, Ok ip2 ->
              let u1 = u128_of_ip ip1 and u2 = u128_of_ip ip2 in
              if cmp128 u1 u2 > 0 then Error ("Inverted IP range: " ^ trimmed)
              else Ok { lo = u1; hi = u2 }
          | _ -> Error ("Invalid IP range: " ^ trimmed))
      | _ -> parse_cidr_or_ip trimmed

  let add_rule t line =
    match parse_rule line with
    | Error e -> Error e
    | Ok iv -> Ok (merge_intervals (iv :: Array.to_list t))

  let load_rules content =
    let lines = String.split_on_char '\n' content in
    let valid = List.filter_map (fun l -> match parse_rule l with Ok iv -> Some iv | Error _ -> None) lines in
    (merge_intervals valid, List.length valid)

  let is_blocked_ip t ip_str =
    let clean =
      let s = String.trim ip_str in
      let unbracket =
        if String.length s >= 2 && s.[0] = '[' && s.[String.length s - 1] = ']' then
          String.sub s 1 (String.length s - 2)
        else s
      in
      match String.index_opt unbracket '%' with
      | Some z -> String.sub unbracket 0 z
      | None -> unbracket
    in
    match Ipaddr.of_string clean with
    | Error _ -> false
    | Ok ip ->
        let target = u128_of_ip ip in
        let rec bsearch lo hi =
          if lo > hi then false
          else
            let mid = lo + ((hi - lo) / 2) in
            let iv = t.(mid) in
            if cmp128 target iv.lo < 0 then bsearch lo (mid - 1)
            else if cmp128 target iv.hi > 0 then bsearch (mid + 1) hi
            else true
        in
        bsearch 0 (Array.length t - 1)

  let private_ranges =
    let bl, _ =
      load_rules
        (String.concat "\n"
           [
             "127.0.0.0/8";
             "10.0.0.0/8";
             "172.16.0.0/12";
             "192.168.0.0/16";
             "169.254.0.0/16";
             "100.64.0.0/10";
             "192.0.0.0/24";
             "198.18.0.0/15";
             "224.0.0.0/4";
             "240.0.0.0/4";
             "0.0.0.0/8";
             "::1/128";
             "::/128";
             "fc00::/7";
             "fe80::/10";
             "ff00::/8";
             "::/96";
             "64:ff9b::/96";
             "2002::/16";
           ])
    in
    bl

  let is_private_or_loopback_ip ip_str = is_blocked_ip private_ranges ip_str

  let is_blocked_endpoint t endpoint =
    let s = String.trim endpoint in
    if String.length s > 0 && s.[0] = '[' then
      match String.index_opt s ']' with
      | Some idx -> is_blocked_ip t (String.sub s 1 (idx - 1))
      | None -> false
    else
      let no_zone = match String.index_opt s '%' with Some z -> String.sub s 0 z | None -> s in
      match Ipaddr.of_string no_zone with
      | Ok _ -> is_blocked_ip t no_zone
      | Error _ -> (
          match String.rindex_opt s ':' with
          | None -> is_blocked_ip t s
          | Some idx -> is_blocked_ip t (String.sub s 0 idx))
end

module Big768 = struct
  (* Little-endian 16-bit limbs (48 limbs = 768 bits, up to 96 limbs for intermediate products) *)
  let limbs = 48

  let of_be_bytes s =
    let a = Array.make limbs 0 in
    let len = String.length s in
    for i = 0 to limbs - 1 do
      let hi_idx = len - 2 - (i * 2) in
      let lo_idx = len - 1 - (i * 2) in
      let hi = if hi_idx >= 0 then Char.code s.[hi_idx] else 0 in
      let lo = if lo_idx >= 0 then Char.code s.[lo_idx] else 0 in
      a.(i) <- (hi lsl 8) lor lo
    done;
    a

  let of_hex hex =
    let bytes = Bytes.create 96 in
    for i = 0 to 95 do
      let byte_s = "0x" ^ String.sub hex (i * 2) 2 in
      Bytes.set bytes i (Char.chr (int_of_string byte_s))
    done;
    of_be_bytes (Bytes.unsafe_to_string bytes)

  let to_be_bytes a =
    let out = Bytes.create 96 in
    for i = 0 to limbs - 1 do
      let v = a.(i) in
      Bytes.set out (94 - (i * 2)) (Char.chr ((v lsr 8) land 0xff));
      Bytes.set out (95 - (i * 2)) (Char.chr (v land 0xff))
    done;
    Bytes.unsafe_to_string out

  let cmp a b =
    let rec loop i =
      if i < 0 then 0
      else if a.(i) <> b.(i) then compare a.(i) b.(i)
      else loop (i - 1)
    in
    loop (max (Array.length a) (Array.length b) - 1)

  let sub_inplace a b =
    let borrow = ref 0 in
    for i = 0 to Array.length a - 1 do
      let bi = if i < Array.length b then b.(i) else 0 in
      let diff = a.(i) - bi - !borrow in
      if diff < 0 then (
        a.(i) <- diff + 65536;
        borrow := 1)
      else (
        a.(i) <- diff;
        borrow := 0)
    done

  let shl1_mod a m =
    let carry = ref 0 in
    for i = 0 to limbs - 1 do
      let v = (a.(i) lsl 1) lor !carry in
      a.(i) <- v land 0xffff;
      carry := v lsr 16
    done;
    if !carry > 0 || cmp a m >= 0 then sub_inplace a m

  let mul_mod a b m =
    let acc = Array.make limbs 0 in
    for i = limbs - 1 downto 0 do
      for bit = 15 downto 0 do
        shl1_mod acc m;
        if ((b.(i) lsr bit) land 1) = 1 then begin
          let carry = ref 0 in
          for j = 0 to limbs - 1 do
            let v = acc.(j) + a.(j) + !carry in
            acc.(j) <- v land 0xffff;
            carry := v lsr 16
          done;
          if !carry > 0 || cmp acc m >= 0 then sub_inplace acc m
        end
      done
    done;
    acc

  let pow_mod base exp m =
    let res = Array.make limbs 0 in
    res.(0) <- 1;
    let cur = Array.copy base in
    let r = ref res and b = ref cur in
    for i = 0 to limbs - 1 do
      let limb = exp.(i) in
      for bit = 0 to 15 do
        if ((limb lsr bit) land 1) = 1 then r := mul_mod !r !b m;
        b := mul_mod !b !b m
      done
    done;
    !r
end

module Rc4 = struct
  type state = { mutable key : Mirage_crypto.ARC4.key }

  let of_secret secret = { key = Mirage_crypto.ARC4.of_secret secret }

  let stream st data =
    let res = Mirage_crypto.ARC4.encrypt ~key:st.key data in
    st.key <- res.Mirage_crypto.ARC4.key;
    res.Mirage_crypto.ARC4.message
end

module Crypto = struct
  type role = Initiator | Responder

  type dh_keypair = {
    priv : int array;
    pub_bytes : string;
  }

  type cipher_pair = {
    enc_state : Rc4.state;
    dec_state : Rc4.state;
  }

  let pe_prime_hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    ^ "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    ^ "4FE1356D6D51C245E485B576625E7EC6F44C42E9A63A3620FFFFFFFFFFFFFFFF"

  let pe_prime = Big768.of_hex pe_prime_hex

  let pe_gen =
    let g = Array.make Big768.limbs 0 in
    g.(0) <- 2;
    g

  let pe_one =
    let o = Array.make Big768.limbs 0 in
    o.(0) <- 1;
    o

  let pe_prime_minus_one =
    let pm1 = Array.copy pe_prime in
    Big768.sub_inplace pm1 pe_one;
    pm1

  let random_bytes n = Mirage_crypto_rng.generate n

  let generate_dh_keypair () =
    let rnd_bytes = random_bytes 20 in
    let priv = Big768.of_be_bytes rnd_bytes in
    let pub = Big768.pow_mod pe_gen priv pe_prime in
    { priv; pub_bytes = Big768.to_be_bytes pub }

  let public_key_bytes kp = kp.pub_bytes

  let compute_shared_secret kp ~remote_pub_bytes =
    if String.length remote_pub_bytes <> 96 then
      Error "Invalid DH public key length (expected 96 bytes)"
    else
      let y = Big768.of_be_bytes remote_pub_bytes in
      if Big768.cmp y pe_one <= 0 || Big768.cmp y pe_prime_minus_one >= 0 || Big768.cmp y pe_prime >= 0 then
        Error "Unsafe DH public key value"
      else
        let s = Big768.pow_mod y kp.priv pe_prime in
        Ok (Big768.to_be_bytes s)

  let sha1_raw s = Digestif.SHA1.(digest_string s |> to_raw_string)

  let init_arc4_drop1024 key_bytes =
    let st = Rc4.of_secret key_bytes in
    let _discard = Rc4.stream st (String.make 1024 '\x00') in
    st

  let derive_ciphers ~role ~shared_secret ~info_hash_raw =
    let key_a = sha1_raw ("keyA" ^ shared_secret ^ info_hash_raw) in
    let key_b = sha1_raw ("keyB" ^ shared_secret ^ info_hash_raw) in
    let enc_key, dec_key =
      match role with
      | Initiator -> (key_a, key_b)
      | Responder -> (key_b, key_a)
    in
    {
      enc_state = init_arc4_drop1024 enc_key;
      dec_state = init_arc4_drop1024 dec_key;
    }

  let encrypt cp plaintext = Rc4.stream cp.enc_state plaintext
  let decrypt cp ciphertext = Rc4.stream cp.dec_state ciphertext
  let peek_decrypt_keystream8 cp =
    let res = Mirage_crypto.ARC4.encrypt ~key:cp.dec_state.Rc4.key (String.make 8 '\x00') in
    res.Mirage_crypto.ARC4.message

  let enforce_policy ~policy ~is_encrypted =
    match (policy, is_encrypted) with
    | Require_encrypted, false ->
        Error "Security policy violation: plaintext peer rejected under Require_encrypted"
    | _ -> Ok ()
end
