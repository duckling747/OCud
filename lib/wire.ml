type msg =
  | KeepAlive
  | Choke
  | Unchoke
  | Interested
  | NotInterested
  | Have of int
  | Bitfield of string
  | Request of { index : int; begin_off : int; length : int }
  | Piece of { index : int; begin_off : int; block : string }
  | Cancel of { index : int; begin_off : int; length : int }
  | Extended of { ext_id : int; payload : string }
  | SuggestPiece of int
  | HaveAll
  | HaveNone
  | RejectRequest of { index : int; begin_off : int; length : int }
  | AllowedFast of int

type channel = {
  send_raw : string -> unit;
  br : Eio.Buf_read.t;
  cipher : Security.Crypto.cipher_pair option;
}

let proto_header = "\x13BitTorrent protocol"

let build_handshake ~info_hash_raw ~peer_id =
  let res = Bytes.make 8 '\x00' in
  Bytes.set res 5 '\x10';
  Bytes.set res 7 '\x04';
  proto_header ^ Bytes.unsafe_to_string res ^ info_hash_raw ^ peer_id

let parse_handshake ~expected_info_hash buf =
  if String.length buf < 68 then Error "Short handshake (< 68 bytes)"
  else if String.sub buf 0 20 <> proto_header then Error "Invalid protocol header"
  else if String.sub buf 28 20 <> expected_info_hash then Error "InfoHash mismatch"
  else Ok (String.sub buf 48 20)

let decode_client_name peer_id =
  if String.length peer_id < 8 then "unknown"
  else if peer_id.[0] = '-' && peer_id.[7] = '-' then
    let code = String.sub peer_id 1 2 in
    let ver = Printf.sprintf "%c.%c.%c" peer_id.[3] peer_id.[4] peer_id.[5] in
    let name =
      match code with
      | "qB" -> "qBittorrent"
      | "TR" -> "Transmission"

      | "lt" | "LT" -> "libtorrent"
      | "DE" -> "Deluge"
      | "UT" -> "uTorrent"
      | "AZ" -> "Vuze"
      | "OC" -> "OCud"
      | "ML" -> "torrent-ml"
      | _ -> code
    in
    if code = "OC" then name else name ^ "/" ^ ver
  else "legacy-peer"

let parse_pex_payload payload =
  match Bencode.parse_bounded ~max_depth:4 ~max_bytes:65536 payload with
  | Ok (Bencode.Dict kvs) ->
      let v4 =
        match List.assoc_opt "added" kvs with
        | Some (Bencode.Bytes b) -> Tracker.parse_compact_v4 b
        | _ -> []
      in
      let v6 =
        match List.assoc_opt "added6" kvs with
        | Some (Bencode.Bytes b) -> Tracker.parse_compact_v6 b
        | _ -> []
      in
      v4 @ v6
  | _ -> []

let encode_bitfield (states : Types.piece_state array) =
  let n = Array.length states in
  let num_bytes = (n + 7) / 8 in
  let buf = Bytes.make num_bytes '\x00' in
  for i = 0 to n - 1 do
    if states.(i) = Types.Verified then
      let b = Char.code (Bytes.get buf (i / 8)) in
      Bytes.set buf (i / 8) (Char.chr (b lor (1 lsl (7 - (i mod 8)))))
  done;
  Bytes.unsafe_to_string buf

let bitfield_has_piece bf idx =
  if idx < 0 then false
  else
    let byte_idx = idx / 8 in
    let bit_idx = 7 - (idx mod 8) in
    if byte_idx >= String.length bf then false
    else ((Char.code bf.[byte_idx] lsr bit_idx) land 1) = 1

let encode_msg = function
  | KeepAlive -> "\x00\x00\x00\x00"
  | Choke -> "\x00\x00\x00\x01\x00"
  | Unchoke -> "\x00\x00\x00\x01\x01"
  | Interested -> "\x00\x00\x00\x01\x02"
  | NotInterested -> "\x00\x00\x00\x01\x03"
  | Have idx ->
      let cs = Cstruct.create 9 in
      Cstruct.BE.set_uint32 cs 0 5l;
      Cstruct.set_uint8 cs 4 4;
      Cstruct.BE.set_uint32 cs 5 (Int32.of_int idx);
      Cstruct.to_string cs
  | Bitfield bf ->
      let len = 1 + String.length bf in
      let cs = Cstruct.create (4 + len) in
      Cstruct.BE.set_uint32 cs 0 (Int32.of_int len);
      Cstruct.set_uint8 cs 4 5;
      Cstruct.blit_from_string bf 0 cs 5 (String.length bf);
      Cstruct.to_string cs
  | Request { index; begin_off; length } ->
      let cs = Cstruct.create 17 in
      Cstruct.BE.set_uint32 cs 0 13l;
      Cstruct.set_uint8 cs 4 6;
      Cstruct.BE.set_uint32 cs 5 (Int32.of_int index);
      Cstruct.BE.set_uint32 cs 9 (Int32.of_int begin_off);
      Cstruct.BE.set_uint32 cs 13 (Int32.of_int length);
      Cstruct.to_string cs
  | Piece { index; begin_off; block } ->
      let len = 9 + String.length block in
      let cs = Cstruct.create (4 + len) in
      Cstruct.BE.set_uint32 cs 0 (Int32.of_int len);
      Cstruct.set_uint8 cs 4 7;
      Cstruct.BE.set_uint32 cs 5 (Int32.of_int index);
      Cstruct.BE.set_uint32 cs 9 (Int32.of_int begin_off);
      Cstruct.blit_from_string block 0 cs 13 (String.length block);
      Cstruct.to_string cs
  | Extended { ext_id; payload } ->
      let len = 2 + String.length payload in
      let cs = Cstruct.create (4 + len) in
      Cstruct.BE.set_uint32 cs 0 (Int32.of_int len);
      Cstruct.set_uint8 cs 4 20;
      Cstruct.set_uint8 cs 5 ext_id;
      Cstruct.blit_from_string payload 0 cs 6 (String.length payload);
      Cstruct.to_string cs
  | SuggestPiece idx ->
      let cs = Cstruct.create 9 in
      Cstruct.BE.set_uint32 cs 0 5l;
      Cstruct.set_uint8 cs 4 13;
      Cstruct.BE.set_uint32 cs 5 (Int32.of_int idx);
      Cstruct.to_string cs
  | HaveAll -> "\x00\x00\x00\x01\x0e"
  | HaveNone -> "\x00\x00\x00\x01\x0f"
  | RejectRequest { index; begin_off; length } ->
      let cs = Cstruct.create 17 in
      Cstruct.BE.set_uint32 cs 0 13l;
      Cstruct.set_uint8 cs 4 16;
      Cstruct.BE.set_uint32 cs 5 (Int32.of_int index);
      Cstruct.BE.set_uint32 cs 9 (Int32.of_int begin_off);
      Cstruct.BE.set_uint32 cs 13 (Int32.of_int length);
      Cstruct.to_string cs
  | AllowedFast idx ->
      let cs = Cstruct.create 9 in
      Cstruct.BE.set_uint32 cs 0 5l;
      Cstruct.set_uint8 cs 4 17;
      Cstruct.BE.set_uint32 cs 5 (Int32.of_int idx);
      Cstruct.to_string cs
  | Cancel { index; begin_off; length } ->
      let cs = Cstruct.create 17 in
      Cstruct.BE.set_uint32 cs 0 13l;
      Cstruct.set_uint8 cs 4 8;
      Cstruct.BE.set_uint32 cs 5 (Int32.of_int index);
      Cstruct.BE.set_uint32 cs 9 (Int32.of_int begin_off);
      Cstruct.BE.set_uint32 cs 13 (Int32.of_int length);
      Cstruct.to_string cs

let get_u32_checked cs off =
  let v = Cstruct.BE.get_uint32 cs off in
  if Int32.compare v 0l < 0 || Int32.compare v 134_217_728l > 0 then None
  else Some (Int32.to_int v)

let decode_msg payload =
  let len = String.length payload in
  if len = 0 then Ok KeepAlive
  else
    let id = Char.code payload.[0] in
    let cs = Cstruct.of_string payload in
    match (id, len) with
    | 0, 1 -> Ok Choke
    | 1, 1 -> Ok Unchoke
    | 2, 1 -> Ok Interested
    | 3, 1 -> Ok NotInterested
    | 4, 5 -> (match get_u32_checked cs 1 with Some i -> Ok (Have i) | None -> Error "Invalid Have index")
    | 5, n when n >= 1 -> Ok (Bitfield (String.sub payload 1 (n - 1)))
    | 6, 13 -> (match (get_u32_checked cs 1, get_u32_checked cs 5, get_u32_checked cs 9) with Some index, Some begin_off, Some length when length > 0 && length <= 131072 -> Ok (Request { index; begin_off; length }) | _ -> Error "Invalid Request bounds")
    | 7, n when n >= 9 -> (match (get_u32_checked cs 1, get_u32_checked cs 5) with Some index, Some begin_off -> Ok (Piece { index; begin_off; block = String.sub payload 9 (n - 9) }) | _ -> Error "Invalid Piece header bounds")
    | 20, n when n >= 2 ->
        Ok (Extended { ext_id = Char.code payload.[1]; payload = String.sub payload 2 (n - 2) })
    | 13, 5 -> (match get_u32_checked cs 1 with Some i -> Ok (SuggestPiece i) | None -> Error "Invalid SuggestPiece index")
    | 14, 1 -> Ok HaveAll
    | 15, 1 -> Ok HaveNone
    | 16, 13 ->
        (match (get_u32_checked cs 1, get_u32_checked cs 5, get_u32_checked cs 9) with
        | Some index, Some begin_off, Some length -> Ok (RejectRequest { index; begin_off; length })
        | _ -> Error "Invalid RejectRequest bounds")

    | 17, 5 -> (match get_u32_checked cs 1 with Some i -> Ok (AllowedFast i) | None -> Error "Invalid AllowedFast index")
    | 8, 13 ->
        (match (get_u32_checked cs 1, get_u32_checked cs 5, get_u32_checked cs 9) with
        | Some index, Some begin_off, Some length when length > 0 && length <= 131072 ->
            Ok (Cancel { index; begin_off; length })
        | _ -> Error "Invalid Cancel bounds")
    | _ -> Error (Printf.sprintf "Unknown/malformed wire msg id=%d len=%d" id len)

let sha1_raw s = Digestif.SHA1.(digest_string s |> to_raw_string)

let xor20 a b =
  String.init 20 (fun i -> Char.chr (Char.code a.[i] lxor Char.code b.[i]))

let send_msg ch msg =
  let raw = encode_msg msg in
  let wire_bytes =
    match ch.cipher with
    | None -> raw
    | Some cp -> Security.Crypto.encrypt cp raw
  in
  ch.send_raw wire_bytes

let recv_bytes ch n =
  let raw = Eio.Buf_read.take n ch.br in
  match ch.cipher with
  | None -> raw
  | Some cp -> Security.Crypto.decrypt cp raw

let read_msg ch =
  let hdr = recv_bytes ch 4 in
  let len = Int32.to_int (Cstruct.BE.get_uint32 (Cstruct.of_string hdr) 0) in
  if len < 0 || len > 131072 then Error (Printf.sprintf "Frame length out of security bounds: %d" len)
  else if len = 0 then Ok KeepAlive
  else decode_msg (recv_bytes ch len)

let try_mse_handshake ?(rc4_only = false) ~info_hash_raw ~peer_id ~send_raw br =
  try
    let kp = Security.Crypto.generate_dh_keypair () in
    send_raw (Security.Crypto.public_key_bytes kp);
    Eio.Buf_read.ensure br 20;
    let head20 = Cstruct.to_string (Cstruct.sub (Eio.Buf_read.peek br) 0 20) in
    if String.equal head20 proto_header then
      Error "Peer is plaintext-only (rejected under Require_encrypted)"
    else
    let remote_pub = Eio.Buf_read.take 96 br in
    match Security.Crypto.compute_shared_secret kp ~remote_pub_bytes:remote_pub with
    | Error e -> Error e
    | Ok s -> (
        let req1 = sha1_raw ("req1" ^ s) in
        let req2_xor_3 = xor20 (sha1_raw ("req2" ^ info_hash_raw)) (sha1_raw ("req3" ^ s)) in
        let cp = Security.Crypto.derive_ciphers ~role:Initiator ~shared_secret:s ~info_hash_raw in
        (* Universal libtorrent & Transmission MSE Step 3: crypto_provide=3, len(padC)=0, len(IA)=68 + ENCRYPT(IA) *)
        let our_hs = build_handshake ~info_hash_raw ~peer_id in
        let enc_hdr = Cstruct.create 16 in
        Cstruct.BE.set_uint64 enc_hdr 0 0L;
        Cstruct.BE.set_uint32 enc_hdr 8 3l;
        Cstruct.BE.set_uint16 enc_hdr 12 0;
        Cstruct.BE.set_uint16 enc_hdr 14 (String.length our_hs);
        let enc_payload = Security.Crypto.encrypt cp (Cstruct.to_string enc_hdr ^ our_hs) in
        send_raw (req1 ^ req2_xor_3 ^ enc_payload);
        (* Synchronize on ENCRYPT(VC) across unencrypted PadB bytes without advancing dec_state *)
        let expected_vc = Security.Crypto.peek_decrypt_keystream8 cp in
        let rec sync_vc attempts =
          if attempts > 512 then Error "MSE VC sync failed (peer likely plaintext-only)"
          else begin
            Eio.Buf_read.ensure br 8;
            let peek8 = Cstruct.to_string (Cstruct.sub (Eio.Buf_read.peek br) 0 8) in
            if Eqaf.equal peek8 expected_vc then begin
              ignore (Security.Crypto.decrypt cp (Eio.Buf_read.take 8 br));
              Ok ()
            end else begin
              ignore (Eio.Buf_read.take 1 br);
              sync_vc (attempts + 1)
            end
          end
        in
        match sync_vc 0 with
        | Error e -> Error e
        | Ok () -> (
            let sel_hdr = Security.Crypto.decrypt cp (Eio.Buf_read.take 6 br) in
            let cs = Cstruct.of_string sel_hdr in
            let crypto_select = Cstruct.BE.get_uint32 cs 0 in
            let pad_d_len = Cstruct.BE.get_uint16 cs 4 in
            if pad_d_len > 512 then Error "MSE PadD exceeds 512-byte spec limit"
            else begin
            if pad_d_len > 0 then ignore (Security.Crypto.decrypt cp (Eio.Buf_read.take pad_d_len br));
            let use_rc4 = Int32.logand crypto_select 2l <> 0l in
            if Int32.logand crypto_select 3l = 0l then Error "Peer selected unsupported MSE crypto mode"
            else if rc4_only && not use_rc4 then Error "Peer selected header-only MSE; rejected under Require_encrypted"
            else
              let raw_rx = Eio.Buf_read.take 68 br in
              let rx_hs = if use_rc4 then Security.Crypto.decrypt cp raw_rx else raw_rx in
              match parse_handshake ~expected_info_hash:info_hash_raw rx_hs with
              | Error e -> Error e
              | Ok remote_id ->
                  if use_rc4 then
                    Ok ({ send_raw; br; cipher = Some cp }, remote_id, "MSE-RC4")
                  else
                    Ok ({ send_raw; br; cipher = None }, remote_id, "MSE-HDR")
            end))
  with exn -> Error ("MSE handshake err: " ^ Printexc.to_string exn)

let try_plaintext_handshake ~info_hash_raw ~peer_id ~send_raw br =
  try
    send_raw (build_handshake ~info_hash_raw ~peer_id);
    let rx_hs = Eio.Buf_read.take 68 br in
    match parse_handshake ~expected_info_hash:info_hash_raw rx_hs with
    | Error e -> Error e
    | Ok remote_id -> Ok ({ send_raw; br; cipher = None }, remote_id, "TCP/BEP3")
  with exn -> Error ("Plaintext handshake err: " ^ Printexc.to_string exn)

let negotiate_outbound ~policy ~info_hash_raw ~peer_id flow =
  let send_raw s = Eio.Flow.copy_string s flow in
  let br = Eio.Buf_read.of_flow ~max_size:(256 * 1024) flow in
  match policy with
  | Security.Allow_plaintext -> try_plaintext_handshake ~info_hash_raw ~peer_id ~send_raw br
  | Security.Require_encrypted -> try_mse_handshake ~rc4_only:true ~info_hash_raw ~peer_id ~send_raw br
  | Security.Prefer_encrypted -> (
      match try_mse_handshake ~info_hash_raw ~peer_id ~send_raw br with
      | Ok _ as ok -> ok
      | Error _ -> Error "Peer rejected MSE; reconnect needed for plaintext fallback")

let xor20 a b =
  String.init 20 (fun i -> Char.chr (Char.code a.[i] lxor Char.code b.[i]))

let accept_mse_inbound_multi ?(rc4_only = false) ~info_hashes ~peer_id ~send_raw br =
  try
    let kp = Security.Crypto.generate_dh_keypair () in
    let remote_pub = Eio.Buf_read.take 96 br in
    send_raw (Security.Crypto.public_key_bytes kp);
    match Security.Crypto.compute_shared_secret kp ~remote_pub_bytes:remote_pub with
    | Error e -> Error e
    | Ok s -> (
        let expected_req1 = sha1_raw ("req1" ^ s) in
        let rec sync_req1 attempts =
          if attempts > 512 then Error "MSE req1 hash mismatch"
          else begin
            Eio.Buf_read.ensure br 20;
            let peek20 = Cstruct.to_string (Cstruct.sub (Eio.Buf_read.peek br) 0 20) in
            if Eqaf.equal peek20 expected_req1 then begin
              ignore (Eio.Buf_read.take 20 br);
              Ok ()
            end else begin
              ignore (Eio.Buf_read.take 1 br);
              sync_req1 (attempts + 1)
            end
          end
        in
        match sync_req1 0 with
        | Error e -> Error e
        | Ok () ->
          let rx_req2_xor_3 = Eio.Buf_read.take 20 br in
          let req3 = sha1_raw ("req3" ^ s) in
          let matched_ih =
            List.find_opt
              (fun ih ->
                let expected_xor = xor20 (sha1_raw ("req2" ^ ih)) req3 in
                Eqaf.equal rx_req2_xor_3 expected_xor)
              info_hashes
          in
          match matched_ih with
          | None -> Error "InfoHash mismatch"
          | Some info_hash_raw ->
          let cp = Security.Crypto.derive_ciphers ~role:Responder ~shared_secret:s ~info_hash_raw in
          let enc_hdr = Security.Crypto.decrypt cp (Eio.Buf_read.take 16 br) in
          if not (Eqaf.equal (String.sub enc_hdr 0 8) "\x00\x00\x00\x00\x00\x00\x00\x00") then
            Error "MSE VC verification constant mismatch"
          else
          let cs = Cstruct.of_string enc_hdr in
          let crypto_provide = Cstruct.BE.get_uint32 cs 8 in
          let pad_c_len = Cstruct.BE.get_uint16 cs 12 in
          let ia_len = Cstruct.BE.get_uint16 cs 14 in
          if pad_c_len > 512 || ia_len > 68 then Error "MSE PadC (>512) or IA (>68) exceeds bounds"
          else begin
          if pad_c_len > 0 then ignore (Security.Crypto.decrypt cp (Eio.Buf_read.take pad_c_len br));
          let ia = if ia_len > 0 then Security.Crypto.decrypt cp (Eio.Buf_read.take ia_len br) else "" in
          let use_rc4 = Int32.logand crypto_provide 2l <> 0l in
          if Int32.logand crypto_provide 3l = 0l then Error "Peer offered unsupported crypto_provide"
          else if rc4_only && not use_rc4 then Error "Peer offered header-only MSE; rejected under Require_encrypted"
          else
            let chosen = if use_rc4 then 2l else 1l in
            let sel_hdr = Cstruct.create 14 in
            Cstruct.BE.set_uint64 sel_hdr 0 0L;
            Cstruct.BE.set_uint32 sel_hdr 8 chosen;
            Cstruct.BE.set_uint16 sel_hdr 12 0;
            send_raw (Security.Crypto.encrypt cp (Cstruct.to_string sel_hdr));
            let client_hs =
              if String.length ia >= 68 then String.sub ia 0 68
              else
                let rem = 68 - String.length ia in
                let raw_hs = Eio.Buf_read.take rem br in
                let dec_rem = if use_rc4 then Security.Crypto.decrypt cp raw_hs else raw_hs in
                ia ^ dec_rem
            in
            let reply_hs = build_handshake ~info_hash_raw ~peer_id in
            send_raw (if use_rc4 then Security.Crypto.encrypt cp reply_hs else reply_hs);
            (match parse_handshake ~expected_info_hash:info_hash_raw client_hs with
            | Error e -> Error e
            | Ok remote_id ->
                if use_rc4 then
                  Ok (info_hash_raw, { send_raw; br; cipher = Some cp }, remote_id, "MSE-RC4")
                else
                  Ok (info_hash_raw, { send_raw; br; cipher = None }, remote_id, "MSE-HDR"))
          end)
  with exn -> Error ("Inbound MSE err: " ^ Printexc.to_string exn)

let accept_mse_inbound ?(rc4_only = false) ~info_hash_raw ~peer_id ~send_raw br =
  match accept_mse_inbound_multi ~rc4_only ~info_hashes:[ info_hash_raw ] ~peer_id ~send_raw br with
  | Ok (_ih, ch, remote_id, cipher) -> Ok (ch, remote_id, cipher)
  | Error e -> Error e

let accept_inbound_on_br ~policy ~info_hash_raw ~peer_id ~send_raw br =
  Eio.Buf_read.ensure br 20;
  let first = Eio.Buf_read.peek br in
  let looks_plaintext =
    Cstruct.length first >= 20
    && String.equal (Cstruct.to_string (Cstruct.sub first 0 20)) proto_header
  in
  if looks_plaintext then
    match policy with
    | Security.Require_encrypted -> Error "Rejected plaintext inbound peer under Require_encrypted"

    | Security.Prefer_encrypted | Security.Allow_plaintext ->
        let rx_hs = Eio.Buf_read.take 68 br in
        (match parse_handshake ~expected_info_hash:info_hash_raw rx_hs with
        | Error e -> Error e
        | Ok remote_id ->
            send_raw (build_handshake ~info_hash_raw ~peer_id);
            Ok ({ send_raw; br; cipher = None }, remote_id, "TCP/BEP3"))
  else accept_mse_inbound ~rc4_only:(policy = Security.Require_encrypted) ~info_hash_raw ~peer_id ~send_raw br

let accept_inbound_multi ~policy ~info_hashes ~peer_id flow =
  let send_raw s = Eio.Flow.copy_string s flow in
  let br = Eio.Buf_read.of_flow ~max_size:(256 * 1024) flow in
  Eio.Buf_read.ensure br 20;
  let first = Eio.Buf_read.peek br in
  let looks_plaintext =
    Cstruct.length first >= 20
    && String.equal (Cstruct.to_string (Cstruct.sub first 0 20)) proto_header
  in
  if looks_plaintext then
    match policy with
    | Security.Require_encrypted -> Error "Rejected plaintext inbound peer under Require_encrypted"

    | Security.Prefer_encrypted | Security.Allow_plaintext ->
        let rx_hs = Eio.Buf_read.take 68 br in
        let rec try_plain = function
          | [] -> Error "InfoHash mismatch"
          | ih :: rest -> (
              match parse_handshake ~expected_info_hash:ih rx_hs with
              | Ok remote_id ->
                  send_raw (build_handshake ~info_hash_raw:ih ~peer_id);
                  Ok (ih, { send_raw; br; cipher = None }, remote_id, "TCP/BEP3")
              | Error _ -> try_plain rest)
        in
        try_plain info_hashes
  else accept_mse_inbound_multi ~rc4_only:(policy = Security.Require_encrypted) ~info_hashes ~peer_id ~send_raw br

let accept_inbound ~policy ~info_hash_raw ~peer_id flow =
  let send_raw s = Eio.Flow.copy_string s flow in
  let br = Eio.Buf_read.of_flow ~max_size:(256 * 1024) flow in
  accept_inbound_on_br ~policy ~info_hash_raw ~peer_id ~send_raw br
