let encode_piece_states (states : Types.piece_state array) =
  let open Bencode in
  let bits =
    String.init (Array.length states) (fun i ->
        match states.(i) with Types.Verified -> '1' | _ -> '0')
  in
  encode (Dict [ ("version", Int 1L); ("verified_bits", Bytes bits) ])

let decode_piece_states ~expected_len raw =
  let out = Array.make expected_len Types.Missing in
  match Bencode.parse_bounded ~max_depth:4 ~max_bytes:(2 * 1024 * 1024) raw with
  | Ok (Bencode.Dict kvs) -> (
      match List.assoc_opt "verified_bits" kvs with
      | Some (Bencode.Bytes bits) ->
          let n = min expected_len (String.length bits) in
          for i = 0 to n - 1 do
            if bits.[i] = '1' then out.(i) <- Types.Verified
          done;
          out
      | _ -> out)
  | _ -> out

let resume_filename info_hash_hex =
  Filename.basename info_hash_hex ^ ".resume"

let save_swarm_resume ~download_dir ~info_hash_hex ~piece_states =
  try
    let payload = encode_piece_states piece_states in
    let path = Eio.Path.(download_dir / resume_filename info_hash_hex) in
    Eio.Path.save ~create:(`Or_truncate 0o644) path payload
  with _ -> ()

let load_swarm_resume ~download_dir ~info_hash_hex ~expected_len =
  try
    let path = Eio.Path.(download_dir / resume_filename info_hash_hex) in
    let raw = Eio.Path.load path in
    Some (decode_piece_states ~expected_len raw)
  with _ -> None

let save_security_state ~download_dir ~policy ~rules ?(listen_port = 60006) () =
  try
    let open Bencode in
    let pol_str =
      match policy with
      | Security.Require_encrypted -> "require"
      | Security.Prefer_encrypted -> "prefer"
      | Security.Allow_plaintext -> "plain"
    in
    let payload = encode (Dict [ ("policy", Bytes pol_str); ("rules", List (List.map (fun r -> Bytes r) rules)); ("listen_port", Int (Int64.of_int listen_port)) ]) in
    Eio.Path.save ~create:(`Or_truncate 0o644) Eio.Path.(download_dir / "security.resume") payload
  with _ -> ()

let load_security_state ~download_dir =
  try
    let raw = Eio.Path.load Eio.Path.(download_dir / "security.resume") in
    match Bencode.parse_bounded ~max_depth:4 ~max_bytes:1048576 raw with
    | Ok (Bencode.Dict kvs) ->
        let policy =
          match List.assoc_opt "policy" kvs with
          | Some (Bencode.Bytes "prefer") -> Security.Prefer_encrypted
          | Some (Bencode.Bytes "plain") -> Security.Allow_plaintext
          | _ -> Security.Require_encrypted
        in
        let rules =
          match List.assoc_opt "rules" kvs with

          | Some (Bencode.List xs) -> List.filter_map (function Bencode.Bytes r -> Some r | _ -> None) xs
          | _ -> []
        in
        let port = match List.assoc_opt "listen_port" kvs with Some (Bencode.Int p) when p >= 1024L && p <= 65535L -> Int64.to_int p | _ -> 60006 in
        Some (policy, rules, port)
    | _ -> None
  with _ -> None

let save_session_torrents ~download_dir ~torrent_paths =
  try
    let open Bencode in
    let unique = List.fold_left (fun acc p -> if List.mem p acc then acc else acc @ [ p ]) [] torrent_paths in
    let payload = encode (Dict [ ("torrents", List (List.map (fun p -> Bytes p) unique)) ]) in
    Eio.Path.save ~create:(`Or_truncate 0o644) Eio.Path.(download_dir / "session.resume") payload
  with _ -> ()

let load_session_torrents ~download_dir =
  try
    let raw = Eio.Path.load Eio.Path.(download_dir / "session.resume") in
    match Bencode.parse_bounded ~max_depth:4 ~max_bytes:1048576 raw with
    | Ok (Bencode.Dict kvs) -> (
        match List.assoc_opt "torrents" kvs with

        | Some (Bencode.List xs) -> List.filter_map (function Bencode.Bytes p -> Some p | _ -> None) xs
        | _ -> [])
    | _ -> []
  with _ -> []
