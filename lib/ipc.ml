type command =
  | Get_state
  | Toggle_pause
  | Select_next
  | Select_prev
  | Cycle_encryption
  | Ban_peer of string
  | Load_torrent of string


let encode_command = function
  | Get_state -> "GET_STATE"
  | Toggle_pause -> "PAUSE"
  | Select_next -> "NEXT"
  | Select_prev -> "PREV"
  | Cycle_encryption -> "ENC_CYCLE"
  | Ban_peer rule -> "BAN " ^ rule
  | Load_torrent path -> "LOAD " ^ path

let decode_command line =
  match String.split_on_char ' ' (String.trim line) with
  | [ "GET_STATE" ] -> Ok Get_state
  | [ "PAUSE" ] -> Ok Toggle_pause
  | [ "NEXT" ] -> Ok Select_next
  | [ "PREV" ] -> Ok Select_prev
  | [ "ENC_CYCLE" ] -> Ok Cycle_encryption
  | [ "BAN"; rule ] when String.trim rule <> "" -> Ok (Ban_peer (String.trim rule))
  | "LOAD" :: rest ->
      let p = String.concat " " rest |> String.trim in
      if p = "" then Error "Empty LOAD path" else Ok (Load_torrent p)
  | _ -> Error ("Unknown IPC command: " ^ line)

let encode_policy = function
  | Security.Require_encrypted -> Bencode.Bytes "require"
  | Security.Prefer_encrypted -> Bencode.Bytes "prefer"
  | Security.Allow_plaintext -> Bencode.Bytes "plain"

let encode_piece = function
  | Types.Missing -> Bencode.Int 0L
  | Types.Requested -> Bencode.Int 1L
  | Types.Verified -> Bencode.Int 2L

let encode_snapshot (snap : Types.hud_snapshot) =
  let open Bencode in
  let torrents =
    List.map
      (fun (t : Types.torrent_summary) ->
        Dict
          [
            ("id", Int (Int64.of_int t.id));
            ("name", Bytes t.name);
            ("hash", Bytes t.info_hash_hex);
            ("mb_x10", Int (Int64.of_float (t.total_mb *. 10.0)));
            ("ver", Int (Int64.of_int t.verified_pieces));
            ("tot", Int (Int64.of_int t.total_pieces));
            ("peers", Int (Int64.of_int t.peer_count));
            ("paused", Int (if t.paused then 1L else 0L));
            ("status", Bytes t.status_msg);
          ])
      snap.torrents
  in
  let peers =
    List.map
      (fun (p : Types.peer_info) ->
        Dict
          [
            ("addr", Bytes p.addr);
            ("client", Bytes p.client);
            ("cipher", Bytes p.cipher);
            ("down_x10", Int (Int64.of_float (p.down_kbps *. 10.0)));
            ("up_x10", Int (Int64.of_float (p.up_kbps *. 10.0)));
            ("rtt", Int (Int64.of_int p.rtt_ms));
          ])
      snap.peers
  in
  let pieces = Array.to_list snap.selected_pieces |> List.map encode_piece in
  let logs = List.map (fun l -> Bytes l) snap.logs in
  let sel_id = match snap.selected_id with None -> Int (-1L) | Some id -> Int (Int64.of_int id) in
  encode
    (Dict
       [
         ("enc", encode_policy snap.encryption_policy);
         ("listen_port", Int (Int64.of_int snap.listen_port));
         ("torrents", List torrents);
         ("sel_id", sel_id);
         ("pieces", List pieces);
         ("down_x10", Int (Int64.of_float (snap.down_rate_kbps *. 10.0)));
         ("up_x10", Int (Int64.of_float (snap.up_rate_kbps *. 10.0)));
         ("peers", List peers);
         ("logs", List logs);
       ])

let get_str kvs k =
  match List.assoc_opt k kvs with Some (Bencode.Bytes s) -> Some s | _ -> None

let get_int kvs k =
  match List.assoc_opt k kvs with Some (Bencode.Int i) -> Some (Int64.to_int i) | _ -> None

let decode_policy = function
  | Some "prefer" -> Security.Prefer_encrypted
  | Some "plain" -> Security.Allow_plaintext
  | _ -> Security.Require_encrypted

let decode_piece = function
  | Bencode.Int 2L -> Types.Verified
  | Bencode.Int 1L -> Types.Requested
  | _ -> Types.Missing

let decode_torrent_item = function
  | Bencode.Dict kvs -> (
      match (get_int kvs "id", get_str kvs "name", get_str kvs "hash", get_int kvs "mb_x10", get_int kvs "ver", get_int kvs "tot", get_int kvs "peers", get_int kvs "paused", get_str kvs "status") with
      | Some id, Some name, Some info_hash_hex, Some mb10, Some verified_pieces, Some total_pieces, Some peer_count, Some paused_i, Some status_msg ->
          Some { Types.id; name; info_hash_hex; total_mb = float_of_int mb10 /. 10.0; verified_pieces; total_pieces; peer_count; paused = paused_i <> 0; status_msg }
      | _ -> None)
  | _ -> None

let decode_peer_item = function
  | Bencode.Dict kvs -> (
      match (get_str kvs "addr", get_str kvs "client", get_str kvs "cipher", get_int kvs "down_x10", get_int kvs "up_x10", get_int kvs "rtt") with
      | Some addr, Some client, Some cipher, Some d10, Some u10, Some rtt_ms ->
          Some { Types.addr; client; cipher; down_kbps = float_of_int d10 /. 10.0; up_kbps = float_of_int u10 /. 10.0; rtt_ms }
      | _ -> None)
  | _ -> None

let decode_snapshot raw =
  match Bencode.parse_bounded ~max_depth:8 ~max_bytes:(2 * 1024 * 1024) raw with
  | Error e -> Error ("IPC bencode error: " ^ e)
  | Ok (Bencode.Dict kvs) ->
      let encryption_policy = decode_policy (get_str kvs "enc") in
      let torrents = match List.assoc_opt "torrents" kvs with Some (Bencode.List xs) -> List.filter_map decode_torrent_item xs | _ -> [] in
      let selected_id = match get_int kvs "sel_id" with Some id when id >= 0 -> Some id | _ -> None in
      let selected_pieces = match List.assoc_opt "pieces" kvs with Some (Bencode.List xs) -> Array.of_list (List.map decode_piece xs) | _ -> [||] in
      let down_rate_kbps = match get_int kvs "down_x10" with Some d -> float_of_int d /. 10.0 | None -> 0.0 in
      let up_rate_kbps = match get_int kvs "up_x10" with Some u -> float_of_int u /. 10.0 | None -> 0.0 in
      let peers = match List.assoc_opt "peers" kvs with Some (Bencode.List xs) -> List.filter_map decode_peer_item xs | _ -> [] in
      let logs = match List.assoc_opt "logs" kvs with Some (Bencode.List xs) -> List.filter_map (function Bencode.Bytes s -> Some s | _ -> None) xs | _ -> [] in
      let listen_port = match List.assoc_opt "listen_port" kvs with Some (Bencode.Int p) -> Int64.to_int p | _ -> 60006 in
      Ok { Types.encryption_policy; listen_port; torrents; selected_id; selected_pieces; down_rate_kbps; up_rate_kbps; peers; logs }
  | Ok _ -> Error "IPC root must be dictionary"

let encode_framed_cmd args =
  let payload = Bencode.encode (Bencode.List (List.map (fun s -> Bencode.Bytes s) args)) in
  Printf.sprintf "B%08d%s" (String.length payload) payload

let decode_framed_cmd payload =
  match Bencode.parse_bounded ~max_depth:4 ~max_bytes:65536 payload with
  | Ok (Bencode.List xs) ->
      let strs = List.filter_map (function Bencode.Bytes s -> Some s | _ -> None) xs in
      if List.length strs = List.length xs && strs <> [] then Ok strs
      else Error "Invalid IPC command args"
  | _ -> Error "Malformed IPC Bencode command"
