type file_entry = {
  rel_path : string;
  length : int64;
  offset : int64;
}

type t = {
  name : string;
  info_hash_raw : string;
  info_hash_hex : string;
  piece_length : int;
  piece_hashes : string array;
  total_length : int64;
  files : file_entry list;
  trackers : string list;
  webseeds : string list;
}

let find_key k = function Bencode.Dict kvs -> List.assoc_opt k kvs | _ -> None

let is_win_reserved s =
  let base = match String.index_opt s '.' with Some i -> String.sub s 0 i | None -> s in
  match String.uppercase_ascii base with

  | "CON" | "PRN" | "AUX" | "NUL"
  | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
  | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9" -> true
  | _ -> false

let validate_segment s =
  let trimmed = String.trim s in
  if trimmed = "" || trimmed = "." || trimmed = ".." then Error "Unsafe path segment (. or ..)"
  else if String.exists (fun c -> c = '\x00' || c = '/' || c = '\\' || Char.code c < 32) trimmed then
    Error "Invalid control or separator character in path"
  else if is_win_reserved trimmed then Error "Windows reserved device name in path"
  else Ok trimmed

let sanitize_segment s =
  match validate_segment s with Ok v -> v | Error _ -> "unnamed"

let validate_rel_path root_name parts =
  match validate_segment root_name with
  | Error e -> Error e
  | Ok clean_root ->
      let rec check acc = function
        | [] -> Ok (String.concat "/" (clean_root :: List.rev acc))
        | p :: rest -> (
            match validate_segment p with
            | Error e -> Error e
            | Ok cp -> check (cp :: acc) rest)
      in
      check [] parts

let extract_raw_info_slice raw =
  let len = String.length raw in
  let rec skip_val pos =
    if pos >= len then None
    else
      match raw.[pos] with
      | 'i' ->
          let rec find_e p = if p >= len then None else if raw.[p] = 'e' then Some (p + 1) else find_e (p + 1) in
          find_e (pos + 1)

      | 'l' | 'd' ->
          let rec loop p =
            if p >= len then None
            else if raw.[p] = 'e' then Some (p + 1)
            else
              match skip_val p with
              | None -> None
              | Some next_p -> loop next_p
          in
          loop (pos + 1)
      | '0' .. '9' ->
          let rec read_len p acc =
            if p >= len then None
            else
              match raw.[p] with
              | '0' .. '9' -> read_len (p + 1) ((acc * 10) + (Char.code raw.[p] - 48))
              | ':' ->
                  let end_p = p + 1 + acc in
                  if end_p > len then None else Some end_p
              | _ -> None
          in
          read_len pos 0
      | _ -> None
  in
  if len < 2 || raw.[0] <> 'd' then None
  else
    let rec scan_top p =
      if p >= len || raw.[p] = 'e' then None
      else
        match raw.[p] with
        | '0' .. '9' ->
            let rec read_klen i acc =
              if i >= len then None
              else
                match raw.[i] with
                | '0' .. '9' -> read_klen (i + 1) ((acc * 10) + (Char.code raw.[i] - 48))
                | ':' ->
                    let kstart = i + 1 in
                    let vstart = kstart + acc in
                    if vstart > len then None
                    else
                      let key = String.sub raw kstart acc in
                      (match skip_val vstart with
                      | None -> None
                      | Some vend ->
                          if String.equal key "info" then Some (String.sub raw vstart (vend - vstart))
                          else scan_top vend)
                | _ -> None
            in
            read_klen p 0
        | _ -> None
    in
    scan_top 1

let parse_torrent raw =
  match Bencode.parse_bounded ~max_depth:16 ~max_bytes:(10 * 1024 * 1024) raw with
  | Error e -> Error ("Bencode error: " ^ e)
  | Ok root -> (
      match find_key "info" root with
      | None -> Error "Missing 'info' dictionary"
      | Some info_dict -> (
          let raw_info = Option.value ~default:(Bencode.encode info_dict) (extract_raw_info_slice raw) in
          let sha1 = Digestif.SHA1.digest_string raw_info in
          let info_hash_raw = Digestif.SHA1.to_raw_string sha1 in
          let info_hash_hex = Digestif.SHA1.to_hex sha1 in
          let name = match find_key "name" info_dict with Some (Bencode.Bytes n) -> sanitize_segment n | _ -> "unnamed-swarm" in
          let piece_length =
            match find_key "piece length" info_dict with
            | Some (Bencode.Int pl) when pl > 0L && pl <= 67_108_864L -> Int64.to_int pl
            | Some (Bencode.Int _) -> -1
            | _ -> 262144
          in
          let pieces_blob = match find_key "pieces" info_dict with Some (Bencode.Bytes p) -> p | _ -> "" in
          let pieces_aligned = String.length pieces_blob mod 20 = 0 in
          let num_pieces = if pieces_aligned then String.length pieces_blob / 20 else 0 in
          let piece_hashes = Array.init num_pieces (fun i -> String.sub pieces_blob (i * 20) 20) in
          let total_length, files =
            match find_key "length" info_dict with
            | Some (Bencode.Int l) when l >= 0L -> (l, [ { rel_path = name; length = l; offset = 0L } ])
            | Some (Bencode.Int _) -> (-1L, [])
            | _ -> (
                match find_key "files" info_dict with
                | Some (Bencode.List raw_files) ->
                    let acc_off = ref 0L in
                    let bad_len = ref false in
                    let entries =
                      List.filter_map
                        (fun f ->
                          match (find_key "length" f, find_key "path" f) with
                          | Some (Bencode.Int flen), Some (Bencode.List path_elems) ->
                              if flen < 0L then (bad_len := true; None)
                              else
                                let segs = List.filter_map (function Bencode.Bytes s -> Some s | _ -> None) path_elems in
                                if List.length segs <> List.length path_elems || segs = [] then (bad_len := true; None)
                                else
                                  match validate_rel_path name segs with
                                  | Error _ -> bad_len := true; None
                                  | Ok rel_path ->
                                      let entry = { rel_path; length = flen; offset = !acc_off } in
                                      acc_off := Int64.add !acc_off flen;
                                      Some entry
                          | _ -> None)
                        raw_files
                    in
                    if !bad_len then (-1L, []) else (!acc_off, entries)
                | _ -> (0L, []))
          in
          let primary = match find_key "announce" root with Some (Bencode.Bytes u) -> [ u ] | _ -> [] in
          let tiers =
            match find_key "announce-list" root with
            | Some (Bencode.List tier_list) ->
                List.concat_map
                  (function Bencode.List urls -> List.filter_map (function Bencode.Bytes u -> Some u | _ -> None) urls | _ -> [])
                  tier_list
            | _ -> []
          in
          let trackers = List.fold_left (fun acc u -> if List.mem u acc then acc else acc @ [ u ]) primary tiers in
          let webseeds =
            match find_key "url-list" root with
            | Some (Bencode.Bytes u) when String.trim u <> "" -> [ String.trim u ]
            | Some (Bencode.List urls) ->
                List.filter_map (function Bencode.Bytes u when String.trim u <> "" -> Some (String.trim u) | _ -> None) urls
            | _ -> []
          in
          if piece_length <= 0 || piece_length > 67_108_864 || total_length < 0L then Error "Invalid piece or file length"
          else if num_pieces = 0 then Error "No valid SHA-1 pieces in torrent"
          else Ok { name; info_hash_raw; info_hash_hex; piece_length; piece_hashes; total_length; files; trackers; webseeds }))
