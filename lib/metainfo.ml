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

let sanitize_segment s =
  let no_nul = String.map (fun c -> if c = '\x00' then '_' else c) (String.trim s) in
  let parts = String.split_on_char '\\' no_nul in
  let last = match List.rev parts with h :: _ -> h | [] -> "" in
  let base = Filename.basename last in
  if base = "" || base = "." || base = ".." then "unnamed" else base

let sanitize_rel_path root_name parts =
  let clean_parts = List.map sanitize_segment parts in
  String.concat "/" (sanitize_segment root_name :: clean_parts)

let parse_torrent raw =
  match Bencode.parse_bounded ~max_depth:16 ~max_bytes:(10 * 1024 * 1024) raw with
  | Error e -> Error ("Bencode error: " ^ e)
  | Ok root -> (
      match find_key "info" root with
      | None -> Error "Missing 'info' dictionary"
      | Some info_dict -> (
          let sha1 = Digestif.SHA1.digest_string (Bencode.encode info_dict) in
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
                                let entry = { rel_path = sanitize_rel_path name segs; length = flen; offset = !acc_off } in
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
