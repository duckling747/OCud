let create_torrent_bytes ~name ~piece_length ~trackers ~data =
  if piece_length <= 0 then invalid_arg "piece_length must be > 0";
  let open Bencode in
  let total_len = String.length data in
  let num_pieces = max 1 ((total_len + piece_length - 1) / piece_length) in
  let sha_buf = Buffer.create (num_pieces * 20) in
  for i = 0 to num_pieces - 1 do
    let off = i * piece_length in
    let len = min piece_length (max 0 (total_len - off)) in
    let slice = if len = 0 then "" else String.sub data off len in
    Buffer.add_string sha_buf Digestif.SHA1.(digest_string slice |> to_raw_string)
  done;
  let info =
    Dict
      [
        ("length", Int (Int64.of_int total_len));
        ("name", Bytes (Filename.basename name));
        ("piece length", Int (Int64.of_int piece_length));
        ("pieces", Bytes (Buffer.contents sha_buf));
      ]
  in
  let primary = match trackers with u :: _ -> [ ("announce", Bytes u) ] | [] -> [] in
  let tiers =
    match trackers with
    | [] -> []
    | xs -> [ ("announce-list", List (List.map (fun u -> List [ Bytes u ]) xs)) ]
  in
  encode
    (Dict
       (primary @ tiers
       @ [
           ("created by", Bytes "torrent-ml/0.1");
           ("creation date", Int (Int64.of_float (Unix.time ())));
           ("info", info);
         ]))

type rss_item = {
  title : string;
  link : string;
}

let extract_tag tag xml =
  let open_t = "<" ^ tag ^ ">" and close_t = "</" ^ tag ^ ">" in
  let rec find_from pos =
    if pos >= String.length xml then None
    else if String.starts_with ~prefix:open_t (String.sub xml pos (String.length xml - pos)) then
      let start = pos + String.length open_t in
      let rec find_end j =
        if j >= String.length xml then None
        else if String.starts_with ~prefix:close_t (String.sub xml j (String.length xml - j)) then
          Some (String.trim (String.sub xml start (j - start)), j + String.length close_t)
        else find_end (j + 1)
      in
      find_end start
    else find_from (pos + 1)
  in
  find_from 0

let parse_rss_items xml =
  let rec scan pos acc =
    match extract_tag "item" (String.sub xml pos (String.length xml - pos)) with
    | None -> List.rev acc
    | Some (body, next_off) ->
        let title = match extract_tag "title" body with Some (t, _) -> t | None -> "" in
        let link = match extract_tag "link" body with Some (l, _) -> l | None -> "" in
        let acc' = if link <> "" then { title; link } :: acc else acc in
        scan (pos + next_off) acc'
  in
  scan 0 []

let contains_ci ~needle haystack =
  let n = String.lowercase_ascii needle and h = String.lowercase_ascii haystack in
  let nlen = String.length n and hlen = String.length h in
  if nlen = 0 then true
  else
    let rec loop i =
      if i + nlen > hlen then false
      else if String.sub h i nlen = n then true
      else loop (i + 1)
    in
    loop 0

let filter_rss_items ~pattern items =
  List.filter (fun it -> contains_ci ~needle:pattern it.title) items
