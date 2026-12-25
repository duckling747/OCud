type v2_file = {
  rel_path : string;
  length : int64;
  pieces_root_sha256 : string option;
}

let sha256_raw s = Digestif.SHA256.(digest_string s |> to_raw_string)

let zero_hash32 = String.make 32 '\x00'

let next_pow2 n =
  let rec loop p = if p >= n then p else loop (p * 2) in
  loop 1

let compute_merkle_root leaf_hashes =
  match leaf_hashes with
  | [] -> zero_hash32
  | [ single ] -> single
  | leaves ->
      let target = next_pow2 (List.length leaves) in
      let pad_cnt = target - List.length leaves in
      let padded = leaves @ List.init pad_cnt (fun _ -> zero_hash32) in
      let rec reduce level =
        match level with
        | [ root ] -> root
        | _ ->
            let rec pair_up acc = function
              | a :: b :: rest -> pair_up (sha256_raw (a ^ b) :: acc) rest
              | [ a ] -> List.rev (sha256_raw (a ^ zero_hash32) :: acc)
              | [] -> List.rev acc
            in
            reduce (pair_up [] level)
      in
      reduce padded

let sanitize_seg s =
  let cleaned =
    String.map (function '/' | '\\' | '\000' -> '_' | c -> c) (String.trim s)
  in
  match cleaned with

  | "" | "." | ".." -> None
  | seg -> Some seg

let parse_file_tree ~root_name tree =
  let root = Option.value (sanitize_seg root_name) ~default:"unnamed" in
  let rec walk prefix node acc =
    match node with
    | Bencode.Dict kvs -> (
        match List.assoc_opt "" kvs with
        | Some (Bencode.Dict leaf_kvs) ->
            let length =
              match List.assoc_opt "length" leaf_kvs with
              | Some (Bencode.Int l) when l >= 0L -> l
              | _ -> -1L
            in
            let pieces_root_sha256 =
              match List.assoc_opt "pieces root" leaf_kvs with
              | Some (Bencode.Bytes r) when String.length r = 32 -> Some r
              | _ -> None
            in
            let rel_path = String.concat "/" (root :: List.rev prefix) in
            if length < 0L || List.exists (fun e -> e.rel_path = rel_path) acc then acc
            else { rel_path; length; pieces_root_sha256 } :: acc
        | _ ->
            List.fold_left
              (fun a (k, v) ->
                if k = "" then a
                else
                  match sanitize_seg k with
                  | None -> walk prefix v a
                  | Some seg -> walk (seg :: prefix) v a)
              acc kvs)
    | _ -> acc
  in
  List.rev (walk [] tree [])

let is_hybrid_or_v2 info_dict =
  match info_dict with
  | Bencode.Dict kvs -> (
      match List.assoc_opt "meta version" kvs with
      | Some (Bencode.Int 2L) -> true
      | _ -> Option.is_some (List.assoc_opt "file tree" kvs))
  | _ -> false

let verify_piece_sha256 ~expected_sha256_raw ~data =
  String.length expected_sha256_raw = 32
  && Eqaf.equal (sha256_raw data) expected_sha256_raw
