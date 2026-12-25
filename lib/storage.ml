let verify_piece ~expected_sha1_raw ~data =
  let actual = Digestif.SHA1.(digest_string data |> to_raw_string) in
  Eqaf.equal actual expected_sha1_raw

let rec ensure_parent_dirs base_dir rel_path =
  match String.split_on_char '/' rel_path with

  | [] | [ _ ] -> ()
  | dir :: rest ->
      let sub = Eio.Path.(base_dir / dir) in
      (try Eio.Path.mkdir ~perm:0o755 sub with _ -> ());
      ensure_parent_dirs sub (String.concat "/" rest)

let open_rel_path base_dir rel_path =
  let segs = String.split_on_char '/' rel_path |> List.filter (fun s -> s <> "") in
  List.fold_left (fun acc seg -> Eio.Path.(acc / seg)) base_dir segs

let compute_slices ~files ~file_name ~piece_length ~piece_index ~byte_length =
  let entries =
    match files with
    | Some (_ :: _ as fs) -> fs
    | _ -> [ { Metainfo.rel_path = Filename.basename file_name; length = Int64.max_int; offset = 0L } ]
  in
  let p_start = Int64.mul (Int64.of_int piece_index) (Int64.of_int piece_length) in
  let p_end = Int64.add p_start (Int64.of_int byte_length) in
  List.filter_map
    (fun (f : Metainfo.file_entry) ->
      let f_start = f.offset in
      let f_end = Int64.add f.offset f.length in
      let ov_start = max p_start f_start in
      let ov_end = min p_end f_end in
      if ov_start < ov_end then
        let data_off = Int64.to_int (Int64.sub ov_start p_start) in
        let file_off = Int64.sub ov_start f_start in
        let len = Int64.to_int (Int64.sub ov_end ov_start) in
        Some (f.rel_path, file_off, data_off, len)
      else None)
    entries

let has_unsafe_path_component base_dir rel_path =
  let raw_segs = String.split_on_char '/' rel_path in
  if List.exists (fun s -> s = ".." || s = "." || String.contains s '\x00' || String.contains s '\\') raw_segs then true
  else
  let segs = List.filter (fun s -> s <> "") raw_segs in
  let rec walk cur = function
    | [] -> false
    | seg :: rest ->
        let next = Eio.Path.(cur / seg) in
        (match Eio.Path.kind ~follow:false next with
        | `Symbolic_link -> true
        | `Not_found -> false
        | _ -> walk next rest)
  in
  walk base_dir segs

let write_verified_piece ~download_dir ?files ~file_name ~piece_length ~piece_index ~expected_sha1_raw ~data () =
  if piece_index < 0 || piece_length <= 0 || String.length data = 0 then Error "Invalid piece index or length"
  else if not (verify_piece ~expected_sha1_raw ~data) then
    Error (Printf.sprintf "SHA-1 mismatch on piece #%d" piece_index)
  else
    try
      let slices = compute_slices ~files ~file_name ~piece_length ~piece_index ~byte_length:(String.length data) in
      if slices = [] then Error "Piece slice out of file bounds"
      else if List.exists (fun (rel_path, _, _, _) -> has_unsafe_path_component download_dir rel_path) slices then
        Error "Security block: symlink detected in storage target path"
      else begin
        List.iter
          (fun (rel_path, file_off, data_off, len) ->
            ensure_parent_dirs download_dir rel_path;
            let target = open_rel_path download_dir rel_path in
            let file_offset = Optint.Int63.of_int64 file_off in
            let chunk = String.sub data data_off len in
            Eio.Path.with_open_out ~create:(`If_missing 0o644) target (fun file ->
                Eio.File.pwrite_all file ~file_offset [ Cstruct.of_string chunk ]))
          slices;
        Ok ()
      end
    with exn -> Error ("Storage write err: " ^ Printexc.to_string exn)

let read_piece ~download_dir ?files ~file_name ~piece_length ~piece_index ~byte_length () =
  if piece_index < 0 || piece_length <= 0 || byte_length <= 0 then
    Error "Invalid read_piece bounds"
  else
  try
    let slices = compute_slices ~files ~file_name ~piece_length ~piece_index ~byte_length in
    if slices = [] then Error "Read piece slice out of file bounds"
    else if List.exists (fun (rel_path, _, _, _) -> has_unsafe_path_component download_dir rel_path) slices then
      Error "Security block: symlink detected in storage read path"
    else begin
      let out = Bytes.make byte_length '\x00' in
    List.iter
      (fun (rel_path, file_off, data_off, len) ->
        let target = open_rel_path download_dir rel_path in
        let file_offset = Optint.Int63.of_int64 file_off in
        let buf = Cstruct.create len in
        Eio.Path.with_open_in target (fun file ->
            Eio.File.pread_exact file ~file_offset [ buf ]);
        Bytes.blit_string (Cstruct.to_string buf) 0 out data_off len)
      slices;
      Ok (Bytes.unsafe_to_string out)
    end
  with exn -> Error ("Storage read err: " ^ Printexc.to_string exn)

let write_verified_piece_v2 ~download_dir ?(files = []) ~file_name ~piece_length ~piece_index ~expected_sha256_raw ~data () =
  if not (V2.verify_piece_sha256 ~expected_sha256_raw ~data) then
    Error (Printf.sprintf "BEP 52 SHA-256 hash mismatch on piece %d (poisoned block rejected)" piece_index)
  else
    let dummy_sha1 = Digestif.SHA1.(digest_string data |> to_raw_string) in
    write_verified_piece ~download_dir ~files ~file_name ~piece_length ~piece_index ~expected_sha1_raw:dummy_sha1 ~data ()
