type block_req = {
  piece_index : int;
  begin_off : int;
  length : int;
}

type file_priority =
  | Skip
  | Normal
  | High

type t = {
  num_pieces : int;
  piece_length : int;
  total_length : int64;
  availability : int array;
  priorities : file_priority array;
  mutable sequential : bool;
}

let create ~num_pieces ~piece_length ~total_length =
  {
    num_pieces;
    piece_length;
    total_length;
    availability = Array.make num_pieces 0;
    priorities = Array.make num_pieces Normal;
    sequential = false;
  }

let piece_byte_size t idx =
  if idx < t.num_pieces - 1 then t.piece_length
  else
    let rem = Int64.to_int (Int64.rem t.total_length (Int64.of_int t.piece_length)) in
    if rem = 0 then t.piece_length else rem

let availability_of t idx =
  if idx >= 0 && idx < t.num_pieces then t.availability.(idx) else 0

let set_piece_priority t ~piece_index prio =
  if piece_index >= 0 && piece_index < t.num_pieces then t.priorities.(piece_index) <- prio

let set_sequential t enabled = t.sequential <- enabled

let apply_file_priorities t ~files ~priorities =
  for p = 0 to t.num_pieces - 1 do
    let p_start = Int64.mul (Int64.of_int p) (Int64.of_int t.piece_length) in
    let p_end = Int64.add p_start (Int64.of_int (piece_byte_size t p)) in
    let best = ref Skip in
    List.iteri
      (fun idx (f : Metainfo.file_entry) ->
        let f_start = f.offset in
        let f_end = Int64.add f.offset f.length in
        if max p_start f_start < min p_end f_end && idx < Array.length priorities then
          match (!best, priorities.(idx)) with
          | _, High -> best := High
          | Skip, Normal -> best := Normal
          | _ -> ())
      files;
    t.priorities.(p) <- !best
  done

let on_bitfield t ~bitfield =
  for i = 0 to t.num_pieces - 1 do
    if Wire.bitfield_has_piece bitfield i then
      t.availability.(i) <- t.availability.(i) + 1
  done

let on_have t ~piece_index =
  if piece_index >= 0 && piece_index < t.num_pieces then
    t.availability.(piece_index) <- t.availability.(piece_index) + 1

let on_peer_disconnect t ~bitfield ~extra_have =
  for i = 0 to t.num_pieces - 1 do
    if Wire.bitfield_has_piece bitfield i || Hashtbl.mem extra_have i then
      t.availability.(i) <- max 0 (t.availability.(i) - 1)
  done

let is_endgame t ~(states : Types.piece_state array) =
  let unverified = ref 0 in
  for i = 0 to t.num_pieces - 1 do
    if t.priorities.(i) <> Skip && states.(i) <> Types.Verified then incr unverified
  done;
  !unverified > 0 && !unverified <= 3

let pick_rarest_piece t ~(states : Types.piece_state array) ~peer_has =
  let endgame = is_endgame t ~states in
  let eligible i =
    t.priorities.(i) <> Skip
    && peer_has i
    && (states.(i) = Types.Missing || (endgame && states.(i) = Types.Requested))
  in
  if t.sequential then
    let rec scan i =
      if i >= t.num_pieces then None
      else if eligible i then (
        states.(i) <- Types.Requested;
        Some i)
      else scan (i + 1)
    in
    scan 0
  else
    let best_score = ref max_int in
    let candidates = ref [] in
    for i = 0 to t.num_pieces - 1 do
      if eligible i then begin
        let prio_bias = match t.priorities.(i) with High -> 0 | Normal -> 10000 | Skip -> 999999 in
        let state_bias = if states.(i) = Types.Missing then 0 else 5000 in
        let score = prio_bias + state_bias + max 1 t.availability.(i) in
        if score < !best_score then begin
          best_score := score;
          candidates := [ i ]
        end else if score = !best_score then
          candidates := i :: !candidates
      end
    done;
    match !candidates with
    | [] -> None
    | xs ->
        let pick = List.nth xs (Random.int (List.length xs)) in
        states.(pick) <- Types.Requested;
        Some pick

let make_block_plan t ~piece_index ~block_size =
  let block_size = max 1 block_size in
  let plen = piece_byte_size t piece_index in
  let rec loop off acc =
    if off >= plen then List.rev acc
    else
      let len = min block_size (plen - off) in
      loop (off + len) ({ piece_index; begin_off = off; length = len } :: acc)
  in
  loop 0 []
