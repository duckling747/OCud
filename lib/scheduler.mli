type block_req = {
  piece_index : int;
  begin_off : int;
  length : int;
}

type file_priority =
  | Skip
  | Normal
  | High

type t

val create : num_pieces:int -> piece_length:int -> total_length:int64 -> t
val piece_byte_size : t -> int -> int
val on_bitfield : t -> bitfield:string -> unit
val on_have : t -> piece_index:int -> unit
val on_peer_disconnect : t -> bitfield:string -> extra_have:(int, unit) Hashtbl.t -> unit
val availability_of : t -> int -> int
val set_piece_priority : t -> piece_index:int -> file_priority -> unit
val apply_file_priorities : t -> files:Metainfo.file_entry list -> priorities:file_priority array -> unit
val set_sequential : t -> bool -> unit
val is_endgame : t -> states:Types.piece_state array -> bool
val pick_rarest_piece : t -> states:Types.piece_state array -> peer_has:(int -> bool) -> int option
val make_block_plan : t -> piece_index:int -> block_size:int -> block_req list
