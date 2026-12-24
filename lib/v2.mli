type v2_file = {
  rel_path : string;
  length : int64;
  pieces_root_sha256 : string option;
}

val sha256_raw : string -> string
val compute_merkle_root : string list -> string
val parse_file_tree : root_name:string -> Bencode.t -> v2_file list
val is_hybrid_or_v2 : Bencode.t -> bool

val verify_piece_sha256 : expected_sha256_raw:string -> data:string -> bool
