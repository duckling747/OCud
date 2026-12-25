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
  is_private : bool;
}

val parse_torrent : string -> (t, string) result

val validate_segment : string -> (string, string) result
val validate_rel_path : string -> string list -> (string, string) result
