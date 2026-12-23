type t = {
  info_hash_raw : string;
  info_hash_hex : string;
  display_name : string;
  trackers : string list;
}

val parse_uri : string -> (t, string) result
