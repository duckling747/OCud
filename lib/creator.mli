val create_torrent_bytes :
  name:string ->
  piece_length:int ->
  trackers:string list ->
  data:string ->
  string

type rss_item = {
  title : string;
  link : string;
}

val parse_rss_items : string -> rss_item list
val filter_rss_items : pattern:string -> rss_item list -> rss_item list
