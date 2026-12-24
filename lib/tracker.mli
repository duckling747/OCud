val parse_compact_v4 : string -> string list
val parse_compact_v6 : string -> string list
val build_http_request : ?event:string -> host:string -> port:int -> path:string -> info_hash_raw:string -> peer_id:string -> left:int64 -> unit -> string
val parse_http_response : string -> (string list, string) result

val announce_http :
  ?allow_private:bool -> ?event:string ->
  net:_ Eio.Net.t -> clock:_ Eio.Time.clock -> url:string -> info_hash_raw:string -> peer_id:string -> left:int64 -> unit -> (string list, string) result

val announce_udp :
  ?event:string ->
  net:_ Eio.Net.t -> clock:_ Eio.Time.clock -> url:string -> info_hash_raw:string -> peer_id:string -> left:int64 -> unit -> (string list, string) result

val announce_https : ?allow_private:bool -> ?event:string -> url:string -> info_hash_raw:string -> peer_id:string -> left:int64 -> unit -> (string list, string) result

val parse_tracker_response : string -> (string list, string) result
