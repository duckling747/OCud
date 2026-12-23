type node_info = {
  node_id : string;
  ip : string;
  port : int;
}

val xor_distance : string -> string -> string
val parse_compact_nodes : string -> node_info list
val build_get_peers_query : tx_id:string -> node_id:string -> info_hash:string -> string

type krpc_reply =
  | Peers of string list
  | Nodes of node_info list
  | Invalid of string

val parse_krpc_reply : string -> krpc_reply

val find_peers :
  net:_ Eio.Net.t ->
  clock:_ Eio.Time.clock ->
  ?bootstrap:(string * int) list ->
  info_hash_raw:string ->
  log:(string -> unit) ->
  unit ->
  string list

val parse_compact_nodes6 : string -> (string * string * int) list
