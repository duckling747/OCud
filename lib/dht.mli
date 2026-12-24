type node_info = {
  node_id : string;
  ip : string;
  port : int;
}

type routing_table

val create_routing_table : self_id:string -> routing_table
val insert_node : routing_table -> node_info -> unit
val closest_nodes : routing_table -> target:string -> k:int -> node_info list
val routing_table_size : routing_table -> int

val xor_distance : string -> string -> string
val parse_compact_nodes : string -> node_info list
val encode_compact_nodes : node_info list -> string
val build_get_peers_query : tx_id:string -> node_id:string -> info_hash:string -> string
val build_announce_peer_query : tx_id:string -> node_id:string -> info_hash:string -> port:int -> token:string -> string

type krpc_reply =
  | Peers of string list
  | Nodes of node_info list
  | Invalid of string

val parse_krpc_reply : string -> krpc_reply

val handle_incoming_packet :
  table:routing_table ->
  secret:string ->
  peers_for_hash:(string -> string list) ->
  on_announce:(info_hash:string -> ip:string -> port:int -> unit) ->
  sender_ip:string ->
  sender_port:int ->
  string ->
  string option

val find_peers :
  net:_ Eio.Net.t ->
  clock:_ Eio.Time.clock ->
  ?bootstrap:(string * int) list ->
  ?announce_port:int ->
  info_hash_raw:string ->
  log:(string -> unit) ->
  unit ->
  string list

val parse_compact_nodes6 : string -> (string * string * int) list
