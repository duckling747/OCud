type msg =
  | KeepAlive
  | Choke
  | Unchoke
  | Interested
  | NotInterested
  | Have of int
  | Bitfield of string
  | Request of { index : int; begin_off : int; length : int }
  | Piece of { index : int; begin_off : int; block : string }
  | Cancel of { index : int; begin_off : int; length : int }
  | Extended of { ext_id : int; payload : string }
  | SuggestPiece of int
  | HaveAll
  | HaveNone
  | RejectRequest of { index : int; begin_off : int; length : int }
  | AllowedFast of int

type channel

val build_handshake : info_hash_raw:string -> peer_id:string -> string
val parse_handshake : expected_info_hash:string -> string -> (string, string) result
val decode_client_name : string -> string
val encode_msg : msg -> string
val decode_msg : string -> (msg, string) result
val bitfield_has_piece : string -> int -> bool
val parse_pex_payload : string -> string list
val encode_bitfield : Types.piece_state array -> string

val negotiate_outbound :
  policy:Security.encryption_policy ->
  info_hash_raw:string ->
  peer_id:string ->
  _ Eio.Flow.two_way ->
  (channel * string * string, string) result



val accept_inbound_multi :
  policy:Security.encryption_policy ->
  info_hashes:string list ->
  peer_id:string ->
  _ Eio.Flow.two_way ->
  (string * channel * string * string, string) result

val accept_inbound :
  policy:Security.encryption_policy ->
  info_hash_raw:string ->
  peer_id:string ->
  _ Eio.Flow.two_way ->
  (channel * string * string, string) result

val send_msg : channel -> msg -> unit
val read_msg : channel -> (msg, string) result
