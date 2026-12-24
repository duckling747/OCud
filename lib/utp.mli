type packet_type =
  | St_data
  | St_fin
  | St_state
  | St_reset
  | St_syn

type header = {
  ptype : packet_type;
  conn_id : int;
  timestamp_us : int32;
  timestamp_diff_us : int32;
  wnd_size : int32;
  seq_nr : int;
  ack_nr : int;
}

val encode_packet : header -> string -> string
val decode_packet : string -> (header * string, string) result

type ledbat_state = {
  mutable cwnd_bytes : int;
  mutable base_delay_us : int32;
  max_cwnd_bytes : int;
}

val create_ledbat : ?initial_cwnd:int -> ?max_cwnd:int -> unit -> ledbat_state
val on_ack_delay : ledbat_state -> rtt_delay_us:int32 -> bytes_acked:int -> int

val connect :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  clock:_ Eio.Time.clock ->
  host:string ->
  port:int ->
  (Eio.Flow.two_way_ty Eio.Resource.t, string) result

val accept :
  sw:Eio.Switch.t ->
  net:_ Eio.Net.t ->
  clock:_ Eio.Time.clock ->
  client_addr:Eio.Net.Sockaddr.datagram ->
  syn_header:header ->
  (Eio.Flow.two_way_ty Eio.Resource.t, string) result
