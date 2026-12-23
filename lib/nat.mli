type proto =
  | Tcp
  | Udp

val build_natpmp_request : proto:proto -> internal_port:int -> external_port:int -> lifetime_sec:int -> string
val parse_natpmp_response : string -> (int * int, string) result

val build_ssdp_discover : unit -> string
val extract_ssdp_location : string -> string option
val extract_upnp_control_url : base_location:string -> xml:string -> string option
val build_upnp_add_port_mapping :
  service_type:string ->
  internal_ip:string ->
  internal_port:int ->
  external_port:int ->
  proto:proto ->
  description:string ->
  string

val try_natpmp_map :
  net:_ Eio.Net.t ->
  clock:_ Eio.Time.clock ->
  gateway_ip:string ->
  port:int ->
  (int, string) result

val try_upnp_map :
  net:_ Eio.Net.t ->
  clock:_ Eio.Time.clock ->
  internal_ip:string ->
  port:int ->
  (string, string) result
