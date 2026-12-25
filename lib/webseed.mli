val resolve_target_url : base_url:string -> file_name:string -> string
val build_range_request : host:string -> port:int -> path:string -> start_byte:int64 -> end_byte:int64 -> string

val fetch_piece :
  ?proxy:Socks5.proxy_config ->
  ?allow_private:bool ->
  net:_ Eio.Net.t ->
  clock:_ Eio.Time.clock ->
  base_url:string ->
  file_name:string ->
  piece_index:int ->
  piece_length:int ->
  byte_length:int ->
  unit ->
  (string, string) result
