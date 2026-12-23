val encode_piece_states : Types.piece_state array -> string
val decode_piece_states : expected_len:int -> string -> Types.piece_state array

val save_swarm_resume :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  info_hash_hex:string ->
  piece_states:Types.piece_state array ->
  unit

val load_swarm_resume :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  info_hash_hex:string ->
  expected_len:int ->
  Types.piece_state array option

val save_security_state :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  policy:Security.encryption_policy ->
  rules:string list ->
  ?listen_port:int ->
  unit ->
  unit

val load_security_state :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  (Security.encryption_policy * string list * int) option

val save_session_torrents :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  torrent_paths:string list ->
  unit

val load_session_torrents :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  string list
