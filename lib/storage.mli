val verify_piece : expected_sha1_raw:string -> data:string -> bool

val write_verified_piece :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  ?files:Metainfo.file_entry list ->
  file_name:string ->
  piece_length:int ->
  piece_index:int ->
  expected_sha1_raw:string ->
  data:string ->
  unit ->
  (unit, string) result

val read_piece :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  ?files:Metainfo.file_entry list ->
  file_name:string ->
  piece_length:int ->
  piece_index:int ->
  byte_length:int ->
  unit ->
  (string, string) result

val write_verified_piece_v2 :
  download_dir:Eio.Fs.dir_ty Eio.Path.t ->
  ?files:Metainfo.file_entry list ->
  file_name:string ->
  piece_length:int ->
  piece_index:int ->
  expected_sha256_raw:string ->
  data:string ->
  unit ->
  (unit, string) result
