type command =
  | Get_state
  | Toggle_pause
  | Select_next
  | Select_prev
  | Cycle_encryption
  | Ban_peer of string
  | Load_torrent of string

val encode_command : command -> string
val decode_command : string -> (command, string) result
val encode_snapshot : Types.hud_snapshot -> string
val decode_snapshot : string -> (Types.hud_snapshot, string) result

val encode_framed_cmd : string list -> string
val decode_framed_cmd : string -> (string list, string) result
