type t =
  | Int of int64
  | Bytes of string
  | List of t list
  | Dict of (string * t) list

val encode : t -> string
val parse_bounded : max_depth:int -> max_bytes:int -> string -> (t, string) result
