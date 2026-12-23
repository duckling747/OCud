val multicast_ip : string
val multicast_port : int

val build_announce : port:int -> info_hash_hex:string -> cookie:string -> string
val parse_announce : sender_ip:string -> string -> (string * string) option
