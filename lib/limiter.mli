type bucket

val create_bucket : max_kbps:int -> bucket
val set_limit_kbps : bucket -> int -> unit
val limit_kbps : bucket -> int
val acquire_delay : now:float -> bucket -> bytes:int -> float

type peer_stat = {
  addr : string;
  rate_kbps : float;
  interested : bool;
}

val select_unchoked_peers :
  slots:int ->
  optimistic_addr:string option ->
  peer_stat list ->
  string list
