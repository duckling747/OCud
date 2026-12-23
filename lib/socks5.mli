type auth =
  | No_auth
  | User_pass of { username : string; password : string }

type proxy_config = {
  host : string;
  port : int;
  auth : auth;
}

val build_greeting : auth -> string
val build_user_pass_auth : username:string -> password:string -> (string, string) result
val build_connect_domain : dest_host:string -> dest_port:int -> (string, string) result

val handshake_on_flow :
  auth:auth ->
  dest_host:string ->
  dest_port:int ->
  _ Eio.Flow.two_way ->
  (unit, string) result
