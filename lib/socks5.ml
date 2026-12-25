type auth =
  | No_auth
  | User_pass of { username : string; password : string }

type proxy_config = {
  host : string;
  port : int;
  auth : auth;
}

let build_greeting = function
  | No_auth -> "\x05\x01\x00"
  | User_pass _ -> "\x05\x02\x00\x02"

let build_user_pass_auth ~username ~password =
  let ulen = String.length username and plen = String.length password in
  if ulen = 0 || ulen > 255 || plen > 255 then Error "Invalid SOCKS5 credential length"
  else
    Ok (Printf.sprintf "\x01%c%s%c%s" (Char.chr ulen) username (Char.chr plen) password)

let build_connect_domain ~dest_host ~dest_port =
  let hlen = String.length dest_host in
  if hlen = 0 || hlen > 255 || dest_port <= 0 || dest_port > 65535 then
    Error "Invalid SOCKS5 target host or port"
  else
    let hdr = Cstruct.create 4 in
    Cstruct.set_uint8 hdr 0 5; (* VER = 5 *)
    Cstruct.set_uint8 hdr 1 1; (* CMD = CONNECT *)
    Cstruct.set_uint8 hdr 2 0; (* RSV = 0 *)
    Cstruct.set_uint8 hdr 3 3; (* ATYP = DOMAINNAME (remote DNS!) *)
    let port_cs = Cstruct.create 2 in
    Cstruct.BE.set_uint16 port_cs 0 dest_port;
    Ok (Cstruct.to_string hdr ^ String.make 1 (Char.chr hlen) ^ dest_host ^ Cstruct.to_string port_cs)

let handshake_on_flow ~auth ~dest_host ~dest_port flow =
  try
    let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
    Eio.Flow.copy_string (build_greeting auth) flow;
    let choice = Eio.Buf_read.take 2 br in
    if choice.[0] <> '\x05' then Error "SOCKS5 invalid version"
    else
      let auth_res =
        match (Char.code choice.[1], auth) with
        | 0x00, No_auth -> Ok ()
        | 0x00, User_pass _ -> Error "SOCKS5 server attempted auth downgrade to No_auth"
        | 0x02, User_pass { username; password } -> (
            match build_user_pass_auth ~username ~password with
            | Error e -> Error e
            | Ok pkt ->
                Eio.Flow.copy_string pkt flow;
                let resp = Eio.Buf_read.take 2 br in
                if resp.[0] = '\x01' && resp.[1] = '\x00' then Ok ()
                else Error "SOCKS5 authentication failed")
        | 0xff, _ -> Error "SOCKS5 no acceptable auth method"
        | code, _ -> Error (Printf.sprintf "SOCKS5 unsupported auth method: %d" code)
      in
      match auth_res with
      | Error e -> Error e
      | Ok () -> (
          match build_connect_domain ~dest_host ~dest_port with
          | Error e -> Error e
          | Ok req ->
              Eio.Flow.copy_string req flow;
              let rep_hdr = Eio.Buf_read.take 4 br in
              if rep_hdr.[0] <> '\x05' || rep_hdr.[1] <> '\x00' then
                Error (Printf.sprintf "SOCKS5 connect rejected (code=%d)" (Char.code rep_hdr.[1]))
              else
                let skip_res =
                  match Char.code rep_hdr.[3] with
                  | 1 -> Ok (4 + 2)
                  | 4 -> Ok (16 + 2)
                  | 3 -> Ok (Char.code (Eio.Buf_read.take 1 br).[0] + 2)
                  | atyp -> Error (Printf.sprintf "SOCKS5 unsupported reply ATYP: %d" atyp)
                in
                match skip_res with
                | Error e -> Error e
                | Ok skip -> ignore (Eio.Buf_read.take skip br); Ok ())
  with exn -> Error ("SOCKS5 I/O error: " ^ Printexc.to_string exn)
