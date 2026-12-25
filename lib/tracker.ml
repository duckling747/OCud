let is_forbidden_tracker ~allow_private host =
  (not allow_private)
  && (String.lowercase_ascii host = "localhost" || Security.Blocklist.is_private_or_loopback_ip host)

let has_crlf s =
  String.exists (fun c -> c = '\r' || c = '\n' || c = '\x00') s

let format_host_header host port =
  if String.contains host ':' && not (String.starts_with ~prefix:"[" host) then
    Printf.sprintf "[%s]:%d" host port
  else
    Printf.sprintf "%s:%d" host port

let format_curl_resolve host port ip =
  if String.contains ip ':' && not (String.starts_with ~prefix:"[" ip) then
    Printf.sprintf "%s:%d:[%s]" host port ip
  else
    Printf.sprintf "%s:%d:%s" host port ip

let sockaddr_ip addr =
  let s = Fmt.str "%a" Eio.Net.Sockaddr.pp addr in
  if String.starts_with ~prefix:"[" s then
    match String.index_opt s ']' with
    | Some i -> String.sub s 1 (i - 1)
    | None -> s
  else
    match String.rindex_opt s ':' with Some i -> String.sub s 0 i | None -> s

let pct_encode_raw s =
  let buf = Buffer.create (String.length s * 3) in
  String.iter
    (fun c ->
      match c with

      | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '-' | '_' | '.' | '~' -> Buffer.add_char buf c
      | _ -> Buffer.add_string buf (Printf.sprintf "%%%02X" (Char.code c)))
    s;
  Buffer.contents buf

let parse_compact_v4 blob =
  let count = String.length blob / 6 in
  List.init count (fun i ->
      let off = i * 6 in
      let port = (Char.code blob.[off + 4] lsl 8) lor Char.code blob.[off + 5] in
      Printf.sprintf "%d.%d.%d.%d:%d"
        (Char.code blob.[off]) (Char.code blob.[off + 1]) (Char.code blob.[off + 2]) (Char.code blob.[off + 3]) port)

let parse_compact_v6 blob =
  let count = String.length blob / 18 in
  List.init count (fun i ->
      let off = i * 18 in
      let g idx = (Char.code blob.[off + (idx * 2)] lsl 8) lor Char.code blob.[off + (idx * 2) + 1] in
      let port = (Char.code blob.[off + 16] lsl 8) lor Char.code blob.[off + 17] in
      Printf.sprintf "[%x:%x:%x:%x:%x:%x:%x:%x]:%d" (g 0) (g 1) (g 2) (g 3) (g 4) (g 5) (g 6) (g 7) port)

let extract_peers_from_dict kvs =
  let v4 =
    match List.assoc_opt "peers" kvs with
    | Some (Bencode.Bytes compact) -> parse_compact_v4 compact
    | Some (Bencode.List items) ->
        List.filter_map
          (function
            | Bencode.Dict p -> (
                match (List.assoc_opt "ip" p, List.assoc_opt "port" p) with
                | Some (Bencode.Bytes ip), Some (Bencode.Int port)
                  when port > 0L && port <= 65535L && not (has_crlf ip) ->
                    Some (Printf.sprintf "%s:%Ld" ip port)
                | _ -> None)
            | _ -> None)
          items
    | _ -> []
  in
  let v6 = match List.assoc_opt "peers6" kvs with Some (Bencode.Bytes c6) -> parse_compact_v6 c6 | _ -> [] in
  v4 @ v6

let build_http_request ?(event = "started") ~host ~port ~path ~info_hash_raw ~peer_id ~left () =
  let base_path = if path = "" then "/announce" else path in
  let sep = if String.contains base_path '?' then "&" else "?" in
  let ev_part = if event = "" then "" else "&event=" ^ pct_encode_raw event in
  let query =
    Printf.sprintf "%s%sinfo_hash=%s&peer_id=%s&port=60006&uploaded=0&downloaded=0&left=%Ld&compact=1&numwant=50%s"
      base_path sep (pct_encode_raw info_hash_raw) (pct_encode_raw peer_id) left ev_part
  in
  Printf.sprintf "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: torrent-ml/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    query (format_host_header host port)

let parse_bencode_body body =
  match Bencode.parse_bounded ~max_depth:8 ~max_bytes:524288 body with
  | Error e -> Error ("Tracker bencode err: " ^ e)
  | Ok (Bencode.Dict kvs) -> (
      match List.assoc_opt "failure reason" kvs with
      | Some (Bencode.Bytes reason) -> Error ("Tracker rejected: " ^ reason)
      | _ -> Ok (extract_peers_from_dict kvs))
  | Ok _ -> Error "Unexpected tracker bencode root"

let decode_chunked br ~max_bytes =
  let buf = Buffer.create 4096 in
  let rec loop () =
    let line = Eio.Buf_read.line br |> String.trim in
    let hex_part = match String.index_opt line ';' with Some i -> String.sub line 0 i | None -> line in
    let chunk_len =
      try int_of_string ("0x" ^ String.trim hex_part)
      with _ -> failwith "Invalid chunk size"
    in
    if chunk_len < 0 || Buffer.length buf + chunk_len > max_bytes then
      failwith "Chunked response exceeds size limit"
    else if chunk_len = 0 then (
      let rec drain_trailers n =
        if n > 32 then failwith "Too many chunk trailers";
        let t = Eio.Buf_read.line br |> String.trim in
        if t <> "" then drain_trailers (n + 1)
      in
      drain_trailers 0;
      Buffer.contents buf)
    else (
      Buffer.add_string buf (Eio.Buf_read.take chunk_len br);
      let crlf = Eio.Buf_read.line br in
      if String.trim crlf <> "" then failwith "Malformed chunk terminator";
      loop ())
  in
  loop ()
let parse_http_response resp =
  let rec find i =
    if i + 3 >= String.length resp then None
    else if resp.[i] = '\r' && resp.[i + 1] = '\n' && resp.[i + 2] = '\r' && resp.[i + 3] = '\n' then Some (i + 4)
    else find (i + 1)
  in
  match find 0 with
  | None -> Error "Malformed HTTP headers"
  | Some body_off -> parse_bencode_body (String.sub resp body_off (String.length resp - body_off))

let read_http_stream ~clock flow =
  try
    Eio.Time.with_timeout_exn clock 4.0 (fun () ->
        let br = Eio.Buf_read.of_flow ~max_size:600000 flow in
        let status_line = Eio.Buf_read.line br |> String.trim in
        let rec read_headers count content_len chunked =
          if count > 64 then failwith "Too many HTTP headers";
          let line = Eio.Buf_read.line br |> String.trim in
          if line = "" then (content_len, chunked)
          else
            let lower = String.lowercase_ascii line in
            let next_len =
              if String.starts_with ~prefix:"content-length:" lower then
                int_of_string_opt (String.sub lower 15 (String.length lower - 15) |> String.trim)
              else content_len
            in
            let next_chunked =
              if String.starts_with ~prefix:"transfer-encoding:" lower && String.contains lower 'c' then
                let v = String.sub lower 18 (String.length lower - 18) |> String.trim in
                chunked || v = "chunked"
              else chunked
            in
            read_headers (count + 1) next_len next_chunked
        in
        let content_len, chunked = read_headers 0 None false in
        if not (String.starts_with ~prefix:"HTTP/1.1 200" status_line || String.starts_with ~prefix:"HTTP/1.0 200" status_line) then
          Error ("HTTP status: " ^ status_line)
        else
          let body =
            if chunked then decode_chunked br ~max_bytes:524288
            else
              match content_len with
              | Some n when n >= 0 && n <= 524288 -> Eio.Buf_read.take n br
              | Some _ -> failwith "Tracker Content-Length exceeds 512KB"
              | None ->
                  let raw = Eio.Buf_read.take_all br in
                  if String.length raw > 524288 then failwith "Tracker body exceeds 512KB" else raw
          in
          parse_bencode_body body)
  with
  | Eio.Time.Timeout -> Error "[READ] tracker did not send HTTP response in 4s"
  | exn -> Error ("[READ] " ^ Printexc.to_string exn)

let race_addrs ~clock fn addrs =
  let errs = ref [] in
  let tasks =
    List.mapi
      (fun idx addr () ->
        if idx > 0 then Eio.Time.sleep clock (0.15 *. float_of_int idx);
        match fn addr with
        | Ok _ as ok -> ok
        | Error e ->
            errs := e :: !errs;
            Eio.Time.sleep clock 5.0;
            Error e)
      addrs
  in
  match tasks with
  | [] -> Error "No addresses to dial"
  | _ -> (
      match Eio.Fiber.any tasks with
      | Ok _ as ok -> ok

      | Error e -> Error (String.concat " | " (e :: !errs)))

let dial_via_socks5 ~sw ~net ~clock (px : Socks5.proxy_config) ~dest_host ~dest_port =
  let paddrs = Eio.Time.with_timeout_exn clock 3.0 (fun () -> Eio.Net.getaddrinfo_stream ~service:(string_of_int px.port) net px.host) in
  match paddrs with
  | [] -> Error "SOCKS5 proxy DNS failed"
  | paddr :: _ -> (
      let pflow = Eio.Time.with_timeout_exn clock 4.0 (fun () -> Eio.Net.connect ~sw net paddr) in
      match Socks5.handshake_on_flow ~auth:px.auth ~dest_host ~dest_port pflow with
      | Ok () -> Ok (pflow :> Eio.Flow.two_way_ty Eio.Resource.t)
      | Error e -> Eio.Flow.close pflow; Error e)

let announce_http ?proxy ?(allow_private = false) ?(event = "started") ~net ~clock ~url ~info_hash_raw ~peer_id ~left () =
  let uri = Uri.of_string url in
  match (Uri.scheme uri, Uri.host uri) with
  | Some "http", Some host -> begin
      let port = match Uri.port uri with Some p -> p | None -> 80 in
      let path = Uri.path uri in
      if has_crlf host || has_crlf path || port <= 0 || port > 65535 then
        Error "Invalid HTTP tracker URL characters or port"
      else if is_forbidden_tracker ~allow_private host then Error ("[SSRF] blocked host " ^ host)
      else
        let req = build_http_request ~event ~host ~port ~path ~info_hash_raw ~peer_id ~left () in
        match proxy with
        | Some px -> (
            try
              Eio.Switch.run @@ fun sw ->
              match dial_via_socks5 ~sw ~net ~clock px ~dest_host:host ~dest_port:port with
              | Error e -> Error e
              | Ok flow -> Eio.Flow.copy_string req flow; read_http_stream ~clock flow
            with exn -> Error ("[SOCKS5 HTTP] " ^ Printexc.to_string exn))
        | None ->
            let addrs =
              try Eio.Time.with_timeout_exn clock 3.0 (fun () -> Eio.Net.getaddrinfo_stream ~service:(string_of_int port) net host)
              with _ -> []
            in
            if addrs = [] || List.exists (fun a -> is_forbidden_tracker ~allow_private (sockaddr_ip a)) addrs then
              Error ("[SSRF/DNS] blocked or failed for " ^ host)
            else
              race_addrs ~clock
                (fun addr ->
                  let label = Fmt.str "%a" Eio.Net.Sockaddr.pp addr in
                  Eio.Switch.run @@ fun sw ->
                  let conn_res =
                    try Ok (Eio.Time.with_timeout_exn clock 3.5 (fun () -> Eio.Net.connect ~sw net addr))
                    with
                    | Eio.Time.Timeout -> Error (Printf.sprintf "[CONNECT %s] timed out (3.5s)" label)
                    | exn -> Error (Printf.sprintf "[CONNECT %s] %s" label (Printexc.to_string exn))
                  in
                  match conn_res with
                  | Error e -> Error e
                  | Ok flow -> Eio.Flow.copy_string req flow; read_http_stream ~clock flow)
                addrs
    end
  | _ -> Error "HTTP tracker requires http:// scheme and host"
let rand_int32 () = Cstruct.BE.get_uint32 (Cstruct.of_string (Mirage_crypto_rng.generate 4)) 0

let announce_udp ?proxy ?(allow_private = false) ?(event = "started") ~net ~clock ~url ~info_hash_raw ~peer_id ~left () =
  if Option.is_some proxy then Error "UDP tracker disabled under SOCKS5 proxy to prevent IP leak"
  else
  let uri = Uri.of_string url in
  match (Uri.host uri, Uri.port uri) with
  | Some host, Some port when port > 0 && port <= 65535 ->
      let addrs =
        try Eio.Time.with_timeout_exn clock 3.0 (fun () -> Eio.Net.getaddrinfo_datagram ~service:(string_of_int port) net host)
        with _ -> []
      in
      if is_forbidden_tracker ~allow_private host || addrs = [] || List.exists (fun a -> is_forbidden_tracker ~allow_private (sockaddr_ip a)) addrs then
        Error ("[UDP SSRF/DNS] blocked or failed for " ^ host)
      else
        race_addrs ~clock
          (function
            | `Udp (ip, _) as target_addr -> (
                let label = Fmt.str "%a" Eio.Net.Sockaddr.pp target_addr in
                try
                  Eio.Time.with_timeout_exn clock 3.5 (fun () ->
                      Eio.Switch.run @@ fun sw ->
                      let family = Eio.Net.Ipaddr.fold ~v4:(fun _ -> `UdpV4) ~v6:(fun _ -> `UdpV6) ip in
                      let sock = Eio.Net.datagram_socket ~sw net family in
                      let tx_id = rand_int32 () in
                      let conn_req = Cstruct.create 16 in
                      Cstruct.BE.set_uint64 conn_req 0 0x41727101980L;
                      Cstruct.BE.set_uint32 conn_req 8 0l;
                      Cstruct.BE.set_uint32 conn_req 12 tx_id;
                      Eio.Net.send sock ~dst:target_addr [ conn_req ];
                      let conn_resp = Cstruct.create 64 in
                      let sender, len = Eio.Net.recv sock conn_resp in
                      if sender <> target_addr then Error "UDP connect source mismatch"
                      else if len < 16 then Error "Short UDP connect response"
                      else
                        let action = Cstruct.BE.get_uint32 conn_resp 0 in
                        let rx_tx = Cstruct.BE.get_uint32 conn_resp 4 in
                        let conn_id = Cstruct.BE.get_uint64 conn_resp 8 in
                        if action <> 0l || rx_tx <> tx_id then Error "UDP connect mismatch"
                        else begin
                          let ann_req = Cstruct.create 98 in
                          Cstruct.BE.set_uint64 ann_req 0 conn_id;
                          Cstruct.BE.set_uint32 ann_req 8 1l;
                          let tx2 = rand_int32 () in
                          Cstruct.BE.set_uint32 ann_req 12 tx2;
                          Cstruct.blit_from_string info_hash_raw 0 ann_req 16 20;
                          Cstruct.blit_from_string peer_id 0 ann_req 36 20;
                          Cstruct.BE.set_uint64 ann_req 56 0L;
                          Cstruct.BE.set_uint64 ann_req 64 left;
                          Cstruct.BE.set_uint64 ann_req 72 0L;
                          let ev_code = match event with "completed" -> 1l | "stopped" -> 3l | "started" -> 2l | _ -> 0l in
                          Cstruct.BE.set_uint32 ann_req 80 ev_code;
                          Cstruct.BE.set_uint32 ann_req 84 0l;
                          Cstruct.BE.set_uint32 ann_req 88 (rand_int32 ());
                          Cstruct.BE.set_uint32 ann_req 92 50l;
                          Cstruct.BE.set_uint16 ann_req 96 60006;
                          Eio.Net.send sock ~dst:target_addr [ ann_req ];
                          let ann_resp = Cstruct.create 4096 in
                          let sender2, alen = Eio.Net.recv sock ann_resp in
                          if sender2 <> target_addr then Error "UDP announce source mismatch"
                          else if alen < 20 then Error "Short UDP announce response"
                          else
                            let act2 = Cstruct.BE.get_uint32 ann_resp 0 in
                            let rx2 = Cstruct.BE.get_uint32 ann_resp 4 in
                            if act2 <> 1l || rx2 <> tx2 then Error "UDP announce mismatch"
                            else
                              let blob = Cstruct.to_string ~off:20 ~len:(alen - 20) ann_resp in
                              Ok (match family with `UdpV4 -> parse_compact_v4 blob | `UdpV6 -> parse_compact_v6 blob)
                        end)
                with
                | Eio.Time.Timeout -> Error (Printf.sprintf "[UDP %s] timed out (3.5s)" label)
                | exn -> Error (Printf.sprintf "[UDP %s] %s" label (Printexc.to_string exn)))
            | _ -> Error "Non-UDP address")
          addrs
  | _ -> Error "UDP tracker missing host or port"

let parse_tracker_response body =
  match Bencode.parse_bounded ~max_depth:6 ~max_bytes:524288 body with
  | Error e -> Error ("Tracker bencode err: " ^ e)
  | Ok (Bencode.Dict kvs) -> (
      match List.assoc_opt "failure reason" kvs with
      | Some (Bencode.Bytes msg) -> Error ("Tracker failure: " ^ msg)
      | _ -> Ok (extract_peers_from_dict kvs))
  | Ok _ -> Error "Tracker response not a dictionary"

let resolve_v4_v6_ips host =
  try
    Unix.getaddrinfo host "" [ Unix.AI_SOCKTYPE Unix.SOCK_STREAM ]
    |> List.filter_map (fun ai ->
           match ai.Unix.ai_addr with
           | Unix.ADDR_INET (inet, _) -> Some (Unix.string_of_inet_addr inet)
           | Unix.ADDR_UNIX _ -> None)
  with _ -> []

let announce_https ?proxy ?(allow_private = false) ?(event = "started") ~url ~info_hash_raw ~peer_id ~left () =
  let sep = if String.contains url '?' then "&" else "?" in
  let full_url =
    Printf.sprintf "%s%sinfo_hash=%s&peer_id=%s&port=60006&uploaded=0&downloaded=0&left=%Ld&compact=1%s"
      url sep (pct_encode_raw info_hash_raw) (pct_encode_raw peer_id) left (if event = "" then "" else "&event=" ^ pct_encode_raw event)
  in
  try
    Eio_unix.run_in_systhread (fun () ->
        let uri = Uri.of_string full_url in
        let host = Option.value ~default:"" (Uri.host uri) in
        let port = Option.value ~default:443 (Uri.port uri) in
        let resolved = if proxy <> None || host = "" then [] else resolve_v4_v6_ips host in
        let has_forbidden_ip = List.exists (is_forbidden_tracker ~allow_private) resolved in
        if Uri.scheme uri <> Some "https" || host = "" || has_crlf full_url || port <= 0 || port > 65535
           || is_forbidden_tracker ~allow_private host || (proxy = None && (resolved = [] || has_forbidden_ip))
        then
          Error ("SSRF or DNS blocked HTTPS tracker: " ^ host)
        else
          let extra =
            match proxy with
            | Some (px : Socks5.proxy_config) ->
                let auth_args = match px.auth with Socks5.No_auth -> [] | Socks5.User_pass { username; password } -> [ "--proxy-user"; username ^ ":" ^ password ] in
                [ "--socks5-hostname"; format_host_header px.host px.port ] @ auth_args
            | None -> (
                match resolved with
                | ip :: _ -> [ "--resolve"; format_curl_resolve host port ip ]
                | [] -> [])
          in
          let args = Array.of_list ([ "/usr/bin/curl"; "-fsS"; "--proto"; "=https"; "--max-redirs"; "0"; "--max-time"; "6" ] @ extra @ [ "--"; full_url ]) in
          let ic = Unix.open_process_args_in "/usr/bin/curl" args in
          let body = In_channel.input_all ic in
          match Unix.close_process_in ic with
          | Unix.WEXITED 0 ->
              if body = "" then Error "Empty HTTPS tracker response"
              else parse_tracker_response body
          | _ -> Error "HTTPS tracker curl request failed")
  with exn -> Error ("HTTPS tracker err: " ^ Printexc.to_string exn)
