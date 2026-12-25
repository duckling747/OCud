let resolve_target_url ~base_url ~file_name =
  if String.ends_with ~suffix:"/" base_url then base_url ^ file_name
  else base_url

let build_range_request ~host ~port ~path ~start_byte ~end_byte =
  let req_path = if path = "" then "/" else path in
  Printf.sprintf
    "GET %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: torrent-ml/0.1\r\nRange: bytes=%Ld-%Ld\r\nConnection: close\r\n\r\n"
    req_path host port start_byte end_byte

let fetch_https_range ?proxy ?resolve_pin ~full_url ~start_byte ~end_byte ~byte_length () =
  let range_str = Printf.sprintf "%Ld-%Ld" start_byte end_byte in
  let extra =
    match proxy with
    | Some (px : Socks5.proxy_config) ->
        let auth_args = match px.auth with Socks5.No_auth -> [] | Socks5.User_pass { username; password } -> [ "--proxy-user"; username ^ ":" ^ password ] in
        [ "--socks5-hostname"; Printf.sprintf "%s:%d" px.host px.port ] @ auth_args

    | None -> (match resolve_pin with Some pin -> [ "--resolve"; pin ] | None -> [])
  in
  let args = Array.of_list ([ "/usr/bin/curl"; "-fsS"; "--proto"; "=https"; "--max-redirs"; "0"; "--max-time"; "8"; "-r"; range_str ] @ extra @ [ "--"; full_url ]) in
  let ic = Unix.open_process_args_in "/usr/bin/curl" args in
  Fun.protect
    ~finally:(fun () -> ignore (Unix.close_process_in ic))
    (fun () ->
      let data = In_channel.input_all ic in
      if String.length data = byte_length then Ok data
      else Error (Printf.sprintf "HTTPS WebSeed short read (%d/%d)" (String.length data) byte_length))

let is_forbidden_host ~allow_private host =
  (not allow_private)
  && (String.lowercase_ascii host = "localhost"
     || Security.Blocklist.is_private_or_loopback_ip host)

let fetch_piece ?proxy ?(allow_private = false) ~net ~clock ~base_url ~file_name ~piece_index ~piece_length ~byte_length () =
  let full_url = resolve_target_url ~base_url ~file_name in
  let uri = Uri.of_string full_url in
  let start_byte = Int64.mul (Int64.of_int piece_index) (Int64.of_int piece_length) in
  let end_byte = Int64.sub (Int64.add start_byte (Int64.of_int byte_length)) 1L in
  match (Uri.scheme uri, Uri.host uri) with
  | Some _, Some host when is_forbidden_host ~allow_private host ->
      Error ("SSRF security block: private/loopback WebSeed host rejected: " ^ host)
  | Some "http", Some host -> (
      let port = match Uri.port uri with Some p -> p | None -> 80 in
      let req = build_range_request ~host ~port ~path:(Uri.path uri) ~start_byte ~end_byte in
      try
        Eio.Time.with_timeout_exn clock 8.0 (fun () ->
            Eio.Switch.run @@ fun sw ->
            let flow_res =
              match proxy with
              | Some (px : Socks5.proxy_config) -> (
                  match Eio.Net.getaddrinfo_stream ~service:(string_of_int px.port) net px.host with
                  | [] -> Error "SOCKS5 DNS failed"
                  | paddr :: _ ->
                      let pflow = Eio.Net.connect ~sw net paddr in
                      (match Socks5.handshake_on_flow ~auth:px.auth ~dest_host:host ~dest_port:port pflow with
                      | Ok () -> Ok (pflow :> Eio.Flow.two_way_ty Eio.Resource.t)
                      | Error e -> Eio.Flow.close pflow; Error e))
              | None -> (
                  match Eio.Net.getaddrinfo_stream ~service:(string_of_int port) net host with
                  | [] -> Error ("WebSeed DNS failed: " ^ host)
                  | addr :: _ ->
                      let resolved_str = Format.asprintf "%a" Eio.Net.Sockaddr.pp addr in
                      let resolved_ip = match String.rindex_opt resolved_str ':' with Some idx -> String.sub resolved_str 0 idx | None -> resolved_str in
                      if is_forbidden_host ~allow_private resolved_ip then Error ("SSRF DNS-rebinding block: resolved private IP " ^ resolved_ip)
                      else Ok (Eio.Net.connect ~sw net addr :> Eio.Flow.two_way_ty Eio.Resource.t))
            in
            match flow_res with
            | Error e -> Error e
            | Ok flow -> begin
                  Eio.Flow.copy_string req flow;
                  let br = Eio.Buf_read.of_flow ~max_size:(byte_length + 65536) flow in
                  let status = Eio.Buf_read.line br |> String.trim in
                  let rec skip_headers () =
                    let line = Eio.Buf_read.line br |> String.trim in
                    if line <> "" then skip_headers ()
                  in
                  skip_headers ();
                  if not (String.starts_with ~prefix:"HTTP/1.1 206" status || String.starts_with ~prefix:"HTTP/1.1 200" status || String.starts_with ~prefix:"HTTP/1.0 200" status) then
                    Error ("WebSeed HTTP status: " ^ status)
                  else
                    Ok (Eio.Buf_read.take byte_length br)
                end)
      with
      | Eio.Time.Timeout -> Error ("WebSeed timeout: " ^ host)
      | exn -> Error ("WebSeed err: " ^ Printexc.to_string exn))
  | Some "https", Some host -> (
      let port = match Uri.port uri with Some p -> p | None -> 443 in
      match proxy with
      | Some _ -> (
          try Eio_unix.run_in_systhread (fun () -> fetch_https_range ?proxy ~full_url ~start_byte ~end_byte ~byte_length ())
          with exn -> Error ("HTTPS WebSeed err: " ^ Printexc.to_string exn))
      | None ->
          let addrs = try Eio.Net.getaddrinfo_stream ~service:(string_of_int port) net host with _ -> [] in
          let ips = List.map (fun a -> let s = Format.asprintf "%a" Eio.Net.Sockaddr.pp a in match String.rindex_opt s ':' with Some i -> String.sub s 0 i | None -> s) addrs in
          if ips = [] || List.exists (is_forbidden_host ~allow_private) ips then Error ("SSRF block on HTTPS WebSeed host: " ^ host)
          else
            let pin = Printf.sprintf "%s:%d:%s" host port (List.hd ips) in
            try Eio_unix.run_in_systhread (fun () -> fetch_https_range ~resolve_pin:pin ~full_url ~start_byte ~end_byte ~byte_length ())
            with exn -> Error ("HTTPS WebSeed err: " ^ Printexc.to_string exn))
  | _ -> Error ("Invalid WebSeed URL: " ^ full_url)
