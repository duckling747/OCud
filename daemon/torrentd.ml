open Torrent_core

let socket_path = "/tmp/torrentd.sock"

let start_peer_listener ~sw ~env engine port =
  try
    let peer_sock =
      Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:64 (`Tcp (Eio.Net.Ipaddr.V6.any, port))
    in
    Printf.printf "[torrentd] Dual-stack Peer Wire listener bound on [::]:%d\n%!" port;
    Eio.Fiber.fork ~sw (fun () ->
        while true do
          Eio.Net.accept_fork peer_sock ~sw
            ~on_error:(fun _ -> ())
            (fun flow addr ->
              let remote_addr = Format.asprintf "%a" Eio.Net.Sockaddr.pp addr in
              Engine.handle_inbound_peer ~clock:(Eio.Stdenv.clock env) engine ~remote_addr flow)
        done)
  with exn -> Printf.eprintf "[torrentd] Peer port %d bind note: %s\n%!" port (Printexc.to_string exn)

let handle_client ~sw ~env engine flow _addr =
  let reader = Eio.Buf_read.of_flow ~max_size:65536 flow in
  try
    while true do
      let line = Eio.Buf_read.line reader in
      (match String.split_on_char ' ' (String.trim line) with
      | [ "GET_STATE" ] -> ()
      | [ "PAUSE" ] -> Engine.toggle_pause engine
      | [ "ENC_CYCLE" ] -> Engine.cycle_encryption_policy engine
      | [ "NEXT" ] -> Engine.select_next engine 1
      | [ "PREV" ] -> Engine.select_next engine (-1)
      | [ "BAN"; ip ] -> Engine.ban_peer engine ip
      | [ "REMOVE" ] -> Engine.remove_selected_swarm engine
      | [ "LIMIT"; d; u ] -> (try Engine.set_rate_limits engine ~down_kbps:(int_of_string d) ~up_kbps:(int_of_string u) with _ -> ())
      | [ "BLOCKLIST"; "CLEAR" ] -> Engine.clear_blocklist engine
      | [ "BLOCKLIST"; "REPLACE"; path ] ->
          Engine.clear_blocklist engine;
          Engine.load_blocklist_file engine Eio.Path.(env#fs / path)
      | [ "BLOCKLIST"; path ] ->
          Engine.load_blocklist_file engine Eio.Path.(env#fs / path)
      | [ "PORT"; p ] -> (
          match int_of_string_opt p with
          | Some port when port >= 1024 && port <= 65535 ->
              Engine.set_listen_port engine port;
              start_peer_listener ~sw ~env engine port
          | _ -> ())
      | [ "SEQ"; "ON" ] -> Engine.set_sequential engine true
      | [ "SEQ"; "OFF" ] -> Engine.set_sequential engine false
      | [ "PROXY"; "OFF" ] -> Engine.set_proxy engine None
      | [ "PROXY"; h; p ] -> (try Engine.set_proxy engine (Some { Socks5.host = h; port = int_of_string p; auth = Socks5.No_auth }) with _ -> ())
      | [ "PROXY"; h; p; u; pw ] -> (try Engine.set_proxy engine (Some { Socks5.host = h; port = int_of_string p; auth = Socks5.User_pass { username = u; password = pw } }) with _ -> ())
      | [ "CREATE"; src; out; trk ] -> Engine.create_torrent_file engine ~source_path:src ~out_torrent:out ~tracker:trk
      | [ "RSS"; url; pat ] -> Eio.Fiber.fork ~sw (fun () -> Engine.poll_rss_url ~sw ~net:(Eio.Stdenv.net env) ~clock:(Eio.Stdenv.clock env) engine ~rss_url:url ~pattern:pat)
      | "MAGNET" :: rest -> Engine.add_magnet_async ~sw ~net:env#net ~clock:env#clock engine (String.concat " " rest)
      | "LOAD" :: rest ->
          let path_str = String.concat " " rest in
          let p = Eio.Path.(env#fs / path_str) in
          Engine.load_torrent_async ~sw ~net:env#net ~clock:env#clock engine p
      | _ -> ());
      let snap = Engine.snapshot engine in
      let payload = Ipc.encode_snapshot snap in
      let header = Printf.sprintf "%08d" (String.length payload) in
      Eio.Flow.copy_string (header ^ payload) flow
    done
  with End_of_file | Eio.Io _ -> ()

let () =
  Random.self_init ();
  (try Unix.unlink socket_path with Unix.Unix_error _ -> ());
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let download_dir = Eio.Path.(env#fs / "/tmp") in
  let engine = Engine.create ~download_dir in
  Engine.restore_session ~sw ~net:env#net ~clock:env#clock engine;
  Eio.Fiber.fork ~sw (fun () ->
      let gateways = [ "192.168.1.1"; "192.168.0.1"; "10.0.0.1"; "172.16.0.1" ] in
      let mapped =
        List.find_map
          (fun gw ->
            match Nat.try_natpmp_map ~net:env#net ~clock:env#clock ~gateway_ip:gw ~port:(Engine.listen_port engine) with
            | Ok ext -> Some (gw, ext)
            | Error _ -> None)
          gateways
      in
      match mapped with
      | Some (gw, ext) ->
          Printf.printf "[torrentd] NAT-PMP mapped external port %d -> %d via gateway %s\n%!" ext (Engine.listen_port engine) gw
      | None ->
          Printf.printf "[torrentd] NAT-PMP probe complete (no NAT-PMP gateway on standard LAN subnets)\n%!");


  start_peer_listener ~sw ~env engine (Engine.listen_port engine);

  let addr = `Unix socket_path in
  let listening_socket = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:16 addr in
  (try Unix.chmod socket_path 0o600 with _ -> ());
  Printf.printf "[torrentd] IPC listening on %s (mode 0600)\n%!" socket_path;

  Eio.Fiber.fork ~sw (fun () ->
      let clock = Eio.Stdenv.clock env in
      while true do
        Eio.Time.sleep clock 0.05;
        Engine.tick engine
      done);

  while true do
    Eio.Net.accept_fork listening_socket ~sw
      ~on_error:(fun exn -> Printf.eprintf "[torrentd] client err: %s\n%!" (Printexc.to_string exn))
      (handle_client ~sw ~env engine)
  done
