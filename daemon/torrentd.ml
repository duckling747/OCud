open Torrent_core

let default_socket_path () =
  let base =
    match Sys.getenv_opt "XDG_RUNTIME_DIR" with
    | Some d when d <> "" -> Filename.concat d "ocud"
    | _ ->
        let home = Option.value ~default:"/tmp" (Sys.getenv_opt "HOME") in
        Filename.concat (Filename.concat (Filename.concat home ".local") "state") "ocud"
  in
  let rec mkdir_p p =
    if p <> "" && p <> "/" && not (Sys.file_exists p) then begin
      mkdir_p (Filename.dirname p);
      try Unix.mkdir p 0o700 with Unix.Unix_error (Unix.EEXIST, _, _) -> ()
    end
  in
  mkdir_p base;
  (try Unix.chmod base 0o700 with _ -> ());
  Filename.concat base "torrentd.sock"

let socket_path = default_socket_path ()

let active_inbound_total = ref 0
let active_inbound_by_ip : (string, int) Hashtbl.t = Hashtbl.create 64
let max_inbound_total = 64
let max_inbound_per_ip = 2

let rec ensure_private_dir p =
  if p <> "" && p <> "/" && p <> "." then begin
    let st_opt = try Some (Unix.lstat p) with Unix.Unix_error _ -> None in
    match st_opt with
    | Some { Unix.st_kind = Unix.S_LNK; _ } ->
        failwith ("Security block: symlink detected at directory path " ^ p)
    | Some { Unix.st_kind = Unix.S_DIR; _ } -> ()
    | Some _ -> failwith ("Path exists and is not a directory: " ^ p)
    | None ->
        ensure_private_dir (Filename.dirname p);
        (try Unix.mkdir p 0o700 with Unix.Unix_error (Unix.EEXIST, _, _) -> ());
        (try Unix.chmod p 0o700 with _ -> ())
  end

let normalize_ip addr =
  let s =
    if String.starts_with ~prefix:"utp:" addr then String.sub addr 4 (String.length addr - 4)
    else addr
  in
  if String.length s > 0 && s.[0] = '[' then
    match String.index_opt s ']' with
    | Some i -> String.sub s 1 (i - 1)
    | None -> s
  else
    match String.rindex_opt s ':' with
    | Some i -> String.sub s 0 i
    | None -> s

let accept_inbound_guarded ~clock engine ~remote_addr flow =
  let ip = normalize_ip remote_addr in
  let ip_cnt = Option.value ~default:0 (Hashtbl.find_opt active_inbound_by_ip ip) in
  if !active_inbound_total >= max_inbound_total || ip_cnt >= max_inbound_per_ip then
    (try Eio.Flow.shutdown flow `All with _ -> ())
  else begin
    incr active_inbound_total;
    Hashtbl.replace active_inbound_by_ip ip (ip_cnt + 1);
    Fun.protect
      ~finally:(fun () ->
        decr active_inbound_total;
        let cur = Option.value ~default:1 (Hashtbl.find_opt active_inbound_by_ip ip) in
        if cur <= 1 then Hashtbl.remove active_inbound_by_ip ip
        else Hashtbl.replace active_inbound_by_ip ip (cur - 1);
        (try Eio.Flow.shutdown flow `All with _ -> ()))
      (fun () -> Engine.handle_inbound_peer ~clock engine ~remote_addr flow)
  end

let cancel_peer_listener = ref (fun () -> ())

let start_peer_listener ~sw ~env engine port =
  (!cancel_peer_listener) ();
  Eio.Fiber.fork ~sw (fun () ->
      try
        Eio.Switch.run (fun listener_sw ->
            cancel_peer_listener := (fun () -> try Eio.Switch.fail listener_sw Exit with _ -> ());
            let peer_sock =
              Eio.Net.listen env#net ~sw:listener_sw ~reuse_addr:true ~backlog:64 (`Tcp (Eio.Net.Ipaddr.V6.any, port))
            in
            Printf.printf "[torrentd] Dual-stack Peer Wire listener bound on [::]:%d (max_conn=%d, per_ip=%d)\n%!"
              port max_inbound_total max_inbound_per_ip;
            while true do
              Eio.Net.accept_fork peer_sock ~sw:listener_sw
                ~on_error:(fun _ -> ())
                (fun flow addr ->
                  let remote_addr = Format.asprintf "%a" Eio.Net.Sockaddr.pp addr in
                  accept_inbound_guarded ~clock:(Eio.Stdenv.clock env) engine ~remote_addr flow)
            done)
      with

      | Exit | Eio.Cancel.Cancelled _ -> ()
      | exn -> Printf.eprintf "[torrentd] Peer port %d bind note: %s\n%!" port (Printexc.to_string exn))

let handle_client ~sw ~env ~dl_path_str engine flow _addr =
  let reader = Eio.Buf_read.of_flow ~max_size:65536 flow in
  try
    while true do
      let tokens =
        let peek9 = Eio.Buf_read.peek reader in
        let is_framed =
          Cstruct.length peek9 >= 9
          && Cstruct.get_char peek9 0 = 'B'
          && (let len_hdr = Cstruct.to_string ~off:1 ~len:8 peek9 in
              String.for_all (fun c -> c >= '0' && c <= '9') len_hdr)
        in
        if is_framed then begin
          ignore (Eio.Buf_read.take 1 reader);
          let len_s = Eio.Buf_read.take 8 reader in
          match int_of_string_opt len_s with
          | Some n when n > 0 && n <= 65536 -> (
              match Ipc.decode_framed_cmd (Eio.Buf_read.take n reader) with
              | Ok xs -> xs
              | Error _ -> [])
          | _ -> []
        end else
          let line = Eio.Buf_read.line reader in
          String.split_on_char ' ' (String.trim line)
      in
      (match tokens with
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
      | [ "SUPERSEED"; "ON" ] -> Engine.set_super_seed engine true
      | [ "SUPERSEED"; "OFF" ] -> Engine.set_super_seed engine false
      | [ "RECHECK" ] -> Engine.recheck_swarm engine
      | [ "FILE_PRIO"; idx_s; pr_s ] -> (
          match int_of_string_opt idx_s with
          | Some idx ->
              let pr =
                match String.lowercase_ascii pr_s with

                | "skip" | "0" -> Scheduler.Skip
                | "high" | "2" -> Scheduler.High
                | _ -> Scheduler.Normal
              in
              Engine.set_file_priority engine ~file_index:idx pr
          | None -> ())
      | "DIR" :: rest ->
          let raw_dir = String.trim (String.concat " " rest) in
          if raw_dir <> "" then begin
            let expanded =
              if String.starts_with ~prefix:"~/" raw_dir then
                Filename.concat (Option.value ~default:"/tmp" (Sys.getenv_opt "HOME"))
                  (String.sub raw_dir 2 (String.length raw_dir - 2))
              else raw_dir
            in
            ensure_private_dir expanded;
            Engine.set_download_dir engine Eio.Path.(env#fs / expanded) expanded
          end
      | [ "PROXY"; "OFF" ] -> Engine.set_proxy engine None
      | [ "PROXY"; h; p ] -> (try Engine.set_proxy engine (Some { Socks5.host = h; port = int_of_string p; auth = Socks5.No_auth }) with _ -> ())
      | [ "PROXY"; h; p; u; pw ] -> (try Engine.set_proxy engine (Some { Socks5.host = h; port = int_of_string p; auth = Socks5.User_pass { username = u; password = pw } }) with _ -> ())
      | [ "CREATE"; src; out; trk ] ->
          let safe_out = Filename.concat dl_path_str (Filename.basename out) in
          Engine.create_torrent_file engine ~source_path:src ~out_torrent:safe_out ~tracker:trk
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
  Mirage_crypto_rng_unix.use_default ();
  (try Unix.unlink socket_path with Unix.Unix_error _ -> ());
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let cli_dir =
    let rec find_arg i =
      if i + 1 < Array.length Sys.argv then
        if Sys.argv.(i) = "--dir" || Sys.argv.(i) = "-d" then Some Sys.argv.(i + 1)
        else find_arg (i + 1)
      else None
    in
    find_arg 1
  in
  let dl_path_str =
    match cli_dir with
    | Some d when d <> "" -> d
    | _ -> (
        match Sys.getenv_opt "OCUD_DOWNLOAD_DIR" with
        | Some d when d <> "" -> d
        | _ ->
            let home = Option.value ~default:"/tmp" (Sys.getenv_opt "HOME") in
            Filename.concat (Filename.concat home "Downloads") "ocud")
  in
  (let rec mk p =
     if p <> "" && p <> "/" && not (Sys.file_exists p) then (
       mk (Filename.dirname p);
       try Unix.mkdir p 0o700 with Unix.Unix_error (Unix.EEXIST, _, _) -> ())
   in
   mk dl_path_str;
   try Unix.chmod dl_path_str 0o700 with _ -> ());
  let download_dir = Eio.Path.(env#fs / dl_path_str) in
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
  (try
     let dht_sock = Eio.Net.datagram_socket ~sw env#net (`Udp (Eio.Net.Ipaddr.V6.any, Engine.listen_port engine)) in
     Eio.Fiber.fork ~sw (fun () ->
         let buf = Cstruct.create 4096 in
         while true do
           try
             let sender, len = Eio.Net.recv dht_sock buf in
             let raw = Cstruct.to_string ~off:0 ~len buf in
             let sender_ip, sender_port =
               match sender with
               | `Udp (ip, pt) -> (Fmt.str "%a" Eio.Net.Ipaddr.pp ip, pt)
               | _ -> ("0.0.0.0", 0)
             in
             (match Utp.decode_packet raw with
             | Ok (syn_h, _) when syn_h.ptype = Utp.St_syn ->
                 Eio.Fiber.fork ~sw (fun () ->
                     match Utp.accept ~sw ~net:env#net ~clock:env#clock ~client_addr:sender ~syn_header:syn_h with
                     | Ok flow ->
                         let remote_addr = Printf.sprintf "utp:%s:%d" sender_ip sender_port in
                         accept_inbound_guarded ~clock:env#clock engine ~remote_addr flow
                     | Error _ -> ())
             | _ -> (
                 match Engine.handle_dht_packet ~sw ~net:env#net ~clock:env#clock engine ~sender_ip ~sender_port raw with
                 | Some reply -> Eio.Net.send dht_sock ~dst:sender [ Cstruct.of_string reply ]
                 | None -> ()))
           with _ -> ()
         done)
   with _ -> ());

  let addr = `Unix socket_path in
  let listening_socket = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:16 addr in
  (try Unix.chmod socket_path 0o600 with _ -> ());
  Printf.printf "[torrentd] Download dir: %s (mode 0700)\n[torrentd] IPC listening on %s (mode 0600)\n%!" dl_path_str socket_path;

  Eio.Fiber.fork ~sw (fun () ->
      let clock = Eio.Stdenv.clock env in
      while true do
        Eio.Time.sleep clock 0.05;
        Engine.tick engine
      done);

  while true do
    Eio.Net.accept_fork listening_socket ~sw
      ~on_error:(fun exn -> Printf.eprintf "[torrentd] client err: %s\n%!" (Printexc.to_string exn))
      (handle_client ~sw ~env ~dl_path_str engine)
  done
