module Utp = Utp
module Creator = Creator
module V2 = V2
module Socks5 = Socks5
module Lsd = Lsd
module Nat = Nat
module Limiter = Limiter
module Resume = Resume
module Webseed = Webseed
module Magnet = Magnet
module Scheduler = Scheduler
module Security = Security
module Bencode = Bencode
module Metainfo = Metainfo
module Tracker = Tracker
module Dht = Dht
module Wire = Wire
module Storage = Storage

include Types
module Ipc = Ipc


module Engine = struct
  type swarm = {
    id : int;
    meta : Metainfo.t;
    mutable swarm_dir : Eio.Fs.dir_ty Eio.Path.t;
    total_mb : float;
    piece_states : piece_state array;
    scheduler : Scheduler.t;
    mutable paused : bool;
    mutable cancel_fn : unit -> unit;
    mutable status_msg : string;
    mutable peers : peer_info list;
    active_workers : (string, unit) Hashtbl.t;
    tried_addrs : (string, unit) Hashtbl.t;
    unchoked_uploaders : (string, unit) Hashtbl.t;
    mutable completed_announced : bool;
    mutable super_seed : bool;
    file_priorities : Scheduler.file_priority array;
    mutable diag_logged : int;
    mutable mse_diag_logged : int;
    mutable down_rate_kbps : float;
    mutable up_rate_kbps : float;
  }

  type t = {
    mutable download_dir : Eio.Fs.dir_ty Eio.Path.t;
    mutable peer_id : string;
    mutable next_id : int;
    mutable swarms : swarm list;
    mutable selected_id : int option;
    mutable blocklist : Security.Blocklist.t;
    mutable block_rules : string list;
    mutable session_paths : string list;
    mutable encryption_policy : Security.encryption_policy;
    mutable logs : string list;
    mutable tick : int;
    dial_sem : Eio.Semaphore.t;
    dht_table : Dht.routing_table;
    dht_secret : string;
    down_limiter : Limiter.bucket;
    up_limiter : Limiter.bucket;
    mutable proxy : Socks5.proxy_config option;
    mutable listen_port : int;
  }

  let sanitize_log_msg s =
    let clipped = if String.length s > 512 then String.sub s 0 512 ^ "..." else s in
    String.map (fun c -> let code = Char.code c in if code < 32 || code = 127 then ' ' else c) clipped

  let push_log t raw_msg =
    let msg = sanitize_log_msg raw_msg in
    let stamped = Printf.sprintf "[%05d] %s" t.tick msg in
    Printf.printf "%s\n%!" stamped;
    t.logs <- stamped :: (if List.length t.logs > 30 then List.filteri (fun i _ -> i < 30) t.logs else t.logs)

  let create ~download_dir =
    let rnd = Mirage_crypto_rng.generate 6 in
    let peer_id = "-OC0000-" ^ String.concat "" (List.init 6 (fun i -> Printf.sprintf "%02x" (Char.code rnd.[i]))) in
    let t = { download_dir; peer_id; next_id = 1; swarms = []; selected_id = None; blocklist = Security.Blocklist.empty; block_rules = []; session_paths = []; encryption_policy = Security.Require_encrypted; logs = []; tick = 0; dial_sem = Eio.Semaphore.make 48; dht_table = Dht.create_routing_table ~self_id:peer_id; dht_secret = Mirage_crypto_rng.generate 16; down_limiter = Limiter.create_bucket ~max_kbps:0; up_limiter = Limiter.create_bucket ~max_kbps:0; proxy = None; listen_port = 60006 } in
    (match Resume.load_security_state ~download_dir with
    | None -> ()
    | Some (pol, rules, port) ->
        t.encryption_policy <- pol;
        t.block_rules <- rules;
        t.listen_port <- port;
        let bl, _ = Security.Blocklist.load_rules (String.concat "\n" rules) in
        t.blocklist <- bl);
    push_log t ("Engine online (peer_id=" ^ peer_id ^ ")");
    push_log t "Press [C] -> type: load /tmp/arch.torrent";
    t

  let find_selected t = match t.selected_id with None -> None | Some id -> List.find_opt (fun s -> s.id = id) t.swarms
  let update_peer s addr fn = s.peers <- List.map (fun p -> if p.addr = addr then fn p else p) s.peers

  let append_peers_bounded s new_entries =
    let active_dl = List.filter (fun p -> p.down_kbps > 0.0 || p.up_kbps > 0.0) s.peers in
    let connected = List.filter (fun p -> p.rtt_ms > 0 && p.down_kbps = 0.0 && p.up_kbps = 0.0) s.peers in
    let other = List.filter (fun p -> p.rtt_ms = 0 && p.down_kbps = 0.0 && p.up_kbps = 0.0) s.peers in
    let combined = active_dl @ connected @ new_entries @ other in
    let max_peers = 200 in
    s.peers <- List.filteri (fun i _ -> i < max_peers) combined

  let resolve_stream_fast ~net ~clock ~host ~service ~port_num =
    match Ipaddr.of_string host with
    | Ok (Ipaddr.V4 v4) -> [ `Tcp (Eio.Net.Ipaddr.of_raw (Ipaddr.V4.to_octets v4), port_num) ]
    | Ok (Ipaddr.V6 v6) -> [ `Tcp (Eio.Net.Ipaddr.of_raw (Ipaddr.V6.to_octets v6), port_num) ]
    | Error _ -> Eio.Time.with_timeout_exn clock 3.0 (fun () -> Eio.Net.getaddrinfo_stream ~service net host)

  let dial_peer_racing ~sw ~net ~clock ~host ~service =
    let port_num = Option.value ~default:6881 (int_of_string_opt service) in
    let winner = ref None in
    let last_err = ref "timeout" in
    let exception Race_won in
    let try_tcp race_sw =
      try
        let addrs = resolve_stream_fast ~net ~clock ~host ~service ~port_num in
        match addrs with
        | [] -> last_err := "no tcp addr"
        | sa :: _ ->
            let f = Eio.Time.with_timeout_exn clock 2.2 (fun () -> Eio.Net.connect ~sw net sa) in
            if !winner = None then begin
              winner := Some (f :> Eio.Flow.two_way_ty Eio.Resource.t);
              Eio.Switch.fail race_sw Race_won
            end
      with
      | Eio.Cancel.Cancelled _ -> ()
      | exn -> last_err := "tcp: " ^ Printexc.to_string exn
    in
    let try_utp race_sw =
      try
        Eio.Time.sleep clock 0.35;
        match Utp.connect ~sw ~net ~clock ~host ~port:port_num with
        | Ok flow ->
            if !winner = None then begin
              winner := Some flow;
              Eio.Switch.fail race_sw Race_won
            end
        | Error e -> last_err := "utp: " ^ e
      with
      | Eio.Cancel.Cancelled _ -> ()
      | exn -> last_err := "utp: " ^ Printexc.to_string exn
    in
    (try
       Eio.Switch.run (fun race_sw ->
           Eio.Fiber.fork ~sw:race_sw (fun () -> try_tcp race_sw);
           Eio.Fiber.fork ~sw:race_sw (fun () -> try_utp race_sw))
     with _ -> ());
    match !winner with
    | Some flow -> flow
    | None -> failwith ("Both TCP and uTP failed (" ^ !last_err ^ ")")

  let parse_host_port addr =
    match String.rindex_opt addr ':' with
    | None -> None
    | Some idx ->
        let h = String.sub addr 0 idx in
        let host = if String.length h >= 2 && h.[0] = '[' && h.[String.length h - 1] = ']' then String.sub h 1 (String.length h - 2) else h in
        Some (host, String.sub addr (idx + 1) (String.length addr - idx - 1))

  let ban_ip_rule t rule =
    match Security.Blocklist.add_rule t.blocklist rule with
    | Ok bl ->
        t.blocklist <- bl;
        let next_rules = rule :: t.block_rules in
        t.block_rules <- (if List.length next_rules <= 10000 then next_rules else List.filteri (fun i _ -> i < 10000) next_rules);
        Resume.save_security_state ~download_dir:t.download_dir ~policy:t.encryption_policy ~rules:t.block_rules ~listen_port:t.listen_port ();
        List.iter (fun s -> s.peers <- List.filter (fun p -> not (Security.Blocklist.is_blocked_endpoint bl p.addr)) s.peers) t.swarms;
        push_log t ("SEC: Blocked CIDR/IP rule: " ^ rule)
    | Error _ -> ()

  let rec run_peer_worker ~net ~clock t s addr =
    match parse_host_port addr with
    | None -> ()
    | Some (host, service) -> (
        try
          Eio.Switch.run @@ fun sw ->
          let t0 = Unix.gettimeofday () in
          Eio.Semaphore.acquire t.dial_sem;
          let hs_res_opt =
            Fun.protect
              ~finally:(fun () -> Eio.Semaphore.release t.dial_sem)
              (fun () ->
                let flow_opt =
                  match t.proxy with
                  | None -> Some (dial_peer_racing ~sw ~net ~clock ~host ~service)
                  | Some px -> (
                      let paddrs = Eio.Time.with_timeout_exn clock 3.0 (fun () -> Eio.Net.getaddrinfo_stream ~service:(string_of_int px.port) net px.host) in
                      match paddrs with
                      | [] -> None
                      | paddr :: _ ->
                          let pflow = Eio.Time.with_timeout_exn clock 4.0 (fun () -> Eio.Net.connect ~sw net paddr) in
                          let dport = Option.value ~default:6881 (int_of_string_opt service) in
                          (match Socks5.handshake_on_flow ~auth:px.auth ~dest_host:host ~dest_port:dport pflow with
                          | Ok () -> Some (pflow :> Eio.Flow.two_way_ty Eio.Resource.t)
                          | Error e -> Eio.Flow.close pflow; failwith e))
                in
                match flow_opt with
                | None -> None
                | Some flow ->
                    let res =
                      match
                        Eio.Time.with_timeout_exn clock 5.0 (fun () ->
                            Wire.negotiate_outbound ~policy:t.encryption_policy ~info_hash_raw:s.meta.info_hash_raw ~peer_id:t.peer_id flow)
                      with
                      | Ok _ as ok -> ok
                      | Error _ when t.encryption_policy = Security.Prefer_encrypted && t.proxy = None ->
                          let flow2 = dial_peer_racing ~sw ~net ~clock ~host ~service in
                          Eio.Time.with_timeout_exn clock 5.0 (fun () ->
                              Wire.negotiate_outbound ~policy:Security.Allow_plaintext ~info_hash_raw:s.meta.info_hash_raw ~peer_id:t.peer_id flow2)
                      | Error _ as err -> err
                    in
                    Some res)
          in
          match hs_res_opt with
          | None -> ()
          | Some hs_res ->
              let rtt_ms = int_of_float ((Unix.gettimeofday () -. t0) *. 1000.0) in
              (match hs_res with
              | Error e ->
                  if s.mse_diag_logged < 40 then begin
                    s.mse_diag_logged <- s.mse_diag_logged + 1;
                    push_log t (Printf.sprintf "#%d MSE drop %s: %s" s.id addr e)
                  end;
                  update_peer s addr (fun p -> { p with client = "sec-drop: " ^ e })
              | Ok (ch, remote_id, cipher_label) ->
                  if String.equal remote_id t.peer_id then failwith "Self-connection ignored";
                  let client_name = Wire.decode_client_name remote_id in
                  update_peer s addr (fun p -> { p with client = client_name; cipher = cipher_label; rtt_ms });
                  push_log t (Printf.sprintf "#%d [%s] Handshake OK <- %s (%s, %dms)" s.id cipher_label addr client_name rtt_ms);
                  let connected_cnt = List.length (List.filter (fun p -> p.rtt_ms > 0) s.peers) in
                  if Array.for_all ((=) Missing) s.piece_states then
                    s.status_msg <- Printf.sprintf "CONNECTED (%d PEERS) - WAITING UNCHOKE" connected_cnt;
                  let has_any = Array.exists (fun st -> st = Verified) s.piece_states in
                  if has_any then Wire.send_msg ch (Wire.Bitfield (Wire.encode_bitfield s.piece_states))
                  else Wire.send_msg ch Wire.HaveNone;
                  Wire.send_msg ch Wire.Interested;
                  let peer_bf = ref "" in
                  let peer_all = ref false in
                  let peer_unchoked = ref false in
                  let extra_have = Hashtbl.create 32 in
                  let peer_has idx = !peer_all || Wire.bitfield_has_piece !peer_bf idx || Hashtbl.mem extra_have idx in
                  let rec maybe_download () =
                    if !peer_unchoked && not s.paused then begin
                      match Scheduler.pick_rarest_piece s.scheduler ~states:s.piece_states ~peer_has with
                      | None -> ()
                      | Some pidx ->
                          let plen = Scheduler.piece_byte_size s.scheduler pidx in
                          let piece_buf = Bytes.create plen in
                          let plan = Scheduler.make_block_plan s.scheduler ~piece_index:pidx ~block_size:16384 in
                          let pending = ref plan in
                          let in_flight = ref 0 in
                          let received = ref 0 in
                          let total_blocks = List.length plan in
                          let t_piece0 = Unix.gettimeofday () in
                          let fill_pipeline () =
                            while !in_flight < 16 && !pending <> [] do
                              match !pending with
                              | req :: rest ->
                                  pending := rest;
                                  incr in_flight;
                                  Wire.send_msg ch (Wire.Request { index = req.piece_index; begin_off = req.begin_off; length = req.length })
                              | _ -> ()
                            done
                          in
                          let exception Piece_aborted_soft in
                          (try
                             fill_pipeline ();
                             while !received < total_blocks do
                               match Eio.Time.with_timeout_exn clock 10.0 (fun () -> Wire.read_msg ch) with
                               | Ok (Wire.Piece { index; begin_off; block }) when index = pidx && begin_off >= 0 && begin_off + String.length block <= plen ->
                                   Bytes.blit_string block 0 piece_buf begin_off (String.length block);
                                   decr in_flight;
                                   incr received;
                                   let delay = Limiter.acquire_delay ~now:(Unix.gettimeofday ()) t.down_limiter ~bytes:(String.length block) in
                                   if delay > 0.0 then Eio.Time.sleep clock delay;
                                   if s.piece_states.(pidx) = Verified then begin
                                     List.iter
                                       (fun req ->
                                         Wire.send_msg ch (Wire.Cancel { index = req.Scheduler.piece_index; begin_off = req.Scheduler.begin_off; length = req.Scheduler.length }))
                                       !pending;
                                     raise Piece_aborted_soft
                                   end;
                                   let elapsed = max 0.005 (Unix.gettimeofday () -. t_piece0) in
                                   let cur_kbps = float_of_int (!received * 16384) /. 1024.0 /. elapsed in
                                   update_peer s addr (fun p -> { p with down_kbps = cur_kbps });
                                   s.down_rate_kbps <- cur_kbps;
                                   let active, rest = List.partition (fun p -> p.down_kbps > 0.0 || p.up_kbps > 0.0) s.peers in
                                   s.peers <- active @ rest;
                                   fill_pipeline ()
                               | Ok Wire.Choke ->
                                   peer_unchoked := false;
                                   raise Piece_aborted_soft
                               | Ok (Wire.RejectRequest _) ->
                                   raise Piece_aborted_soft
                               | Error e -> failwith e
                               | Ok _ -> ()
                             done;
                             let dt = max 0.001 (Unix.gettimeofday () -. t_piece0) in
                             let kbps = float_of_int plen /. 1024.0 /. dt in
                             update_peer s addr (fun p -> { p with down_kbps = kbps });
                             s.down_rate_kbps <- kbps;
                             let full_data = Bytes.unsafe_to_string piece_buf in
                             (match
                               Storage.write_verified_piece ~download_dir:s.swarm_dir ~files:s.meta.files ~file_name:s.meta.name
                                 ~piece_length:s.meta.piece_length ~piece_index:pidx
                                 ~expected_sha1_raw:s.meta.piece_hashes.(pidx) ~data:full_data ()
                             with
                             | Ok () ->
                                 s.piece_states.(pidx) <- Verified;
                                 Resume.save_swarm_resume ~download_dir:s.swarm_dir ~info_hash_hex:s.meta.info_hash_hex ~piece_states:s.piece_states;
                                 let done_cnt = Array.fold_left (fun a x -> if x = Verified then a + 1 else a) 0 s.piece_states in
                                 let tot_p = Array.length s.piece_states in
                                 if done_cnt = tot_p && not s.completed_announced then begin
                                   s.completed_announced <- true;
                                   s.status_msg <- "SEEDING (100% VERIFIED)";
                                   push_log t (Printf.sprintf "#%d Swarm 100%% COMPLETE — sending event=completed to trackers" s.id);
                                   List.iter
                                     (fun url ->
                                       if String.starts_with ~prefix:"udp://" url then
                                         ignore (Tracker.announce_udp ?proxy:t.proxy ~event:"completed" ~net ~clock ~url ~info_hash_raw:s.meta.info_hash_raw ~peer_id:t.peer_id ~left:0L ())
                                       else if String.starts_with ~prefix:"http://" url then
                                         ignore (Tracker.announce_http ?proxy:t.proxy ~event:"completed" ~net ~clock ~url ~info_hash_raw:s.meta.info_hash_raw ~peer_id:t.peer_id ~left:0L ())
                                       else if String.starts_with ~prefix:"https://" url then
                                         ignore (Tracker.announce_https ?proxy:t.proxy ~event:"completed" ~url ~info_hash_raw:s.meta.info_hash_raw ~peer_id:t.peer_id ~left:0L ()))
                                     s.meta.trackers
                                 end else
                                   s.status_msg <- Printf.sprintf "DOWNLOADING (%d/%d)" done_cnt tot_p;
                                 push_log t (Printf.sprintf "#%d Rarest Piece #%d VERIFIED (%.0f KB/s)" s.id pidx kbps);
                                 maybe_download ()
                             | Error err ->
                                 s.piece_states.(pidx) <- Missing;
                                 push_log t (Printf.sprintf "#%d %s — AUTO-BANNING %s" s.id err addr);
                                 ban_ip_rule t addr)
                           with
                           | Piece_aborted_soft ->
                               if s.piece_states.(pidx) = Requested then s.piece_states.(pidx) <- Missing
                           | exn ->
                               if s.piece_states.(pidx) = Requested then s.piece_states.(pidx) <- Missing;
                               raise exn)
                    end
                  in                  Eio.Fiber.fork ~sw (fun () ->
                      try
                        while not s.paused do
                          Eio.Time.sleep clock 25.0;
                          Wire.send_msg ch Wire.KeepAlive
                        done
                      with _ -> ());
                  Fun.protect
                    ~finally:(fun () -> Scheduler.on_peer_disconnect s.scheduler ~bitfield:!peer_bf ~extra_have)
                    (fun () ->
                      while (not s.paused) && (cipher_label <> "TCP/BEP3" || t.encryption_policy <> Security.Require_encrypted) do
                        match Eio.Time.with_timeout_exn clock 90.0 (fun () -> Wire.read_msg ch) with
                        | Error e -> failwith e
                        | Ok Wire.KeepAlive -> ()
                        | Ok Wire.Choke -> peer_unchoked := false
                        | Ok Wire.HaveAll ->
                            peer_all := true;
                            for i = 0 to Array.length s.piece_states - 1 do
                              Scheduler.on_have s.scheduler ~piece_index:i
                            done;
                            Wire.send_msg ch Wire.Interested;
                            maybe_download ()
                        | Ok Wire.HaveNone -> peer_all := false
                        | Ok (Wire.Extended { ext_id; payload }) when ext_id > 0 && not s.meta.is_private ->
                            let pex_peers = Wire.parse_pex_payload payload in
                            if pex_peers <> [] then begin
                              let valid = List.filter (fun ep -> not (Security.Blocklist.is_blocked_endpoint t.blocklist ep)) pex_peers in
                              List.iter
                                (fun ep ->
                                  if not (Hashtbl.mem s.active_workers ep || List.exists (fun p -> p.addr = ep) s.peers) then begin
                                    Hashtbl.add s.active_workers ep ();
                                    append_peers_bounded s [ { addr = ep; client = "PEX-connecting..."; cipher = "PEX/BEP11"; down_kbps = 0.0; up_kbps = 0.0; rtt_ms = 0 } ];
                                    Eio.Fiber.fork ~sw (fun () ->
                                        Fun.protect
                                          ~finally:(fun () -> Hashtbl.remove s.active_workers ep)
                                          (fun () -> run_peer_worker ~net ~clock t s ep))
                                  end)
                                valid
                            end
                        | Ok (Wire.Bitfield bf) ->
                            peer_bf := bf;
                            Scheduler.on_bitfield s.scheduler ~bitfield:bf;
                            Wire.send_msg ch Wire.Interested;
                            maybe_download ()
                        | Ok (Wire.Have idx) ->
                            if idx >= 0 && idx < Array.length s.piece_states && not (Hashtbl.mem extra_have idx) then begin
                              Hashtbl.add extra_have idx ();
                              Scheduler.on_have s.scheduler ~piece_index:idx
                            end;
                            maybe_download ()
                        | Ok Wire.Unchoke ->
                            peer_unchoked := true;
                            push_log t (Printf.sprintf "#%d [%s] UNCHOKED by %s — requesting rarest piece..." s.id cipher_label addr);
                            maybe_download ()
                        | Ok _ -> ()
                      done))
        with
        | Eio.Cancel.Cancelled _ as exn -> raise exn
        | exn ->
            let msg = Printexc.to_string exn in
            if s.diag_logged < 6 then begin
              s.diag_logged <- s.diag_logged + 1;
              push_log t (Printf.sprintf "#%d Peer %s failed: %s" s.id addr msg)
            end;
            update_peer s addr (fun p -> if p.down_kbps = 0.0 then { p with client = "err: " ^ msg } else p))

  and add_discovered_peers ~sw ~net ~clock t s ~client ~cipher addrs =
    let is_ipv6 ep = String.length ep > 0 && ep.[0] = '[' in
    let ordered_addrs =
      let v4, v6 = List.partition (fun ep -> not (is_ipv6 ep)) addrs in
      v4 @ v6
    in
    let new_peers =
      List.filter_map
        (fun addr -> if Security.Blocklist.is_blocked_endpoint t.blocklist addr || Hashtbl.mem s.tried_addrs addr || List.exists (fun p -> p.addr = addr) s.peers then None else (Hashtbl.add s.tried_addrs addr (); Some { addr; client; cipher; down_kbps = 0.0; up_kbps = 0.0; rtt_ms = 0 }))
        ordered_addrs
    in
    append_peers_bounded s new_peers;
    if Hashtbl.length s.active_workers = 0 then s.status_msg <- Printf.sprintf "SWARM READY (%d PEERS)" (List.length s.peers);
    List.iter
      (fun p ->
        if not (Hashtbl.mem s.active_workers p.addr) then begin
          Hashtbl.add s.active_workers p.addr ();
          Eio.Fiber.fork ~sw (fun () ->
              Fun.protect
                ~finally:(fun () -> Hashtbl.remove s.active_workers p.addr)
                (fun () -> run_peer_worker ~net ~clock t s p.addr))
        end)
      new_peers

  let run_webseed_worker ~net ~clock t s base_url =
    let ws_addr = "webseed:" ^ Uri.host_with_default ~default:base_url (Uri.of_string base_url) in
    let rec loop () =
      if not s.paused then begin
        match Scheduler.pick_rarest_piece s.scheduler ~states:s.piece_states ~peer_has:(fun _ -> true) with
        | None -> ()
        | Some pidx ->
            let plen = Scheduler.piece_byte_size s.scheduler pidx in
            let t0 = Unix.gettimeofday () in
            (match Webseed.fetch_piece ?proxy:t.proxy ~net ~clock ~base_url ~file_name:s.meta.name ~piece_index:pidx ~piece_length:s.meta.piece_length ~byte_length:plen () with
            | Error _ ->
                s.piece_states.(pidx) <- Missing
            | Ok data -> (
                let dt = max 0.001 (Unix.gettimeofday () -. t0) in
                let kbps = float_of_int plen /. 1024.0 /. dt in
                match
                  Storage.write_verified_piece ~download_dir:s.swarm_dir ~files:s.meta.files ~file_name:s.meta.name
                    ~piece_length:s.meta.piece_length ~piece_index:pidx
                    ~expected_sha1_raw:s.meta.piece_hashes.(pidx) ~data ()
                with
                | Ok () ->
                    s.piece_states.(pidx) <- Verified;
                                       Resume.save_swarm_resume ~download_dir:s.swarm_dir ~info_hash_hex:s.meta.info_hash_hex ~piece_states:s.piece_states;
                    update_peer s ws_addr (fun p -> { p with down_kbps = kbps });
                    s.down_rate_kbps <- kbps;
                    let done_cnt = Array.fold_left (fun a x -> if x = Verified then a + 1 else a) 0 s.piece_states in
                    s.status_msg <- Printf.sprintf "DOWNLOADING (%d/%d)" done_cnt (Array.length s.piece_states);
                    push_log t (Printf.sprintf "#%d WebSeed Piece #%d SHA-1 VERIFIED (%.0f KB/s)" s.id pidx kbps);
                    loop ()
                | Error err ->
                    s.piece_states.(pidx) <- Missing;
                    push_log t (Printf.sprintf "#%d WebSeed %s" s.id err)))
      end
    in
    loop ()

  let load_torrent_async ?(allow_private = false) ?(enable_dht = true) ~sw ~net ~clock t torrent_path =
    Eio.Fiber.fork ~sw (fun () ->
        try
          let raw = Eio.Path.load torrent_path in
        let base_tor = Filename.basename (snd torrent_path) in
        let persisted_path = Eio.Path.(t.download_dir / base_tor) in
        (try Eio.Path.save ~create:(`Or_truncate 0o644) persisted_path raw with _ -> ());
        let path_str = snd persisted_path in
        if not (List.mem path_str t.session_paths) then begin
          t.session_paths <- t.session_paths @ [ path_str ];
          Resume.save_session_torrents ~download_dir:t.download_dir ~torrent_paths:t.session_paths
        end;
          match Metainfo.parse_torrent raw with
          | Error err -> push_log t ("LOAD ERR: " ^ err)
          | Ok meta ->
              let id = t.next_id in
              t.next_id <- id + 1;
              let total_mb = Int64.to_float meta.total_length /. 1048576.0 in
              let num_p = Array.length meta.piece_hashes in
              let scheduler = Scheduler.create ~num_pieces:num_p ~piece_length:meta.piece_length ~total_length:meta.total_length in
              let s = { id; meta; swarm_dir = t.download_dir; total_mb; piece_states = (match Resume.load_swarm_resume ~download_dir:t.download_dir ~info_hash_hex:meta.info_hash_hex ~expected_len:num_p with Some st -> st | None -> Array.make num_p Missing); scheduler; paused = false; cancel_fn = (fun () -> ()); status_msg = "DISCOVERING PEERS..."; peers = []; active_workers = Hashtbl.create 32; tried_addrs = Hashtbl.create 512; unchoked_uploaders = Hashtbl.create 16; completed_announced = false; super_seed = false; file_priorities = Array.make (max 1 (List.length meta.files)) Scheduler.Normal; diag_logged = 0; mse_diag_logged = 0; down_rate_kbps = 0.0; up_rate_kbps = 0.0 } in
              t.swarms <- t.swarms @ [ s ];
              t.selected_id <- Some id;
              push_log t (Printf.sprintf "#%d Loaded %s (%.1f MB, %d KB/piece, %d webseeds)" id meta.name total_mb (meta.piece_length / 1024) (List.length meta.webseeds));
              Eio.Switch.run (fun swarm_sw ->
                  s.cancel_fn <- (fun () -> try Eio.Switch.fail swarm_sw Exit with _ -> ());
                  let sw = swarm_sw in
              let http_seeds = List.filter (fun u -> String.starts_with ~prefix:"https://" u || String.starts_with ~prefix:"http://" u) meta.webseeds in
              List.iteri
                (fun idx base_url ->
                  if idx < 4 then begin
                    let ws_addr = "webseed:" ^ Uri.host_with_default ~default:base_url (Uri.of_string base_url) in
                    s.peers <- s.peers @ [ { addr = ws_addr; client = "BEP19-WebSeed"; cipher = "TLS/HTTPS"; down_kbps = 0.0; up_kbps = 0.0; rtt_ms = 0 } ];
                    Eio.Fiber.fork ~sw (fun () -> run_webseed_worker ~net ~clock t s base_url)
                  end)
                http_seeds;
              Eio.Fiber.both
                (fun () ->
                  Eio.Fiber.List.iter
                    (fun url ->
                      let res =
                        if String.starts_with ~prefix:"udp://" url then Tracker.announce_udp ?proxy:t.proxy ~net ~clock ~url ~info_hash_raw:meta.info_hash_raw ~peer_id:t.peer_id ~left:meta.total_length ()
                        else if String.starts_with ~prefix:"http://" url then Tracker.announce_http ?proxy:t.proxy ~allow_private ~net ~clock ~url ~info_hash_raw:meta.info_hash_raw ~peer_id:t.peer_id ~left:meta.total_length ()
                        else if String.starts_with ~prefix:"https://" url then Tracker.announce_https ?proxy:t.proxy ~url ~info_hash_raw:meta.info_hash_raw ~peer_id:t.peer_id ~left:meta.total_length ()
                        else Error "Unsupported tracker scheme"
                      in
                      match res with
                      | Error e -> push_log t (Printf.sprintf "#%d Tracker err: %s" id e)
                      | Ok addrs -> add_discovered_peers ~sw ~net ~clock t s ~client:"connecting..." ~cipher:"TCP/BEP3" addrs)
                    (if meta.trackers <> [] then meta.trackers
                     else [ "udp://tracker.opentrackr.org:1337/announce"; "udp://open.stealth.si:80/announce"; "udp://tracker.torrent.eu.org:451/announce" ]))
                (fun () ->
                  if enable_dht && (not meta.is_private) && t.proxy = None then begin
                    let dht_peers = Dht.find_peers ~net ~clock ~announce_port:t.listen_port ~info_hash_raw:meta.info_hash_raw ~log:(fun msg -> push_log t (Printf.sprintf "#%d %s" id msg)) () in
                    push_log t (Printf.sprintf "#%d DHT finished: %d peers" id (List.length dht_peers));
                    add_discovered_peers ~sw ~net ~clock t s ~client:"connecting..." ~cipher:"DHT/BEP5" dht_peers
                  end);
              let trk_urls =
                if meta.trackers <> [] then meta.trackers
                else [ "udp://tracker.opentrackr.org:1337/announce"; "udp://open.stealth.si:80/announce"; "udp://tracker.torrent.eu.org:451/announce" ]
              in
              while (not s.paused) && Array.exists (fun st -> st <> Verified) s.piece_states do
                for _ = 1 to 12 do
                  if (not s.paused) && Array.exists (fun st -> st <> Verified) s.piece_states then
                    Eio.Time.sleep clock 1.0
                done;
                let incomplete = Array.exists (fun st -> st <> Verified) s.piece_states in
                let live_cnt = List.length (List.filter (fun p -> p.rtt_ms > 0) s.peers) in
                if incomplete && live_cnt = 0 && t.encryption_policy = Security.Require_encrypted && Hashtbl.length s.active_workers = 0 then
                  s.status_msg <- "STRICT MSE: NO ENCRYPTED SEEDERS (TRY PREFER)";
                if incomplete && Hashtbl.length s.active_workers = 0 && live_cnt = 0 then Hashtbl.clear s.tried_addrs;
                if incomplete && (Hashtbl.length s.active_workers < 8 || live_cnt < 2) && not s.paused then begin
                  Eio.Fiber.List.iter
                    (fun url ->
                      let res =
                        if String.starts_with ~prefix:"udp://" url then Tracker.announce_udp ?proxy:t.proxy ~net ~clock ~url ~info_hash_raw:meta.info_hash_raw ~peer_id:t.peer_id ~left:meta.total_length ()
                        else if String.starts_with ~prefix:"http://" url then Tracker.announce_http ?proxy:t.proxy ~allow_private ~net ~clock ~url ~info_hash_raw:meta.info_hash_raw ~peer_id:t.peer_id ~left:meta.total_length ()
                        else if String.starts_with ~prefix:"https://" url then Tracker.announce_https ?proxy:t.proxy ~url ~info_hash_raw:meta.info_hash_raw ~peer_id:t.peer_id ~left:meta.total_length ()
                        else Error "Unsupported"
                      in
                      match res with
                      | Ok addrs -> add_discovered_peers ~sw ~net ~clock t s ~client:"connecting..." ~cipher:"TRK/REANN" addrs
                      | Error _ -> ())
                    trk_urls;
                  if enable_dht && (not meta.is_private) && t.proxy = None && t.encryption_policy = Security.Require_encrypted then begin
                    let more_dht = Dht.find_peers ~net ~clock ~announce_port:t.listen_port ~info_hash_raw:meta.info_hash_raw ~log:(fun _ -> ()) () in
                    add_discovered_peers ~sw ~net ~clock t s ~client:"connecting..." ~cipher:"DHT/REANN" more_dht
                  end
                end
              done)
        with

        | Exit | Eio.Cancel.Cancelled _ -> ()
        | exn -> push_log t ("File err: " ^ Printexc.to_string exn))


  let dial_peer_proxy_aware ~sw ~net ~clock t ~host ~service =
    match t.proxy with
    | None -> dial_peer_racing ~sw ~net ~clock ~host ~service
    | Some px -> (
        let paddrs = Eio.Time.with_timeout_exn clock 3.0 (fun () -> Eio.Net.getaddrinfo_stream ~service:(string_of_int px.port) net px.host) in
        match paddrs with
        | [] -> failwith "SOCKS5 proxy DNS failed"
        | paddr :: _ ->
            let pflow = Eio.Time.with_timeout_exn clock 4.0 (fun () -> Eio.Net.connect ~sw net paddr) in
            let dport = Option.value ~default:6881 (int_of_string_opt service) in
            (match Socks5.handshake_on_flow ~auth:px.auth ~dest_host:host ~dest_port:dport pflow with
            | Ok () -> (pflow :> Eio.Flow.two_way_ty Eio.Resource.t)
            | Error e -> Eio.Flow.close pflow; failwith e))

  let fetch_ut_metadata_from_peer ~net ~clock t ~info_hash_raw ~expected_hex addr =
    if Security.Blocklist.is_blocked_endpoint t.blocklist addr then None
    else
    match parse_host_port addr with
    | None -> None
    | Some (host, service) -> (
        try
          Eio.Switch.run @@ fun sw ->
          let hs_attempt pol =
            let f = dial_peer_proxy_aware ~sw ~net ~clock t ~host ~service in
            Eio.Time.with_timeout_exn clock 4.0 (fun () -> Wire.negotiate_outbound ~policy:pol ~info_hash_raw ~peer_id:t.peer_id f)
          in
          (
              let hs_res =
                match hs_attempt t.encryption_policy with
                | Ok _ as ok -> ok
                | Error _ when t.encryption_policy = Security.Prefer_encrypted -> hs_attempt Security.Allow_plaintext
                | Error _ as err -> err
              in
              match hs_res with
              | Error _ -> None
              | Ok (ch, _rid, _cipher) ->
                  let ext_hs = Bencode.encode (Bencode.Dict [ ("m", Bencode.Dict [ ("ut_metadata", Bencode.Int 1L) ]) ]) in
                  Wire.send_msg ch (Wire.Extended { ext_id = 0; payload = ext_hs });
                  let rec loop_ext ut_id meta_size pieces_tbl =
                    match Eio.Time.with_timeout_exn clock 8.0 (fun () -> Wire.read_msg ch) with
                    | Ok (Wire.Extended { ext_id = 0; payload }) -> (
                        match Bencode.parse_bounded ~max_depth:6 ~max_bytes:16384 payload with
                        | Ok (Bencode.Dict kvs) ->
                            let next_id =
                              match List.assoc_opt "m" kvs with

                              | Some (Bencode.Dict m) -> (match List.assoc_opt "ut_metadata" m with Some (Bencode.Int i) -> Some (Int64.to_int i) | _ -> ut_id)
                              | _ -> ut_id
                            in
                            let next_sz =
                              match List.assoc_opt "metadata_size" kvs with Some (Bencode.Int sz) -> Some (Int64.to_int sz) | _ -> meta_size
                            in
                            (match (next_id, next_sz) with
                            | Some remote_ut, Some sz when sz > 0 && sz <= 4 * 1024 * 1024 ->
                                push_log t (Printf.sprintf "Magnet peer %s BEP10 OK (ut_id=%d, meta_sz=%d)" addr remote_ut sz);
                                let num_meta_pieces = (sz + 16383) / 16384 in
                                for p = 0 to num_meta_pieces - 1 do
                                  let req = Bencode.encode (Bencode.Dict [ ("msg_type", Bencode.Int 0L); ("piece", Bencode.Int (Int64.of_int p)) ]) in
                                  Wire.send_msg ch (Wire.Extended { ext_id = remote_ut; payload = req })
                                done;
                                loop_ext next_id next_sz pieces_tbl
                            | Some remote_ut, None ->
                                push_log t (Printf.sprintf "Magnet peer %s BEP10 handshake had no metadata_size (ut_id=%d)" addr remote_ut);
                                loop_ext next_id next_sz pieces_tbl
                            | _ ->
                                push_log t (Printf.sprintf "Magnet peer %s BEP10 missing ut_metadata" addr);
                                None)
                        | Ok _ -> None
                        | Error e ->
                            push_log t (Printf.sprintf "Magnet peer %s BEP10 bencode err: %s" addr e);
                            None)
                    | Ok (Wire.Extended { ext_id = 1; payload }) -> (
                        match meta_size with
                        | None -> None
                        | Some sz ->
                            (* Split bencode header from raw metadata piece bytes *)
                            let max_hdr = min (String.length payload) 256 in
                            let rec find_end pos =
                              if pos > max_hdr then None
                              else
                                match Bencode.parse_bounded ~max_depth:4 ~max_bytes:256 (String.sub payload 0 pos) with
                                | Ok (Bencode.Dict d) ->
                                    let p_idx = match List.assoc_opt "piece" d with Some (Bencode.Int i) -> Int64.to_int i | _ -> -1 in
                                    let mtype = match List.assoc_opt "msg_type" d with Some (Bencode.Int i) -> Int64.to_int i | _ -> -1 in
                                    Some (mtype, p_idx, String.sub payload pos (String.length payload - pos))
                                | _ -> find_end (pos + 1)
                            in
                            let needed = (sz + 16383) / 16384 in
                            (match find_end 1 with
                            | Some (2, _, _) -> None
                            | Some (1, p_idx, chunk) when p_idx >= 0 && p_idx < needed && String.length chunk <= 16384 ->
                                Hashtbl.replace pieces_tbl p_idx chunk;
                                if Hashtbl.length pieces_tbl >= needed then begin
                                  let buf = Buffer.create sz in
                                  for i = 0 to needed - 1 do
                                    Option.iter (Buffer.add_string buf) (Hashtbl.find_opt pieces_tbl i)
                                  done;
                                  let info_raw = Buffer.contents buf in
                                  let actual_hex = Digestif.SHA1.(digest_string info_raw |> to_hex) in
                                  if String.equal actual_hex expected_hex then Some info_raw else None
                                end else loop_ext ut_id meta_size pieces_tbl
                            | _ -> loop_ext ut_id meta_size pieces_tbl))
                    | Ok _ -> loop_ext ut_id meta_size pieces_tbl
                    | Error _ -> None
                  in
                  loop_ext None None (Hashtbl.create 16))
        with
        | Eio.Cancel.Cancelled _ as exn -> raise exn
        | _ -> None)

  let restore_session ~sw ~net ~clock t =
    let paths = Resume.load_session_torrents ~download_dir:t.download_dir in
    List.iter
      (fun p ->
        if Sys.file_exists p then begin
          push_log t ("SESSION: Auto-restoring " ^ p);
          load_torrent_async ~sw ~net ~clock t (Eio.Path.(t.download_dir / Filename.basename p))
        end)
      paths

  let add_magnet_async ~sw ~net ~clock t raw_uri =
    Eio.Fiber.fork ~sw (fun () ->
        match Magnet.parse_uri raw_uri with
        | Error err -> push_log t ("MAGNET ERR: " ^ err)
        | Ok mag ->
            push_log t (Printf.sprintf "Magnet parsed: %s (%s)" mag.display_name mag.info_hash_hex);
            let effective_trackers =
              if mag.trackers <> [] then mag.trackers
              else
                [
                  "udp://tracker.opentrackr.org:1337/announce";
                  "udp://open.stealth.si:80/announce";
                  "udp://tracker.torrent.eu.org:451/announce";
                ]
            in
            let trk_peers =
              List.concat_map
                (fun tr_url ->
                  let res =
                    if String.starts_with ~prefix:"udp://" tr_url then
                      Tracker.announce_udp ?proxy:t.proxy ~net ~clock ~url:tr_url ~info_hash_raw:mag.info_hash_raw ~peer_id:t.peer_id ~left:0L ()
                    else if String.starts_with ~prefix:"https://" tr_url then
                      Tracker.announce_https ?proxy:t.proxy ~url:tr_url ~info_hash_raw:mag.info_hash_raw ~peer_id:t.peer_id ~left:0L ()
                    else
                      Tracker.announce_http ?proxy:t.proxy ~net ~clock ~url:tr_url ~info_hash_raw:mag.info_hash_raw ~peer_id:t.peer_id ~left:0L ()
                  in
                  match res with Ok ps -> ps | Error _ -> [])
                effective_trackers
            in
            let dht_peers =
              if t.proxy <> None then []
              else
                Dht.find_peers ~net ~clock ~info_hash_raw:mag.info_hash_raw
                  ~log:(fun msg -> push_log t ("Magnet DHT: " ^ msg))
                  ()
            in
            let all_peers =
              List.fold_left (fun acc ep -> if List.mem ep acc then acc else acc @ [ ep ]) trk_peers dht_peers
            in
            push_log t (Printf.sprintf "Magnet discovered %d peers (%d tracker, %d DHT); fetching BEP 9 ut_metadata..."
              (List.length all_peers) (List.length trk_peers) (List.length dht_peers));
            let exception Metadata_found of string in
            let sem = Eio.Semaphore.make 48 in
            let found_meta =
              try
                Eio.Switch.run (fun race_sw ->
                    List.iter
                      (fun addr ->
                        Eio.Fiber.fork ~sw:race_sw (fun () ->
                            Eio.Semaphore.acquire sem;
                            Fun.protect
                              ~finally:(fun () -> Eio.Semaphore.release sem)
                              (fun () ->
                                match fetch_ut_metadata_from_peer ~net ~clock t ~info_hash_raw:mag.info_hash_raw ~expected_hex:mag.info_hash_hex addr with
                                | Some meta_bytes -> Eio.Switch.fail race_sw (Metadata_found meta_bytes)
                                | None -> ())))
                      all_peers);
                None
              with Metadata_found meta_bytes -> Some meta_bytes
            in
            match found_meta with
            | None -> push_log t "Magnet ERR: No TCP/MSE seeders responded with BEP 9 metadata (try .torrent file or press [E] for PREFER)"
            | Some info_bencode ->
                let synthetic_torrent =
                  Bencode.encode
                    (Bencode.Dict
                       [
                         ("announce-list", Bencode.List (List.map (fun u -> Bencode.List [ Bencode.Bytes u ]) effective_trackers));
                         ("info", match Bencode.parse_bounded ~max_depth:16 ~max_bytes:(4 * 1024 * 1024) info_bencode with Ok d -> d | Error _ -> Bencode.Bytes "");
                       ])
                in
                let tmp_path = Eio.Path.(t.download_dir / (mag.info_hash_hex ^ ".torrent")) in
                Eio.Path.save ~create:(`Or_truncate 0o644) tmp_path synthetic_torrent;
                push_log t ("Magnet BEP 9 metadata SHA-1 VERIFIED! Starting swarm...");
                load_torrent_async ~sw ~net ~clock t tmp_path)

  let select_next t delta =
    match (t.swarms, t.selected_id) with
    | first :: _, None -> t.selected_id <- Some first.id
    | swarms, Some cur when swarms <> [] ->
        let n = List.length swarms and idx = ref 0 in
        List.iteri (fun i s -> if s.id = cur then idx := i) swarms;
        t.selected_id <- Some (List.nth swarms ((!idx + delta + n) mod n)).id
    | _ -> ()

  let is_ip_blocked t ip = Security.Blocklist.is_blocked_ip t.blocklist ip

  let remove_selected_swarm t =
    match t.selected_id with
    | None -> ()
    | Some sid -> (
        match List.find_opt (fun s -> s.id = sid) t.swarms with
        | None -> ()
        | Some target ->
            target.paused <- true;
            target.cancel_fn ();
            t.swarms <- List.filter (fun s -> s.id <> sid) t.swarms;
            t.selected_id <- (match t.swarms with h :: _ -> Some h.id | [] -> None);
            let base = Filename.basename target.meta.name in
            t.session_paths <- List.filter (fun p -> not (Filename.basename p = base || Filename.basename p = (base ^ ".torrent"))) t.session_paths;
            Resume.save_session_torrents ~download_dir:t.download_dir ~torrent_paths:t.session_paths;
            push_log t (Printf.sprintf "#%d Removed swarm %s" sid target.meta.name))

  let clear_blocklist t =
    t.blocklist <- Security.Blocklist.empty;
    t.block_rules <- [];
    Resume.save_security_state ~download_dir:t.download_dir ~policy:t.encryption_policy ~rules:t.block_rules ~listen_port:t.listen_port ();
    push_log t "SEC: Cleared all active & persisted blocklist rules"

  let load_blocklist_file t path =
    try
      let raw = Eio.Path.load path in
      let bl, cnt = Security.Blocklist.load_rules raw in
      t.blocklist <- bl;
      List.iter (fun s -> s.peers <- List.filter (fun p -> not (Security.Blocklist.is_blocked_endpoint bl p.addr)) s.peers) t.swarms;
      push_log t (Printf.sprintf "SEC: Loaded %d blocklist rules (%d merged intervals)" cnt (Security.Blocklist.size bl))
    with exn -> push_log t ("SEC ERR: " ^ Printexc.to_string exn)

  let ban_peer t rule =
    (match Security.Blocklist.add_rule t.blocklist rule with
    | Ok bl ->
        t.blocklist <- bl;
        List.iter (fun s -> s.peers <- List.filter (fun p -> not (Security.Blocklist.is_blocked_endpoint bl p.addr)) s.peers) t.swarms;
        t.block_rules <- rule :: t.block_rules;
        Resume.save_security_state ~download_dir:t.download_dir ~policy:t.encryption_policy ~rules:t.block_rules ~listen_port:t.listen_port ();
        push_log t ("SEC: Blocked CIDR/IP rule: " ^ rule)
    | Error _ ->
        (match find_selected t with
        | None -> ()
        | Some s ->
            s.peers <- List.filter (fun p -> not (String.starts_with ~prefix:rule p.addr)) s.peers;
            push_log t (Printf.sprintf "#%d Banned prefix %s" s.id rule)))

  let cycle_encryption_policy t =
    let next, label =
      match t.encryption_policy with
      | Security.Require_encrypted -> (Security.Prefer_encrypted, "PREFER_ENCRYPTED")
      | Security.Prefer_encrypted -> (Security.Allow_plaintext, "ALLOW_PLAINTEXT")
      | Security.Allow_plaintext -> (Security.Require_encrypted, "REQUIRE_ENCRYPTED (MSE-RC4)")
    in
    t.encryption_policy <- next;
    List.iter
      (fun s ->
        Hashtbl.clear s.tried_addrs;
        if next = Security.Require_encrypted then begin
          s.peers <- List.filter (fun peer -> peer.cipher = "MSE-RC4" || peer.cipher = "MSE-HDR") s.peers;
          if s.peers = [] then s.status_msg <- "DISCOVERING MSE-RC4 PEERS..."
        end)
      t.swarms;
    Resume.save_security_state ~download_dir:t.download_dir ~policy:next ~rules:t.block_rules ~listen_port:t.listen_port ();
    push_log t ("SEC: Encryption policy -> " ^ label)

  let toggle_pause t =
    match find_selected t with
    | None -> ()
    | Some s -> s.paused <- not s.paused; s.status_msg <- (if s.paused then "PAUSED" else "ACTIVE"); push_log t (Printf.sprintf "#%d %s" s.id s.status_msg)

  let handle_inbound_peer ~clock t ~remote_addr flow =
    if t.proxy <> None then
      push_log t ("SEC: Dropped direct inbound peer while SOCKS5 proxy active: " ^ remote_addr)
    else if Security.Blocklist.is_blocked_endpoint t.blocklist remote_addr then
      push_log t ("SEC: Dropped blocked inbound peer " ^ remote_addr)
    else
      let info_hashes = List.map (fun s -> s.meta.info_hash_raw) t.swarms in
      if info_hashes <> [] then (
        try
          let hs_res =
            Eio.Time.with_timeout_exn clock 5.0 (fun () ->
                Wire.accept_inbound_multi ~policy:t.encryption_policy ~info_hashes ~peer_id:t.peer_id flow)
          in
          match hs_res with
          | Error e -> push_log t (Printf.sprintf "Inbound drop %s: %s" remote_addr e)
          | Ok (_, _, remote_id, _) when String.equal remote_id t.peer_id -> ()
          | Ok (matched_ih, ch, remote_id, cipher_label) -> (
              match List.find_opt (fun s -> String.equal s.meta.info_hash_raw matched_ih) t.swarms with
              | None -> ()
              | Some s ->
                  let client_name = Wire.decode_client_name remote_id in
                  push_log t (Printf.sprintf "#%d [%s] Inbound peer <- %s (%s)" s.id cipher_label remote_addr client_name);
                  if not (List.exists (fun p -> p.addr = remote_addr) s.peers) then
                    append_peers_bounded s [ { addr = remote_addr; client = client_name; cipher = cipher_label; down_kbps = 0.0; up_kbps = 0.0; rtt_ms = 0 } ];
                  if s.super_seed then begin
                    Wire.send_msg ch Wire.HaveNone;
                    let rare_idx = ref None in
                    for i = 0 to Array.length s.piece_states - 1 do
                      if !rare_idx = None && s.piece_states.(i) = Verified then rare_idx := Some i
                    done;
                    (match !rare_idx with Some idx -> Wire.send_msg ch (Wire.Have idx) | None -> ())
                  end else
                    Wire.send_msg ch (Wire.Bitfield (Wire.encode_bitfield s.piece_states));
                  let stats =
                    List.map
                      (fun (p : peer_info) -> { Limiter.addr = p.addr; rate_kbps = max p.down_kbps p.up_kbps; interested = true })
                      ({ addr = remote_addr; client = client_name; cipher = cipher_label; down_kbps = 0.0; up_kbps = 0.0; rtt_ms = 0 } :: s.peers)
                  in
                  let winners = Limiter.select_unchoked_peers ~slots:4 ~optimistic_addr:(Some remote_addr) stats in
                  Hashtbl.clear s.unchoked_uploaders;
                  List.iter (fun w -> Hashtbl.replace s.unchoked_uploaders w ()) winners;
                  if Hashtbl.mem s.unchoked_uploaders remote_addr then Wire.send_msg ch Wire.Unchoke
                  else Wire.send_msg ch Wire.Choke;
                  let ext_m =
                    if s.meta.is_private then [ ("ut_metadata", Bencode.Int 1L) ]
                    else [ ("ut_metadata", Bencode.Int 1L); ("ut_pex", Bencode.Int 2L) ]
                  in
                  let ext_hs = Bencode.encode (Bencode.Dict [ ("m", Bencode.Dict ext_m); ("v", Bencode.Bytes "OCud") ]) in
                  Wire.send_msg ch (Wire.Extended { ext_id = 0; payload = ext_hs });
                  while not s.paused do
                    match Eio.Time.with_timeout_exn clock 20.0 (fun () -> Wire.read_msg ch) with
                    | Error _ -> failwith "inbound closed"
                    | Ok (Wire.Extended { ext_id = 0; _ }) ->
                        let ext_m =
                    if s.meta.is_private then [ ("ut_metadata", Bencode.Int 1L) ]
                    else [ ("ut_metadata", Bencode.Int 1L); ("ut_pex", Bencode.Int 2L) ]
                  in
                  let ext_hs = Bencode.encode (Bencode.Dict [ ("m", Bencode.Dict ext_m); ("v", Bencode.Bytes "OCud") ]) in
                        Wire.send_msg ch (Wire.Extended { ext_id = 0; payload = ext_hs })
                    | Ok Wire.Interested ->
                        Hashtbl.replace s.unchoked_uploaders remote_addr ();
                        Wire.send_msg ch Wire.Unchoke
                    | Ok (Wire.Request { index; begin_off; length })
                      when Hashtbl.mem s.unchoked_uploaders remote_addr
                           && index >= 0 && index < Array.length s.piece_states
                           && s.piece_states.(index) = Verified
                           && length > 0 && length <= 32768 ->
                        let plen = Scheduler.piece_byte_size s.scheduler index in
                        if begin_off >= 0 && begin_off + length <= plen then begin
                          let up_delay = Limiter.acquire_delay ~now:(Unix.gettimeofday ()) t.up_limiter ~bytes:length in
                          if up_delay > 0.0 then Eio.Time.sleep clock up_delay;
                          let t0 = Unix.gettimeofday () in
                          match Storage.read_piece ~download_dir:s.swarm_dir ~files:s.meta.files ~file_name:s.meta.name ~piece_length:s.meta.piece_length ~piece_index:index ~byte_length:plen () with
                          | Ok full_piece ->
                              let block = String.sub full_piece begin_off length in
                              Wire.send_msg ch (Wire.Piece { index; begin_off; block });
                              let dt = max 0.001 (Unix.gettimeofday () -. t0) in
                              let kbps = float_of_int length /. 1024.0 /. dt in
                              update_peer s remote_addr (fun p -> { p with up_kbps = kbps });
                              s.up_rate_kbps <- kbps
                          | Error _ -> ()
                        end
                    | Ok _ -> ()
                  done)
        with
        | Eio.Cancel.Cancelled _ as exn -> raise exn
        | _ -> ())

  let set_rate_limits t ~down_kbps ~up_kbps =
    Limiter.set_limit_kbps t.down_limiter down_kbps;
    Limiter.set_limit_kbps t.up_limiter up_kbps;
    push_log t (Printf.sprintf "QOS: Rate limits -> down=%d KB/s, up=%d KB/s (0=unlimited)" down_kbps up_kbps)

  let handle_dht_packet ~sw ~net ~clock t ~sender_ip ~sender_port raw =
    if t.proxy <> None || Security.Blocklist.is_blocked_ip t.blocklist sender_ip then None
    else
    Dht.handle_incoming_packet ~table:t.dht_table ~secret:t.dht_secret
      ~peers_for_hash:(fun ih ->
        match List.find_opt (fun s -> s.meta.info_hash_raw = ih) t.swarms with
        | None -> []
        | Some s ->
            s.peers
            |> List.filter (fun p -> p.rtt_ms > 0)
            |> List.filteri (fun i _ -> i < 20)
            |> List.map (fun p -> p.addr))
      ~on_announce:(fun ~info_hash ~ip ~port ->
        match List.find_opt (fun s -> s.meta.info_hash_raw = info_hash) t.swarms with
        | None -> ()
        | Some s ->
            let ep = Printf.sprintf "%s:%d" ip port in
            add_discovered_peers ~sw ~net ~clock t s ~client:"connecting..." ~cipher:"DHT/ANN" [ ep ])
      ~sender_ip ~sender_port raw

  let set_sequential t enabled =
    match (match t.selected_id with None -> None | Some sid -> List.find_opt (fun s -> s.id = sid) t.swarms) with
    | None -> ()
    | Some s ->
        Scheduler.set_sequential s.scheduler enabled;
        push_log t (Printf.sprintf "#%d Sequential streaming -> %b" s.id enabled)


  let set_super_seed t enabled =
    match find_selected t with
    | None -> ()
    | Some s ->
        s.super_seed <- enabled;
        push_log t (Printf.sprintf "#%d BEP 16 Super-Seeding: %s" s.id (if enabled then "ON" else "OFF"))

  let set_file_priority t ~file_index prio =
    match find_selected t with
    | None -> ()
    | Some s ->
        if file_index >= 0 && file_index < Array.length s.file_priorities then begin
          s.file_priorities.(file_index) <- prio;
          Scheduler.apply_file_priorities s.scheduler ~files:s.meta.files ~priorities:s.file_priorities;
          let label = match prio with Scheduler.Skip -> "SKIP" | Scheduler.High -> "HIGH" | Scheduler.Normal -> "NORMAL" in
          push_log t (Printf.sprintf "#%d File #%d priority -> %s" s.id file_index label)
        end

  let recheck_swarm t =
    match find_selected t with
    | None -> ()
    | Some s ->
        let num_p = Array.length s.piece_states in
        let verified = ref 0 in
        for i = 0 to num_p - 1 do
          let plen = Scheduler.piece_byte_size s.scheduler i in
          match Storage.read_piece ~download_dir:s.swarm_dir ~files:s.meta.files ~file_name:s.meta.name ~piece_length:s.meta.piece_length ~piece_index:i ~byte_length:plen () with
          | Ok data when Storage.verify_piece ~expected_sha1_raw:s.meta.piece_hashes.(i) ~data ->
              s.piece_states.(i) <- Verified;
              incr verified
          | _ -> s.piece_states.(i) <- Missing
        done;
        Resume.save_swarm_resume ~download_dir:s.swarm_dir ~info_hash_hex:s.meta.info_hash_hex ~piece_states:s.piece_states;
        s.status_msg <- Printf.sprintf "RECHECKED (%d/%d)" !verified num_p;
        push_log t (Printf.sprintf "#%d Force recheck complete: %d/%d pieces valid on disk" s.id !verified num_p)

  let regen_peer_id () =
    let rnd = Mirage_crypto_rng.generate 6 in
    "-OC0000-" ^ String.concat "" (List.init 6 (fun i -> Printf.sprintf "%02x" (Char.code rnd.[i])))

  let set_proxy t cfg =
    t.proxy <- cfg;
    t.peer_id <- regen_peer_id ();
    match cfg with
    | None -> push_log t "PROXY: Disabled (direct connections; rotated peer_id)"
    | Some c -> push_log t (Printf.sprintf "PROXY: Enabled SOCKS5 %s:%d (remote DNS; rotated peer_id; inbound/DHT blocked)" c.host c.port)

  let create_torrent_file t ~source_path ~out_torrent ~tracker =
    try
      let ic = open_in_bin source_path in
      let data = Fun.protect ~finally:(fun () -> close_in ic) (fun () -> In_channel.input_all ic) in
      let bytes = Creator.create_torrent_bytes ~name:(Filename.basename source_path) ~piece_length:262144 ~trackers:[ tracker ] ~data in
      let oc = open_out_bin out_torrent in
      Fun.protect ~finally:(fun () -> close_out oc) (fun () -> output_string oc bytes);
      push_log t (Printf.sprintf "CREATOR: Built %s (%d bytes)" out_torrent (String.length bytes))
    with exn -> push_log t ("CREATOR ERR: " ^ Printexc.to_string exn)

  let poll_rss_url ~sw ~net ~clock t ~rss_url ~pattern =
    try
      let xml =
        Eio_unix.run_in_systhread (fun () ->
            let u = Uri.of_string rss_url in
      let scheme = Option.value ~default:"" (Uri.scheme u) in
      if scheme <> "http" && scheme <> "https" then failwith "SSRF blocked non-HTTP(S) RSS scheme";
      let h = Option.value ~default:"" (Uri.host u) in
      let port = match Uri.port u with Some pt -> pt | None -> if scheme = "https" then 443 else 80 in
      if h = "" || String.lowercase_ascii h = "localhost" || Security.Blocklist.is_private_or_loopback_ip h then
        failwith ("SSRF blocked RSS host: " ^ h);
      let extra =
        match t.proxy with
        | Some px ->
            let auth_args = match px.auth with Socks5.No_auth -> [] | Socks5.User_pass { username; password } -> [ "--proxy-user"; username ^ ":" ^ password ] in
            [ "--socks5-hostname"; Printf.sprintf "%s:%d" px.host px.port ] @ auth_args
        | None ->
            let infos = Unix.getaddrinfo h (string_of_int port) [ Unix.AI_SOCKTYPE Unix.SOCK_STREAM ] in
            let ips =
              List.filter_map
                (fun ai ->
                  match ai.Unix.ai_addr with
                  | Unix.ADDR_INET (ia, _) -> Some (Unix.string_of_inet_addr ia)
                  | _ -> None)
                infos
            in
            if ips = [] then failwith ("RSS DNS resolution failed: " ^ h);
            List.iter
              (fun ip ->
                if Security.Blocklist.is_private_or_loopback_ip ip || Security.Blocklist.is_blocked_ip t.blocklist ip then
                  failwith ("SSRF DNS-rebinding blocked RSS IP: " ^ ip))
              ips;
            let pinned_ip = List.hd ips in
            [ "--resolve"; Printf.sprintf "%s:%d:%s" h port pinned_ip ]
      in
      let args = Array.of_list ([ "/usr/bin/curl"; "-fsS"; "--proto"; "=http,https"; "--max-redirs"; "0"; "--max-filesize"; "2097152"; "--max-time"; "8" ] @ extra @ [ "--"; rss_url ]) in
      let ic = Unix.open_process_args_in "/usr/bin/curl" args in
            Fun.protect ~finally:(fun () -> ignore (Unix.close_process_in ic)) (fun () -> In_channel.input_all ic))
      in
      let matches = Creator.filter_rss_items ~pattern (Creator.parse_rss_items xml) in
      push_log t (Printf.sprintf "RSS: %d items matched '%s'" (List.length matches) pattern);
      List.iter
        (fun (it : Creator.rss_item) ->
          if String.starts_with ~prefix:"magnet:?" it.link then
            add_magnet_async ~sw ~net ~clock t it.link)
        matches
    with exn -> push_log t ("RSS ERR: " ^ Printexc.to_string exn)

  let listen_port t = t.listen_port

  let set_download_dir t dir_path display_path =
    t.download_dir <- dir_path;
    List.iter
      (fun s ->
        s.swarm_dir <- dir_path;
        let num_p = Array.length s.piece_states in
        let restored =
          match Resume.load_swarm_resume ~download_dir:dir_path ~info_hash_hex:s.meta.info_hash_hex ~expected_len:num_p with

          | Some st -> Array.map (function Verified -> Verified | Requested | Missing -> Missing) st
          | None -> Array.make num_p Missing
        in
        Array.blit restored 0 s.piece_states 0 num_p;
        let verified_cnt = Array.fold_left (fun acc st -> if st = Verified then acc + 1 else acc) 0 s.piece_states in
        s.status_msg <-
          if verified_cnt = num_p && num_p > 0 then "SEEDING (100% VERIFIED)"
          else Printf.sprintf "DIR SWAPPED (%d/%d verified)" verified_cnt num_p;
        push_log t (Printf.sprintf "#%d Relocated to %s (%d/%d verified pieces)" s.id display_path verified_cnt num_p))
      t.swarms;
    push_log t ("DIR: Download directory -> " ^ display_path)

  let set_listen_port t port =
    if port >= 1024 && port <= 65535 then begin
      t.listen_port <- port;
      Resume.save_security_state ~download_dir:t.download_dir ~policy:t.encryption_policy ~rules:t.block_rules ~listen_port:t.listen_port ();
      push_log t (Printf.sprintf "NET: Inbound listen port set to %d (restart daemon or rebind active)" port)
    end else
      push_log t "NET ERR: Listen port must be between 1024 and 65535"

  let tick t = t.tick <- t.tick + 1

  let snapshot t =
    let torrents =
      List.map
        (fun s ->
          let verified = Array.fold_left (fun acc x -> if x = Verified then acc + 1 else acc) 0 s.piece_states in
          { id = s.id; name = s.meta.name; info_hash_hex = s.meta.info_hash_hex; total_mb = s.total_mb; verified_pieces = verified; total_pieces = Array.length s.piece_states; peer_count = List.length s.peers; paused = s.paused; status_msg = s.status_msg })
        t.swarms
    in
    match find_selected t with
    | None -> { Types.encryption_policy = t.encryption_policy;
      listen_port = t.listen_port; torrents; selected_id = None; selected_pieces = Array.make 240 Missing; down_rate_kbps = 0.0; up_rate_kbps = 0.0; peers = []; logs = t.logs }
    | Some s ->
        let display_slice = if Array.length s.piece_states <= 240 then Array.copy s.piece_states else Array.sub s.piece_states 0 240 in
        { encryption_policy = t.encryption_policy;
      listen_port = t.listen_port; torrents; selected_id = Some s.id; selected_pieces = display_slice; down_rate_kbps = s.down_rate_kbps; up_rate_kbps = s.up_rate_kbps; peers = s.peers; logs = t.logs }
end
