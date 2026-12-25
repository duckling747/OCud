type node_info = {
  node_id : string;
  ip : string;
  port : int;
}

type krpc_reply =
  | Peers of string list
  | Nodes of node_info list
  | Invalid of string

let xor_distance a b =
  let len = min (String.length a) (String.length b) in
  String.init len (fun i -> Char.chr (Char.code a.[i] lxor Char.code b.[i]))

type routing_table = {
  self_id : string;
  nodes : (string, node_info) Hashtbl.t;
}

let create_routing_table ~self_id = { self_id; nodes = Hashtbl.create 256 }

let routing_table_size t = Hashtbl.length t.nodes

let insert_node t n =
  if String.length n.node_id = 20
     && n.port > 0 && n.port <= 65535
     && n.node_id <> t.self_id
     && not (Security.Blocklist.is_private_or_loopback_ip n.ip)
  then
    if Hashtbl.length t.nodes < 512 || Hashtbl.mem t.nodes n.node_id then
      Hashtbl.replace t.nodes n.node_id n

let closest_nodes t ~target ~k =
  let all = Hashtbl.fold (fun _ n acc -> n :: acc) t.nodes [] in
  let sorted =
    List.sort
      (fun a b -> String.compare (xor_distance a.node_id target) (xor_distance b.node_id target))
      all
  in
  List.filteri (fun i _ -> i < k) sorted

let parse_compact_nodes blob =
  let count = String.length blob / 26 in
  List.init count (fun i ->
      let off = i * 26 in
      let node_id = String.sub blob off 20 in
      let ip =
        Printf.sprintf "%d.%d.%d.%d"
          (Char.code blob.[off + 20]) (Char.code blob.[off + 21]) (Char.code blob.[off + 22]) (Char.code blob.[off + 23])
      in
      let port = (Char.code blob.[off + 24] lsl 8) lor Char.code blob.[off + 25] in
      { node_id; ip; port })

let encode_compact_v4_endpoint ep =
  match String.rindex_opt ep ':' with
  | None -> None
  | Some idx -> (
      let host = String.sub ep 0 idx in
      let port = int_of_string_opt (String.sub ep (idx + 1) (String.length ep - idx - 1)) in
      let octets = String.split_on_char '.' host |> List.filter_map int_of_string_opt in
      match (octets, port) with
      | [ a; b; c; d ], Some p when p > 0 && p <= 65535 ->
          let buf = Bytes.create 6 in
          Bytes.set buf 0 (Char.chr (a land 0xff));
          Bytes.set buf 1 (Char.chr (b land 0xff));
          Bytes.set buf 2 (Char.chr (c land 0xff));
          Bytes.set buf 3 (Char.chr (d land 0xff));
          Bytes.set buf 4 (Char.chr ((p lsr 8) land 0xff));
          Bytes.set buf 5 (Char.chr (p land 0xff));
          Some (Bytes.unsafe_to_string buf)
      | _ -> None)

let encode_compact_nodes nodes =
  let buf = Buffer.create (List.length nodes * 26) in
  List.iter
    (fun n ->
      if String.length n.node_id = 20 then
        match encode_compact_v4_endpoint (Printf.sprintf "%s:%d" n.ip n.port) with
        | Some ep6 ->
            Buffer.add_string buf n.node_id;
            Buffer.add_string buf ep6
        | None -> ())
    nodes;
  Buffer.contents buf

let build_get_peers_query ~tx_id ~node_id ~info_hash =
  let open Bencode in
  encode
    (Dict
       [
         ("a", Dict [ ("id", Bytes node_id); ("info_hash", Bytes info_hash) ]);
         ("q", Bytes "get_peers");
         ("t", Bytes tx_id);
         ("y", Bytes "q");
       ])

let build_announce_peer_query ~tx_id ~node_id ~info_hash ~port ~token =
  let open Bencode in
  encode
    (Dict
       [
         ("a", Dict [ ("id", Bytes node_id); ("implied_port", Int 0L); ("info_hash", Bytes info_hash); ("port", Int (Int64.of_int port)); ("token", Bytes token) ]);
         ("q", Bytes "announce_peer");
         ("t", Bytes tx_id);
         ("y", Bytes "q");
       ])

let parse_krpc_reply_with_token raw =
  match Bencode.parse_bounded ~max_depth:8 ~max_bytes:65536 raw with
  | Error e -> (Invalid e, None)
  | Ok (Bencode.Dict kvs) -> (
      match List.assoc_opt "r" kvs with
      | Some (Bencode.Dict r) -> (
          let tok = match List.assoc_opt "token" r with Some (Bencode.Bytes t) -> Some t | _ -> None in
          let responder_id =
            match List.assoc_opt "id" r with Some (Bencode.Bytes id) when String.length id = 20 -> Some id | _ -> None
          in
          match List.assoc_opt "values" r with
          | Some (Bencode.List vals) ->
              let peers =
                List.concat_map
                  (function
                    | Bencode.Bytes b when String.length b = 6 -> Tracker.parse_compact_v4 b
                    | Bencode.Bytes b when String.length b = 18 -> Tracker.parse_compact_v6 b
                    | _ -> [])
                  vals
              in
              if peers <> [] then (Peers peers, Option.map (fun t -> (responder_id, t)) tok)
              else (Invalid "empty values list", None)
          | _ -> (
              match List.assoc_opt "nodes" r with
              | Some (Bencode.Bytes nblob) -> (Nodes (parse_compact_nodes nblob), Option.map (fun t -> (responder_id, t)) tok)
              | _ -> (Invalid "KRPC reply missing both values and nodes", None)))
      | _ -> (Invalid "KRPC missing 'r' dict", None))
  | Ok _ -> (Invalid "KRPC root not dict", None)

let parse_krpc_reply raw = fst (parse_krpc_reply_with_token raw)

let make_token_epoch ~secret ~sender_ip ~epoch =
  let raw = Digestif.SHA1.(digest_string (Printf.sprintf "%s:%s:%Ld" secret sender_ip epoch) |> to_raw_string) in
  String.sub raw 0 8

let make_token ~secret ~sender_ip =
  let epoch = Int64.div (Int64.of_float (Unix.gettimeofday ())) 300L in
  make_token_epoch ~secret ~sender_ip ~epoch

let verify_token ~secret ~sender_ip tok =
  let now_epoch = Int64.div (Int64.of_float (Unix.gettimeofday ())) 300L in
  let cur = make_token_epoch ~secret ~sender_ip ~epoch:now_epoch in
  let prev = make_token_epoch ~secret ~sender_ip ~epoch:(Int64.sub now_epoch 1L) in
  String.length tok = 8 && (Eqaf.equal tok cur || Eqaf.equal tok prev)

let dht_ip_window : (string, float * int) Hashtbl.t = Hashtbl.create 256

let dht_window_epoch = ref 0.0

let allow_dht_query sender_ip =
  let now = Unix.gettimeofday () in
  if now -. !dht_window_epoch >= 1.0 then begin
    Hashtbl.clear dht_ip_window;
    dht_window_epoch := now
  end;
  match Hashtbl.find_opt dht_ip_window sender_ip with
  | None when Hashtbl.length dht_ip_window >= 4096 -> false
  | Some (t0, cnt) when now -. t0 < 1.0 ->
      if cnt >= 12 then false
      else (Hashtbl.replace dht_ip_window sender_ip (t0, cnt + 1); true)
  | _ ->
      Hashtbl.replace dht_ip_window sender_ip (now, 1);
      true

let handle_incoming_packet ~table ~secret ~peers_for_hash ~on_announce ~sender_ip ~sender_port raw =
  if not (allow_dht_query sender_ip) then None
  else
  match Bencode.parse_bounded ~max_depth:8 ~max_bytes:65536 raw with
  | Ok (Bencode.Dict kvs) -> (
      match (List.assoc_opt "y" kvs, List.assoc_opt "t" kvs, List.assoc_opt "q" kvs, List.assoc_opt "a" kvs) with
      | Some (Bencode.Bytes "q"), Some (Bencode.Bytes tx), Some (Bencode.Bytes qname), Some (Bencode.Dict args) -> (
          (match List.assoc_opt "id" args with
          | Some (Bencode.Bytes rid) when String.length rid = 20 ->
              insert_node table { node_id = rid; ip = sender_ip; port = sender_port }
          | _ -> ());
          let open Bencode in
          match qname with
          | "ping" ->
              Some (encode (Dict [ ("r", Dict [ ("id", Bytes table.self_id) ]); ("t", Bytes tx); ("y", Bytes "r") ]))
          | "find_node" -> (
              match List.assoc_opt "target" args with
              | Some (Bytes target) when String.length target = 20 ->
                  let nodes_blob = encode_compact_nodes (closest_nodes table ~target ~k:8) in
                  Some (encode (Dict [ ("r", Dict [ ("id", Bytes table.self_id); ("nodes", Bytes nodes_blob) ]); ("t", Bytes tx); ("y", Bytes "r") ]))
              | _ -> None)
          | "get_peers" -> (
              match List.assoc_opt "info_hash" args with
              | Some (Bytes ih) when String.length ih = 20 ->
                  let tok = make_token ~secret ~sender_ip in
                  let peers = peers_for_hash ih in
                  let compact_vals = List.filter_map (fun ep -> Option.map (fun b -> Bytes b) (encode_compact_v4_endpoint ep)) peers in
                  if compact_vals <> [] then
                    Some (encode (Dict [ ("r", Dict [ ("id", Bytes table.self_id); ("token", Bytes tok); ("values", List compact_vals) ]); ("t", Bytes tx); ("y", Bytes "r") ]))
                  else
                    let nodes_blob = encode_compact_nodes (closest_nodes table ~target:ih ~k:8) in
                    Some (encode (Dict [ ("r", Dict [ ("id", Bytes table.self_id); ("nodes", Bytes nodes_blob); ("token", Bytes tok) ]); ("t", Bytes tx); ("y", Bytes "r") ]))
              | _ -> None)
          | "announce_peer" -> (
              match (List.assoc_opt "info_hash" args, List.assoc_opt "token" args) with
              | Some (Bytes ih), Some (Bytes tok) when String.length ih = 20 && verify_token ~secret ~sender_ip tok ->
                  let implied = match List.assoc_opt "implied_port" args with Some (Int 1L) -> true | _ -> false in
                  let ann_port =
                    if implied then sender_port
                    else
                      match List.assoc_opt "port" args with
                      | Some (Int p) when p > 0L && p <= 65535L -> Int64.to_int p
                      | _ -> sender_port
                  in
                  on_announce ~info_hash:ih ~ip:sender_ip ~port:ann_port;
                  Some (encode (Dict [ ("r", Dict [ ("id", Bytes table.self_id) ]); ("t", Bytes tx); ("y", Bytes "r") ]))
              | _ -> None)
          | _ -> None)
      | _ -> None)
  | _ -> None

let default_bootstrap =
  [
    ("router.bittorrent.com", 6881);
    ("router.transmissionbt.com", 6881);
    ("router.utorrent.com", 6881);
    ("router.aelitis.com", 6881);
  ]

let random_id () = Mirage_crypto_rng.generate 20

let send_udp_krpc ~net ~clock (host, port) pkt =
  try
    Eio.Time.with_timeout_exn clock 2.0 (fun () ->
        Eio.Switch.run @@ fun sw ->
        let addrs = Eio.Net.getaddrinfo_datagram ~service:(string_of_int port) net host in
        match List.find_opt (function `Udp _ -> true | _ -> false) addrs with
        | Some (`Udp (ip, dport) as dst) ->
            let bind_addr =
              Eio.Net.Ipaddr.fold
                ~v4:(fun _ -> `Udp (Eio.Net.Ipaddr.V4.any, 0))
                ~v6:(fun _ -> `Udp (Eio.Net.Ipaddr.V6.any, 0))
                ip
            in
            let sock = Eio.Net.datagram_socket ~sw net bind_addr in
            Eio.Net.send sock ~dst [ Cstruct.of_string pkt ];
            let buf = Cstruct.create 4096 in
            let sender, len = Eio.Net.recv sock buf in
            (match sender with
            | `Udp (sip, sport) when sport = dport && Fmt.str "%a" Eio.Net.Ipaddr.pp sip = Fmt.str "%a" Eio.Net.Ipaddr.pp ip ->
                Some (Cstruct.to_string ~off:0 ~len buf)
            | _ -> None)
        | _ -> None)
  with _ -> None

let query_udp_node ~net ~clock ~self_id ~info_hash (host, port) =
  let tx_id = Mirage_crypto_rng.generate 2 in
  let pkt = build_get_peers_query ~tx_id ~node_id:self_id ~info_hash in
  match send_udp_krpc ~net ~clock (host, port) pkt with
  | None -> (Invalid ("UDP timeout: " ^ host), None)
  | Some raw -> (
      match Bencode.parse_bounded ~max_depth:8 ~max_bytes:65536 raw with
      | Ok (Bencode.Dict kvs)
        when List.assoc_opt "t" kvs = Some (Bencode.Bytes tx_id) ->
          parse_krpc_reply_with_token raw
      | _ -> (Invalid "KRPC tx_id mismatch", None))

let find_peers ~net ~clock ?(bootstrap = default_bootstrap) ?announce_port ~info_hash_raw ~log () =
  let self_id = random_id () in
  let table = create_routing_table ~self_id in
  let found_peers = Hashtbl.create 64 in
  let queried = Hashtbl.create 128 in
  let tokens = ref [] in
  let frontier = ref [] in
  log (Printf.sprintf "DHT bootstrapping across %d root routers..." (List.length bootstrap));
  Eio.Fiber.List.iter
    (fun (host, port) ->
      match fst (query_udp_node ~net ~clock ~self_id ~info_hash:info_hash_raw (host, port)) with
      | Peers ps -> List.iter (fun p -> Hashtbl.replace found_peers p ()) ps
      | Nodes ns ->
          List.iter (insert_node table) ns;
          log (Printf.sprintf "DHT router %s:%d returned %d routing nodes" host port (List.length ns));
          frontier := ns @ !frontier
      | Invalid _ -> ())
    bootstrap;
  for round = 1 to 6 do
    if Hashtbl.length found_peers < 30 && !frontier <> [] then begin
      let sorted =
        List.sort
          (fun a b -> String.compare (xor_distance a.node_id info_hash_raw) (xor_distance b.node_id info_hash_raw))
          !frontier
      in
      let batch =
        sorted
        |> List.filter (fun n ->
               let k = Printf.sprintf "%s:%d" n.ip n.port in
               if Hashtbl.mem queried k || n.port <= 0 then false
               else (
                 Hashtbl.add queried k ();
                 true))
        |> List.filteri (fun i _ -> i < 12)
      in
      frontier := [];
      if batch <> [] then
        log (Printf.sprintf "DHT round %d: querying %d closest Kademlia nodes..." round (List.length batch));
      Eio.Fiber.List.iter
        (fun n ->
          let rep, tok_opt = query_udp_node ~net ~clock ~self_id ~info_hash:info_hash_raw (n.ip, n.port) in
          (match tok_opt with
          | Some (_, tok) -> tokens := (n, tok) :: !tokens
          | None -> ());
          match rep with
          | Peers ps -> List.iter (fun p -> Hashtbl.replace found_peers p ()) ps
          | Nodes ns ->
              List.iter (insert_node table) ns;
              frontier := ns @ !frontier
          | Invalid _ -> ())
        batch
    end
  done;
  (match announce_port with
  | Some port when port > 0 && !tokens <> [] ->
      let closest_tokens =
        List.sort
          (fun (a, _) (b, _) -> String.compare (xor_distance a.node_id info_hash_raw) (xor_distance b.node_id info_hash_raw))
          !tokens
        |> List.filteri (fun i _ -> i < 4)
      in
      Eio.Fiber.List.iter
        (fun (n, token) ->
          let tx_id = Mirage_crypto_rng.generate 2 in
          let apkt = build_announce_peer_query ~tx_id ~node_id:self_id ~info_hash:info_hash_raw ~port ~token in
          ignore (send_udp_krpc ~net ~clock (n.ip, n.port) apkt))
        closest_tokens;
      log (Printf.sprintf "DHT announced swarm peer port %d to %d closest Kademlia nodes" port (List.length closest_tokens))
  | _ -> ());
  Hashtbl.fold (fun k () acc -> k :: acc) found_peers []

let parse_compact_nodes6 raw =
  let len = String.length raw in
  let count = len / 38 in
  let rec loop i acc =
    if i >= count then List.rev acc
    else
      let off = i * 38 in
      let nid = String.sub raw off 20 in
      let ip_bytes = String.sub raw (off + 20) 16 in
      let ip_str = Ipaddr.V6.(to_string (of_octets_exn ip_bytes)) in
      let port = (Char.code raw.[off + 36] lsl 8) lor Char.code raw.[off + 37] in
      loop (i + 1) ((nid, ip_str, port) :: acc)
  in
  loop 0 []
