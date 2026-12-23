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

let parse_krpc_reply raw =
  match Bencode.parse_bounded ~max_depth:8 ~max_bytes:65536 raw with
  | Error e -> Invalid e
  | Ok (Bencode.Dict kvs) -> (
      match List.assoc_opt "r" kvs with
      | Some (Bencode.Dict r) -> (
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
              if peers <> [] then Peers peers else Invalid "empty values list"
          | _ -> (
              match List.assoc_opt "nodes" r with
              | Some (Bencode.Bytes nblob) -> Nodes (parse_compact_nodes nblob)
              | _ -> Invalid "KRPC reply missing both values and nodes"))
      | _ -> Invalid "KRPC missing 'r' dict")
  | Ok _ -> Invalid "KRPC root not dict"

let default_bootstrap =
  [
    ("router.bittorrent.com", 6881);
    ("router.transmissionbt.com", 6881);
    ("router.utorrent.com", 6881);
    ("router.aelitis.com", 6881);
  ]

let random_id () = String.init 20 (fun _ -> Char.chr (Random.int 256))

let query_udp_node ~net ~clock ~self_id ~info_hash (host, port) =
  try
    Eio.Time.with_timeout_exn clock 2.0 (fun () ->
              Eio.Switch.run @@ fun sw ->
              let addrs = Eio.Net.getaddrinfo_datagram ~service:(string_of_int port) net host in
        match List.find_opt (function `Udp _ -> true | _ -> false) addrs with
        | Some (`Udp (ip, _) as dst) ->
            let family = Eio.Net.Ipaddr.fold ~v4:(fun _ -> `UdpV4) ~v6:(fun _ -> `UdpV6) ip in
            let sock = Eio.Net.datagram_socket ~sw net family in
            let tx_id = String.init 2 (fun _ -> Char.chr (Random.int 256)) in
            let pkt = build_get_peers_query ~tx_id ~node_id:self_id ~info_hash in
            Eio.Net.send sock ~dst [ Cstruct.of_string pkt ];
            let buf = Cstruct.create 4096 in
            let _sender, len = Eio.Net.recv sock buf in
            parse_krpc_reply (Cstruct.to_string ~off:0 ~len buf)
        | _ -> Invalid ("No UDP addr for " ^ host))
  with _ -> Invalid ("UDP timeout: " ^ host)

let find_peers ~net ~clock ?(bootstrap = default_bootstrap) ~info_hash_raw ~log () =
  let self_id = random_id () in
  let found_peers = Hashtbl.create 64 in
  let queried = Hashtbl.create 128 in
  let frontier = ref ([]) in
  log (Printf.sprintf "DHT bootstrapping across %d root routers..." (List.length bootstrap));
  Eio.Fiber.List.iter
    (fun (host, port) ->
      match query_udp_node ~net ~clock ~self_id ~info_hash:info_hash_raw (host, port) with
      | Peers ps -> List.iter (fun p -> Hashtbl.replace found_peers p ()) ps
      | Nodes ns ->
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
          match query_udp_node ~net ~clock ~self_id ~info_hash:info_hash_raw (n.ip, n.port) with
          | Peers ps -> List.iter (fun p -> Hashtbl.replace found_peers p ()) ps
          | Nodes ns -> frontier := ns @ !frontier
          | Invalid _ -> ())
        batch
    end
  done;
  Hashtbl.fold (fun k () acc -> k :: acc) found_peers ([])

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
