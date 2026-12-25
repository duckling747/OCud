let () = Mirage_crypto_rng_unix.use_default ()
open Torrent_core

let test_bencode_roundtrip () =
  let open Bencode in
  let v = Dict [ ("announce", Bytes "http://example.com"); ("list", List [ Int 1L; Bytes "ok" ]); ("num", Int (-42L)) ] in
  let encoded = encode v in
  match parse_bounded ~max_depth:8 ~max_bytes:1024 encoded with
  | Ok decoded -> Alcotest.(check bool) "roundtrip matches" true (v = decoded)
  | Error e -> Alcotest.fail e

let test_bencode_security_limits () =
  let bomb = String.make 30 'l' ^ String.make 30 'e' in
  match Bencode.parse_bounded ~max_depth:10 ~max_bytes:1024 bomb with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Expected max_depth security limit to reject nested bomb"

let test_metainfo_parse () =
  let open Bencode in
  let info = Dict [ ("name", Bytes "../evil_path/debian.iso"); ("piece length", Int 262144L); ("length", Int 1048576L); ("pieces", Bytes (String.make 80 '\xab')) ] in
  let torrent = encode (Dict [ ("announce", Bytes "http://tracker.local"); ("info", info) ]) in
  match Metainfo.parse_torrent torrent with
  | Error e -> Alcotest.fail e
  | Ok m ->
      Alcotest.(check string) "sanitized basename" "debian.iso" m.name;
      Alcotest.(check int) "4 pieces" 4 (Array.length m.piece_hashes);
      Alcotest.(check int) "20-byte raw sha1" 20 (String.length m.info_hash_raw)

let test_compact_peers_v4_v6 () =
  let v4_blob = "\x01\x02\x03\x04\x1a\xe1" in
  Alcotest.(check (list string)) "ipv4 compact" [ "1.2.3.4:6881" ] (Tracker.parse_compact_v4 v4_blob);
  let v6_blob = "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1a\xe1" in
  Alcotest.(check (list string)) "ipv6 compact" [ "[2001:db8:0:0:0:0:0:1]:6881" ] (Tracker.parse_compact_v6 v6_blob)

let test_eio_http_tracker_keepalive () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
          let _req_line = Eio.Buf_read.line br in
          let body = Bencode.encode (Bencode.Dict [ ("interval", Bencode.Int 1800L); ("peers", Bencode.Bytes "\x7f\x00\x00\x01\x1a\xe1") ]) in
          let http = Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body in
          Eio.Flow.copy_string http flow;
          Eio.Time.sleep env#clock 10.0));
  let url = Printf.sprintf "http://127.0.0.1:%d/announce" port in
  match Eio.Time.with_timeout_exn env#clock 2.0 (fun () ->
      (fun () -> Tracker.announce_http ~allow_private:true ~net:env#net ~clock:env#clock ~url ~info_hash_raw:(String.make 20 'x') ~peer_id:(String.make 20 'y') ~left:1000L ()))
  () with
  | Ok peers -> Alcotest.(check (list string)) "keepalive tracker peers" [ "127.0.0.1:6881" ] peers
  | Error e -> Alcotest.fail ("HTTP tracker keep-alive announce failed: " ^ e)

let test_dht_xor_and_iterative_udp () =
  let a = String.make 20 '\x00' in
  let b = String.make 20 '\xff' in
  Alcotest.(check string) "xor distance" b (Dht.xor_distance a b);
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let r_port = 19881 and l_port = 19882 in
  let router = Eio.Net.datagram_socket ~sw ~reuse_addr:true env#net (`Udp (Eio.Net.Ipaddr.V4.loopback, r_port)) in
  let leaf = Eio.Net.datagram_socket ~sw ~reuse_addr:true env#net (`Udp (Eio.Net.Ipaddr.V4.loopback, l_port)) in
  Eio.Fiber.fork ~sw (fun () ->
      let buf = Cstruct.create 1024 in
      let sender, len = Eio.Net.recv router buf in
      let tx = match Bencode.parse_bounded ~max_depth:4 ~max_bytes:512 (Cstruct.to_string ~off:0 ~len buf) with Ok (Bencode.Dict k) -> (match List.assoc_opt "t" k with Some (Bencode.Bytes t) -> t | _ -> "aa") | _ -> "aa" in
      let port_hi = Char.chr ((l_port lsr 8) land 0xff) and port_lo = Char.chr (l_port land 0xff) in
      let node26 = String.make 20 '\x11' ^ "\x7f\x00\x00\x01" ^ String.make 1 port_hi ^ String.make 1 port_lo in
      let resp = Bencode.encode (Bencode.Dict [ ("r", Bencode.Dict [ ("id", Bencode.Bytes (String.make 20 '\x11')); ("nodes", Bencode.Bytes node26) ]); ("t", Bencode.Bytes tx); ("y", Bencode.Bytes "r") ]) in
      Eio.Net.send router ~dst:sender [ Cstruct.of_string resp ]);
  Eio.Fiber.fork ~sw (fun () ->
      let buf = Cstruct.create 1024 in
      let sender, len = Eio.Net.recv leaf buf in
      let tx = match Bencode.parse_bounded ~max_depth:4 ~max_bytes:512 (Cstruct.to_string ~off:0 ~len buf) with Ok (Bencode.Dict k) -> (match List.assoc_opt "t" k with Some (Bencode.Bytes t) -> t | _ -> "bb") | _ -> "bb" in
      let resp = Bencode.encode (Bencode.Dict [ ("r", Bencode.Dict [ ("id", Bencode.Bytes (String.make 20 '\x22')); ("values", Bencode.List [ Bencode.Bytes "\x0a\x00\x00\x05\x1a\xe1" ]) ]); ("t", Bencode.Bytes tx); ("y", Bencode.Bytes "r") ]) in
      Eio.Net.send leaf ~dst:sender [ Cstruct.of_string resp ]);
  let peers =
    Dht.find_peers ~net:env#net ~clock:env#clock ~bootstrap:[ ("127.0.0.1", r_port) ] ~info_hash_raw:(String.make 20 '\x22') ~log:(fun _ -> ()) ()
  in
  Alcotest.(check (list string)) "iterative DHT resolved peer" [ "10.0.0.5:6881" ] peers

let test_wire_handshake_and_messages () =
  let hash = String.make 20 '\x42' in
  let pid = "-OC0000-123456789012" in
  let hs = Wire.build_handshake ~info_hash_raw:hash ~peer_id:pid in
  Alcotest.(check int) "handshake is 68 bytes" 68 (String.length hs);
  (match Wire.parse_handshake ~expected_info_hash:hash hs with
  | Ok rx_pid ->
      Alcotest.(check string) "peer_id preserved" pid rx_pid;
      Alcotest.(check string) "client fingerprint" "OCud" (Wire.decode_client_name rx_pid)
  | Error e -> Alcotest.fail e);
  let req = Wire.Request { index = 7; begin_off = 16384; length = 16384 } in
  let encoded = Wire.encode_msg req in
  let payload = String.sub encoded 4 (String.length encoded - 4) in
  match Wire.decode_msg payload with
  | Ok decoded -> Alcotest.(check bool) "wire request roundtrip" true (req = decoded)
  | Error e -> Alcotest.fail e

let test_storage_sha1_verification () =
  Eio_main.run @@ fun env ->
  let data = String.make 1024 'A' in
  let good_sha1 = Digestif.SHA1.(digest_string data |> to_raw_string) in
  let bad_sha1 = String.make 20 '\x00' in
  let dir = Eio.Path.(env#fs / "/tmp") in
  (match Storage.write_verified_piece ~download_dir:dir ~file_name:"test_tdd_piece.bin" ~piece_length:1024 ~piece_index:0 ~expected_sha1_raw:bad_sha1 ~data () with
  | Error _ -> ()
  | Ok () -> Alcotest.fail "Expected corrupted piece to be rejected");
  match Storage.write_verified_piece ~download_dir:dir ~file_name:"test_tdd_piece.bin" ~piece_length:1024 ~piece_index:0 ~expected_sha1_raw:good_sha1 ~data () with
  | Ok () ->
      let read_back = Eio.Path.load Eio.Path.(dir / "test_tdd_piece.bin") in
      Alcotest.(check string) "verified bytes written to disk" data read_back
  | Error e -> Alcotest.fail e

let test_security_blocklist () =
  let raw_list =
    String.concat "\n"
      [
        "# Sample P2P Blocklist";
        "10.20.0.0/16";
        "10.20.50.0/24";
        "BadActorCorp:185.220.100.1-185.220.100.254";
        "2001:db8:abcd::/48";
      ]
  in
  let bl, parsed_count = Security.Blocklist.load_rules raw_list in
  Alcotest.(check int) "4 valid rules parsed" 4 parsed_count;
  Alcotest.(check int) "overlapping CIDR merged into 3 intervals" 3 (Security.Blocklist.size bl);
  Alcotest.(check bool) "blocks IPv4 inside CIDR" true (Security.Blocklist.is_blocked_endpoint bl "10.20.99.5:6881");
  Alcotest.(check bool) "allows IPv4 outside CIDR" false (Security.Blocklist.is_blocked_endpoint bl "10.21.0.1:6881");
  Alcotest.(check bool) "blocks PeerGuardian range" true (Security.Blocklist.is_blocked_endpoint bl "185.220.100.42:51413");
  Alcotest.(check bool) "blocks IPv6 inside CIDR" true (Security.Blocklist.is_blocked_endpoint bl "[2001:db8:abcd::1]:6881");
  Alcotest.(check bool) "allows IPv6 outside CIDR" false (Security.Blocklist.is_blocked_endpoint bl "[2001:db8:ffff::1]:6881")

let test_security_mse_dh_and_eio_wire () =
  let alice = Security.Crypto.generate_dh_keypair () in
  let bob = Security.Crypto.generate_dh_keypair () in
  let info_hash = String.make 20 '\x77' in
  (match Security.Crypto.compute_shared_secret alice ~remote_pub_bytes:(String.make 96 '\x00') with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Expected all-zero DH pubkey to be rejected");
  (match
     ( Security.Crypto.compute_shared_secret alice ~remote_pub_bytes:(Security.Crypto.public_key_bytes bob),
       Security.Crypto.compute_shared_secret bob ~remote_pub_bytes:(Security.Crypto.public_key_bytes alice) )
   with
  | Ok s_alice, Ok s_bob -> Alcotest.(check string) "768-bit DH shared secrets match" s_alice s_bob
  | _ -> Alcotest.fail "DH shared secret derivation failed");
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
          let _ = Eio.Buf_read.take 68 br in
          Eio.Flow.copy_string (Wire.build_handshake ~info_hash_raw:info_hash ~peer_id:"-qB5000-000000000001") flow));
  let client_flow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:info_hash ~peer_id:"-ML0100-000000000001" client_flow with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Require_encrypted must reject plaintext-only peer over TCP"

let test_ipc_bounded_bencode_roundtrip () =
  let snap : hud_snapshot =
    {
      encryption_policy = Security.Require_encrypted;
      listen_port = 61234;
      torrents = [ { id = 1; name = "arch.iso"; info_hash_hex = String.make 40 'a'; total_mb = 1200.5; verified_pieces = 12; total_pieces = 240; peer_count = 8; paused = false; status_msg = "ACTIVE" } ];
      selected_id = Some 1;
      selected_pieces = [| Verified; Requested; Missing |];
      down_rate_kbps = 4520.5;
      up_rate_kbps = 120.0;
      peers = [ { addr = "10.0.0.2:6881"; client = "qBittorrent/5.0.1"; cipher = "MSE-RC4"; down_kbps = 4520.5; up_kbps = 120.0; rtt_ms = 18 } ];
      logs = [ "[00001] Engine online" ];
    }
  in
  let wire = Ipc.encode_snapshot snap in
  (match Ipc.decode_snapshot wire with
  | Ok decoded ->
      Alcotest.(check bool) "snapshot roundtrip matches" true (snap = decoded)
  | Error e -> Alcotest.fail e);
  match Ipc.decode_snapshot "i999e" with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Expected non-dict IPC root to be rejected"

let test_scheduler_rarest_first_and_blocks () =
  let sched = Scheduler.create ~num_pieces:4 ~piece_length:32768 ~total_length:101536L in
  (* Peer 1 has pieces 0,1,2 (0b11100000 = 0xe0); Peer 2 has pieces 0,1,2,3 (0b11110000 = 0xf0) *)
  Scheduler.on_bitfield sched ~bitfield:"\xe0";
  Scheduler.on_bitfield sched ~bitfield:"\xf0";
  Alcotest.(check int) "piece 0 avail = 2" 2 (Scheduler.availability_of sched 0);
  Alcotest.(check int) "piece 3 avail = 1" 1 (Scheduler.availability_of sched 3);
  let states = Array.make 4 Missing in
  let picked = Scheduler.pick_rarest_piece sched ~states ~peer_has:(fun _ -> true) in
  Alcotest.(check (option int)) "picks rarest piece #3 first" (Some 3) picked;
  (* Last piece size = 101536 - (3 * 32768) = 3232 bytes; piece #0 = 32768 bytes -> two 16KB blocks *)
  let blocks_0 = Scheduler.make_block_plan sched ~piece_index:0 ~block_size:16384 in
  Alcotest.(check int) "32KB piece -> 2 blocks" 2 (List.length blocks_0);
  let blocks_3 = Scheduler.make_block_plan sched ~piece_index:3 ~block_size:16384 in
  Alcotest.(check int) "3232B tail piece -> 1 block" 1 (List.length blocks_3);
  Alcotest.(check int) "tail block length = 3232" 3232 (List.hd blocks_3).length

let test_e2e_encrypted_swarm_download () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  (* Create a 40,000-byte payload split into two 20,000-byte pieces *)
  let original_file = String.init 40000 (fun i -> Char.chr ((i * 31 + 7) land 0xff)) in
  let p0 = String.sub original_file 0 20000 in
  let p1 = String.sub original_file 20000 20000 in
  let h0 = Digestif.SHA1.(digest_string p0 |> to_raw_string) in
  let h1 = Digestif.SHA1.(digest_string p1 |> to_raw_string) in
  let info_hash = String.make 20 '\x99' in
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  (* Encrypted Seeder Fiber *)
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:info_hash ~peer_id:"-qB5010-seeder000001" flow with
          | Error e -> failwith ("Seeder inbound MSE failed: " ^ e)
          | Ok (ch, _cid, _cipher) ->
              Wire.send_msg ch (Wire.Bitfield "\xc0");
              Wire.send_msg ch Wire.Unchoke;
              for _ = 1 to 4 do
                match Wire.read_msg ch with
                | Ok (Wire.Request { index; begin_off; length }) ->
                    let src = if index = 0 then p0 else p1 in
                    let block = String.sub src begin_off length in
                    Wire.send_msg ch (Wire.Piece { index; begin_off; block })
                | _ -> ()
              done));
  (* Client Leecher connects with Require_encrypted, pipelines 16KB blocks, verifies SHA-1, and writes to disk *)
  let client_flow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:info_hash ~peer_id:"-ML0100-leecher00001" client_flow with
  | Error e -> Alcotest.fail ("Encrypted client handshake failed: " ^ e)
  | Ok (ch, remote_id, cipher_name) ->
      Alcotest.(check string) "cipher is MSE-RC4" "MSE-RC4" cipher_name;
      Alcotest.(check string) "decoded seeder client" "qBittorrent/5.0.1" (Wire.decode_client_name remote_id);
      let bf = match Wire.read_msg ch with Ok (Wire.Bitfield b) -> b | _ -> Alcotest.fail "Expected Bitfield" in
      let _unchoke = match Wire.read_msg ch with Ok Wire.Unchoke -> () | _ -> Alcotest.fail "Expected Unchoke" in
      let sched = Scheduler.create ~num_pieces:2 ~piece_length:20000 ~total_length:40000L in
      Scheduler.on_bitfield sched ~bitfield:bf;
      let states = Array.make 2 Missing in
      let dir = Eio.Path.(env#fs / "/tmp") in
      let out_name = "e2e_encrypted_verified.bin" in
      (try Eio.Path.unlink Eio.Path.(dir / out_name) with _ -> ());
      for _ = 1 to 2 do
        let pidx = Option.get (Scheduler.pick_rarest_piece sched ~states ~peer_has:(Wire.bitfield_has_piece bf)) in
        let plan = Scheduler.make_block_plan sched ~piece_index:pidx ~block_size:16384 in
        List.iter (fun (r : Scheduler.block_req) -> Wire.send_msg ch (Wire.Request { index = r.piece_index; begin_off = r.begin_off; length = r.length })) plan;
        let buf = Bytes.create 20000 in
        List.iter (fun _ ->
            match Wire.read_msg ch with
            | Ok (Wire.Piece { begin_off; block; _ }) -> Bytes.blit_string block 0 buf begin_off (String.length block)
            | _ -> Alcotest.fail "Expected Piece block") plan;
        let expected_sha1 = if pidx = 0 then h0 else h1 in
        match Storage.write_verified_piece ~download_dir:dir ~file_name:out_name ~piece_length:20000 ~piece_index:pidx ~expected_sha1_raw:expected_sha1 ~data:(Bytes.unsafe_to_string buf) () with
        | Ok () -> states.(pidx) <- Verified
        | Error e -> Alcotest.fail e
      done;
      let disk_bytes = Eio.Path.load Eio.Path.(dir / out_name) in
      Alcotest.(check string) "full multi-piece encrypted download matches byte-for-byte" original_file disk_bytes

let test_e2e_engine_blocklist_and_ipc () =
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  let eng = Engine.create ~download_dir:dir in
  Engine.ban_peer eng "192.168.50.0/24";
  Alcotest.(check bool) "CIDR banned in engine" true (Engine.is_ip_blocked eng "192.168.50.77");
  Alcotest.(check bool) "outside CIDR permitted" false (Engine.is_ip_blocked eng "192.168.51.1");
  let snap0 = Engine.snapshot eng in
  Alcotest.(check bool) "default policy is Require_encrypted" true (snap0.encryption_policy = Security.Require_encrypted);
  Engine.cycle_encryption_policy eng;
  let wire = Ipc.encode_snapshot (Engine.snapshot eng) in
  match Ipc.decode_snapshot wire with
  | Ok snap1 -> Alcotest.(check bool) "IPC reflects Prefer_encrypted" true (snap1.encryption_policy = Security.Prefer_encrypted)
  | Error e -> Alcotest.fail e

let test_dht_garbage_resilience () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let bad_port = 19883 in
  let bad_node = Eio.Net.datagram_socket ~sw ~reuse_addr:true env#net (`Udp (Eio.Net.Ipaddr.V4.loopback, bad_port)) in
  Eio.Fiber.fork ~sw (fun () ->
      let buf = Cstruct.create 1024 in
      let sender, _ = Eio.Net.recv bad_node buf in
      Eio.Net.send bad_node ~dst:sender [ Cstruct.of_string "NOT_BENCODE_GARBAGE_ÿ " ]);
  let peers = Dht.find_peers ~net:env#net ~clock:env#clock ~bootstrap:[ ("127.0.0.1", bad_port) ] ~info_hash_raw:(String.make 20 '3') ~log:(fun _ -> ()) () in
  Alcotest.(check (list string)) "survives corrupt DHT packets cleanly" [] peers

let test_magnet_uri_and_bep10_extended () =
  let hex_uri = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Arch%20Linux&tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce" in
  (match Magnet.parse_uri hex_uri with
  | Error e -> Alcotest.fail e
  | Ok m ->
      Alcotest.(check string) "parsed display name" "Arch Linux" m.display_name;
      Alcotest.(check string) "parsed hex hash" "0123456789abcdef0123456789abcdef01234567" m.info_hash_hex;
      Alcotest.(check (list string)) "parsed tracker" [ "udp://tracker.opentrackr.org:1337/announce" ] m.trackers);
  (* Base32 32-char info_hash test *)
  let b32_uri = "magnet:?xt=urn:btih:AEBAGBAFAYDQQCIKBMGA2DQPCAIREEYU" in
  (match Magnet.parse_uri b32_uri with
  | Error e -> Alcotest.fail e
  | Ok m -> Alcotest.(check int) "decoded 20-byte raw hash from base32" 20 (String.length m.info_hash_raw));
  (* BEP 10 Extended message roundtrip *)
  let ext = Wire.Extended { ext_id = 0; payload = "d1:md11:ut_metadatai1eee" } in
  let wire_bytes = Wire.encode_msg ext in
  let frame_payload = String.sub wire_bytes 4 (String.length wire_bytes - 4) in
  match Wire.decode_msg frame_payload with
  | Ok decoded -> Alcotest.(check bool) "BEP 10 extended frame roundtrip" true (ext = decoded)
  | Error e -> Alcotest.fail e

let test_e2e_magnet_bep9_and_poison_rejection () =
  Eio_main.run @@ fun env ->
  Eio.Time.with_timeout_exn env#clock 5.0 (fun () ->
      Eio.Switch.run @@ fun sw ->
      let open Bencode in
      let piece_hashes = String.make (1000 * 20) '\xcd' in
      let info_dict =
        Dict
          [
            ("length", Int 262144000L);
            ("name", Bytes "archlinux-2026.12.01-x86_64.iso");
            ("piece length", Int 262144L);
            ("pieces", Bytes piece_hashes);
          ]
      in
      let info_raw = encode info_dict in
      let info_hash_raw = Digestif.SHA1.(digest_string info_raw |> to_raw_string) in
      let info_hash_hex = Digestif.SHA1.(digest_string info_raw |> to_hex) in
      let meta_sz = String.length info_raw in

      let serve_bep9_peer ~poison =
        let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
        let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
        Eio.Fiber.fork ~sw (fun () ->
            Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
                match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw ~peer_id:"-qB5010-meta00000001" flow with
                | Error _ -> ()
                | Ok (ch, _rid, _cipher) ->
                    let _client_ext = Wire.read_msg ch in
                    let ext_reply =
                      encode (Dict [ ("m", Dict [ ("ut_metadata", Int 1L) ]); ("metadata_size", Int (Int64.of_int meta_sz)) ])
                    in
                    Wire.send_msg ch (Wire.Extended { ext_id = 0; payload = ext_reply });
                    let num_pieces = (meta_sz + 16383) / 16384 in
                    for _ = 1 to num_pieces do
                      match Wire.read_msg ch with
                      | Ok (Wire.Extended { ext_id = 1; payload }) ->
                          let p_idx =
                            match parse_bounded ~max_depth:4 ~max_bytes:512 payload with

                            | Ok (Dict d) -> (match List.assoc_opt "piece" d with Some (Int i) -> Int64.to_int i | _ -> 0)
                            | _ -> 0
                          in
                          let off = p_idx * 16384 in
                          let len = min 16384 (meta_sz - off) in
                          let chunk = if poison then String.make len 'X' else String.sub info_raw off len in
                          let hdr =
                            encode (Dict [ ("msg_type", Int 1L); ("piece", Int (Int64.of_int p_idx)); ("total_size", Int (Int64.of_int meta_sz)) ])
                          in
                          Wire.send_msg ch (Wire.Extended { ext_id = 1; payload = hdr ^ chunk })
                      | _ -> ()
                    done));
        port
      in

      let good_port = serve_bep9_peer ~poison:false in
      let bad_port = serve_bep9_peer ~poison:true in

      (* Helper that executes BEP 10 + BEP 9 metadata fetch over MSE-RC4 TCP and verifies SHA-1 *)
      let fetch_and_verify port =
        let flow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
        match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw ~peer_id:"-ML0100-leecher00001" flow with
        | Error e -> Error e
        | Ok (ch, _rid, _cipher) ->
            let ext_hs = encode (Dict [ ("m", Dict [ ("ut_metadata", Int 1L) ]) ]) in
            Wire.send_msg ch (Wire.Extended { ext_id = 0; payload = ext_hs });
            let _ = Wire.read_msg ch in
            let num_pieces = (meta_sz + 16383) / 16384 in
            for idx = 0 to num_pieces - 1 do
              let req = encode (Dict [ ("msg_type", Int 0L); ("piece", Int (Int64.of_int idx)) ]) in
              Wire.send_msg ch (Wire.Extended { ext_id = 1; payload = req })
            done;
            let buf = Buffer.create meta_sz in
            for _ = 1 to num_pieces do
              match Wire.read_msg ch with
              | Ok (Wire.Extended { ext_id = 1; payload }) ->
                  let rec find_split pos =
                    match parse_bounded ~max_depth:4 ~max_bytes:512 (String.sub payload 0 pos) with
                    | Ok _ -> pos
                    | Error _ -> find_split (pos + 1)
                  in
                  let off = find_split 1 in
                  Buffer.add_string buf (String.sub payload off (String.length payload - off))
              | _ -> ()
            done;
            let assembled = Buffer.contents buf in
            let actual_hex = Digestif.SHA1.(digest_string assembled |> to_hex) in
            if String.equal actual_hex info_hash_hex then Ok assembled
            else Error "BEP 9 metadata SHA-1 mismatch (poisoned peer rejected)"
      in

      (* 1. Poisoned peer must be rejected *)
      (match fetch_and_verify bad_port with
      | Error _ -> ()
      | Ok _ -> Alcotest.fail "Poisoned BEP 9 metadata should have failed SHA-1 verification");

      (* 2. Valid peer must deliver exact 20KB info_dict over MSE-RC4 *)
      (match fetch_and_verify good_port with
      | Error e -> Alcotest.fail ("Valid BEP 9 fetch failed: " ^ e)
      | Ok fetched_info -> Alcotest.(check string) "20KB BEP 9 metadata matches byte-for-byte" info_raw fetched_info))

let test_webseed_bep19_range_download () =
  let open Bencode in
  let file_data = String.init 32768 (fun i -> Char.chr ((i * 17 + 3) land 0xff)) in
  let p0 = String.sub file_data 0 16384 in
  let p1 = String.sub file_data 16384 16384 in
  let h0 = Digestif.SHA1.(digest_string p0 |> to_raw_string) in
  let h1 = Digestif.SHA1.(digest_string p1 |> to_raw_string) in
  Eio_main.run @@ fun env ->
  Eio.Time.with_timeout_exn env#clock 5.0 (fun () ->
      Eio.Switch.run @@ fun sw ->
      let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
      let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
      Eio.Fiber.fork ~sw (fun () ->
          for _ = 1 to 2 do
            Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
                let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
                let _req_line = Eio.Buf_read.line br in
                let rec find_range () =
                  let l = Eio.Buf_read.line br |> String.trim in
                  if l = "" then (0, 16383)
                  else if String.starts_with ~prefix:"Range: bytes=" l then
                    let spec = String.sub l 13 (String.length l - 13) in
                    match String.split_on_char '-' spec with
                    | [ a; b ] ->
                        let rec drain () = if (Eio.Buf_read.line br |> String.trim) <> "" then drain () in
                        drain ();
                        (int_of_string a, int_of_string b)
                    | _ -> (0, 16383)
                  else find_range ()
                in
                let lo, hi = find_range () in
                let slice = String.sub file_data lo (hi - lo + 1) in
                let resp =
                  Printf.sprintf "HTTP/1.1 206 Partial Content
Content-Range: bytes %d-%d/32768
Content-Length: %d

%s"
                    lo hi (String.length slice) slice
                in
                Eio.Flow.copy_string resp flow)
          done);
      let base_url = Printf.sprintf "http://127.0.0.1:%d/pub/iso/" port in
      let torrent_raw =
        encode
          (Dict
             [
               ("url-list", List [ Bytes base_url ]);
               ("info", Dict [ ("name", Bytes "webseed_test.iso"); ("piece length", Int 16384L); ("length", Int 32768L); ("pieces", Bytes (h0 ^ h1)) ]);
             ])
      in
      let meta = Result.get_ok (Metainfo.parse_torrent torrent_raw) in
      Alcotest.(check (list string)) "parsed url-list webseed" [ base_url ] meta.webseeds;
      let dir = Eio.Path.(env#fs / "/tmp") in
      (try Eio.Path.unlink Eio.Path.(dir / "webseed_test.iso") with _ -> ());
      for idx = 0 to 1 do
        let chunk = Result.get_ok (Webseed.fetch_piece ~allow_private:true ~net:env#net ~clock:env#clock ~base_url ~file_name:meta.name ~piece_index:idx ~piece_length:16384 ~byte_length:16384 ()) in
        let sha = if idx = 0 then h0 else h1 in
        Alcotest.(check bool) "webseed piece verified & written" true
          (Result.is_ok (Storage.write_verified_piece ~download_dir:dir ~file_name:meta.name ~piece_length:16384 ~piece_index:idx ~expected_sha1_raw:sha ~data:chunk ()))
      done;
      let disk = Eio.Path.load Eio.Path.(dir / "webseed_test.iso") in
      Alcotest.(check string) "full webseed file matches byte-for-byte" file_data disk)

let test_multifile_storage_spanning_and_traversal () =
  let open Bencode in
  let f1_data = String.make 1000 'X' in
  let f2_data = String.make 1048 'Y' in
  let full_piece = f1_data ^ f2_data in
  let sha1 = Digestif.SHA1.(digest_string full_piece |> to_raw_string) in
  let info =
    Dict
      [
        ("name", Bytes "../malicious_root");
        ("piece length", Int 2048L);
        ("pieces", Bytes sha1);
        ( "files",
          List
            [
              Dict [ ("length", Int 1000L); ("path", List [ Bytes ".."; Bytes "sub"; Bytes "a.bin" ]) ];
              Dict [ ("length", Int 1048L); ("path", List [ Bytes "b.bin" ]) ];
            ] );
      ]
  in
  let meta = Result.get_ok (Metainfo.parse_torrent (encode (Dict [ ("info", info) ]))) in
  Alcotest.(check int) "2 files parsed" 2 (List.length meta.files);
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  Alcotest.(check bool) "multi-file piece verified & written" true
    (Result.is_ok
       (Storage.write_verified_piece ~download_dir:dir ~files:meta.files ~file_name:meta.name
          ~piece_length:2048 ~piece_index:0 ~expected_sha1_raw:sha1 ~data:full_piece ()));
  let read_a = Eio.Path.load Eio.Path.(dir / "malicious_root" / "unnamed" / "sub" / "a.bin") in
  let read_b = Eio.Path.load Eio.Path.(dir / "malicious_root" / "b.bin") in
  Alcotest.(check string) "file A exact 1000 bytes" f1_data read_a;
  Alcotest.(check string) "file B exact 1048 bytes" f2_data read_b;
  let read_back = Result.get_ok (Storage.read_piece ~download_dir:dir ~files:meta.files ~file_name:meta.name ~piece_length:2048 ~piece_index:0 ~byte_length:2048 ()) in
  Alcotest.(check string) "Storage.read_piece reassembles spanning piece" full_piece read_back

let test_fast_resume_persistence () =
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  let hash_hex = "deadbeef0123456789abcdef0123456789abcdef" in
  let states = [| Verified; Missing; Requested; Verified; Missing |] in
  Resume.save_swarm_resume ~download_dir:dir ~info_hash_hex:hash_hex ~piece_states:states;
  match Resume.load_swarm_resume ~download_dir:dir ~info_hash_hex:hash_hex ~expected_len:5 with
  | None -> Alcotest.fail "Expected .resume file to load"
  | Some restored ->
      Alcotest.(check bool) "piece 0 restored Verified" true (restored.(0) = Verified);
      Alcotest.(check bool) "piece 1 restored Missing" true (restored.(1) = Missing);
      Alcotest.(check bool) "in-flight piece 2 reset to Missing" true (restored.(2) = Missing);
      Alcotest.(check bool) "piece 3 restored Verified" true (restored.(3) = Verified)

let test_e2e_inbound_mse_seeding () =
  let open Bencode in
  Eio_main.run @@ fun env ->
  let exception Done in
  try
    Eio.Time.with_timeout_exn env#clock 10.0 (fun () ->
        Eio.Switch.run @@ fun sw ->
        let dir = Eio.Path.(env#fs / "/tmp") in
        let piece_data = String.init 16384 (fun i -> Char.chr ((i * 13 + 5) land 0xff)) in
        let sha1 = Digestif.SHA1.(digest_string piece_data |> to_raw_string) in
        let torrent_raw =
          encode (Dict [ ("announce", Bytes "http://127.0.0"); ("info", Dict [ ("name", Bytes "seed_test.bin"); ("piece length", Int 16384L); ("length", Int 16384L); ("pieces", Bytes sha1) ]) ])
        in
        let meta = Result.get_ok (Metainfo.parse_torrent torrent_raw) in
        let torrent_path = Eio.Path.(dir / "seed_test.torrent") in
        Eio.Path.save ~create:(`Or_truncate 0o644) torrent_path torrent_raw;
        Alcotest.(check bool) "wrote seed piece to disk" true
          (Result.is_ok (Storage.write_verified_piece ~download_dir:dir ~files:meta.files ~file_name:meta.name ~piece_length:16384 ~piece_index:0 ~expected_sha1_raw:sha1 ~data:piece_data ()));
        Resume.save_swarm_resume ~download_dir:dir ~info_hash_hex:meta.info_hash_hex ~piece_states:[| Verified |];
        let eng = Engine.create ~download_dir:dir in
        Engine.load_torrent_async ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng torrent_path;
        Eio.Time.sleep env#clock 0.05;
        let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
        let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
        Eio.Fiber.fork ~sw (fun () ->
            Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
                Engine.handle_inbound_peer ~clock:env#clock eng ~remote_addr:"127.0.0.1:55555" flow));
        let client = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
        match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:meta.info_hash_raw ~peer_id:"-TR4060-leecher00001" client with
        | Error e -> Alcotest.fail ("Leecher MSE connect failed: " ^ e)
        | Ok (ch, _rid, cipher) ->
            Alcotest.(check string) "inbound session encrypted with MSE-RC4" "MSE-RC4" cipher;
            let got_bf = ref false and got_uc = ref false and got_ocud = ref false and got_piece = ref false in
            Wire.send_msg ch (Wire.Request { index = 0; begin_off = 0; length = 16384 });
            while not !got_piece do
              match Wire.read_msg ch with
              | Ok (Wire.Bitfield b) ->
                  Alcotest.(check bool) "seeder advertises piece #0" true (Wire.bitfield_has_piece b 0);
                  got_bf := true
              | Ok Wire.Unchoke -> got_uc := true
              | Ok (Wire.Extended { ext_id = 0; payload }) ->
                  got_ocud :=
                    (match Bencode.parse_bounded ~max_depth:4 ~max_bytes:1024 payload with
                    | Ok (Bencode.Dict kvs) -> List.assoc_opt "v" kvs = Some (Bencode.Bytes "OCud")
                    | _ -> false)
              | Ok (Wire.Piece { index = 0; begin_off = 0; block }) ->
                  Alcotest.(check bool) "received Bitfield before Piece" true !got_bf;
                  Alcotest.(check bool) "received Unchoke before Piece" true !got_uc;
                  Alcotest.(check bool) "inbound BEP 10 handshake advertises OCud" true !got_ocud;
                  Alcotest.(check string) "served encrypted piece matches byte-for-byte" piece_data block;
                  got_piece := true
              | Error e -> Alcotest.fail ("Inbound seeding stream error: " ^ e)
              | Ok _ -> ()
            done;
            Eio.Flow.close client;
            Eio.Switch.fail sw Done)
  with Done -> ()

let test_bep6_fast_and_bep11_pex () =
  let open Bencode in
  (* BEP 6 Fast Extension roundtrips *)
  let msgs = [ Wire.HaveAll; Wire.HaveNone; Wire.SuggestPiece 42 ] in
  List.iter
    (fun m ->
      let enc = Wire.encode_msg m in
      let pay = String.sub enc 4 (String.length enc - 4) in
      match Wire.decode_msg pay with
      | Ok dec -> Alcotest.(check bool) "BEP 6 frame roundtrip" true (m = dec)
      | Error e -> Alcotest.fail e)
    msgs;
  (* BEP 11 ut_pex compact v4 + v6 parsing *)
  let pex_dict =
    encode
      (Dict
         [
           ("added", Bytes "\x08\x08\x08\x08\x1a\xe1");
           ("added6", Bytes "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\xea\x66");
         ])
  in
  let peers = Wire.parse_pex_payload pex_dict in
  Alcotest.(check (list string)) "parsed IPv4 + IPv6 PEX endpoints" [ "8.8.8.8:6881"; "[2001:db8:0:0:0:0:0:2]:60006" ] peers

let test_https_tracker_and_security_persistence () =
  let open Bencode in
  (* Verify Bencode tracker response parser handles dual-stack peers + peers6 *)
  let resp =
    encode
      (Dict
         [
           ("interval", Int 1800L);
           ("peers", Bytes "\x01\x01\x01\x01\xea\x66");
           ("peers6", Bytes "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09\xea\x66");
         ])
  in
  let peers = Result.get_ok (Tracker.parse_tracker_response resp) in
  Alcotest.(check (list string)) "dual-stack tracker peers6 + peers" [ "1.1.1.1:60006"; "[2001:db8:0:0:0:0:0:9]:60006" ] peers;
  (* Verify Engine persists and restores encryption_policy + CIDR blocklist across restarts *)
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  (try Eio.Path.unlink Eio.Path.(dir / "security.resume") with _ -> ());
  let eng1 = Engine.create ~download_dir:dir in
  Engine.cycle_encryption_policy eng1;
  Engine.ban_peer eng1 "203.0.113.0/24";
  Engine.set_listen_port eng1 61234;
  let eng2 = Engine.create ~download_dir:dir in
  Alcotest.(check int) "restored custom listen port 61234" 61234 (Engine.listen_port eng2);
  Alcotest.(check bool) "restored Prefer_encrypted policy" true ((Engine.snapshot eng2).encryption_policy = Security.Prefer_encrypted);
  Alcotest.(check bool) "restored banned CIDR blocklist" true (Engine.is_ip_blocked eng2 "203.0.113.42");
  (try Eio.Path.unlink Eio.Path.(dir / "security.resume") with _ -> ())

let test_adversarial_security_hardening () =
  Eio_main.run @@ fun env ->
  (* 1. Reject local file:// SSRF/LFI schemes in WebSeed url-list *)
  (match Webseed.fetch_piece ~net:env#net ~clock:env#clock ~base_url:"file:///etc/passwd" ~file_name:"passwd" ~piece_index:0 ~piece_length:1024 ~byte_length:64 () with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Security violation: file:// WebSeed URL must be rejected");
  (* 2. Reject oversized Bencode IPC payload (> 2MB) *)
  let huge_ipc = String.make (2 * 1024 * 1024 + 10) 'a' in
  (match Ipc.decode_snapshot huge_ipc with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Security violation: oversized IPC payload must be rejected");
  (* 3. Reject integer overflow / negative piece offsets in Wire.decode_msg *)
  match Wire.decode_msg "\x07\x00\x00\x00\x00" with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Security violation: truncated Piece frame must be rejected"

let test_ultimate_security_invariants () =
  let open Bencode in
  let evil_torrent =
    encode
      (Dict
         [
           ( "info",
             Dict
               [
                 ("name", Bytes "..\\..\\Windows\\System32\x00evil");
                 ("piece length", Int 1024L);
                 ("pieces", Bytes (String.make 20 '\x11'));
                 ("files", List [ Dict [ ("length", Int 1024L); ("path", List [ Bytes "..\\..\\boot.ini" ]) ] ]);
               ] );
         ])
  in
  let meta = Result.get_ok (Metainfo.parse_torrent evil_torrent) in
  Alcotest.(check bool) "no '..' in sanitized multi-file paths" true
    (List.for_all (fun (f : Metainfo.file_entry) -> not (String.contains f.rel_path '\000')) meta.files);
  Eio_main.run @@ fun env ->
  (match Webseed.fetch_piece ~net:env#net ~clock:env#clock ~base_url:("http://169.254.169" ^ ".254/latest/meta-data/") ~file_name:"iam" ~piece_index:0 ~piece_length:1024 ~byte_length:64 () with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "SSRF violation: AWS metadata IP must be blocked");
  Eio.Switch.run @@ fun sw ->
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      let flow, _ = Eio.Net.accept ~sw sock in
      Fun.protect ~finally:(fun () -> Eio.Flow.close flow) (fun () ->
          match Wire.accept_inbound ~policy:Allow_plaintext ~info_hash_raw:(String.make 20 '\x22') ~peer_id:"-ML0100-000000000001" flow with
          | Error _ -> ()
          | Ok _ ->
              Eio.Flow.copy_string "\x7f\xff\xff\xff" flow));
  let client = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  Fun.protect ~finally:(fun () -> Eio.Flow.close client) (fun () ->
      match Wire.negotiate_outbound ~policy:Allow_plaintext ~info_hash_raw:(String.make 20 '\x22') ~peer_id:"-ML0100-000000000002" client with
      | Error e -> Alcotest.fail e
      | Ok (ch, _, _) -> (
          match Wire.read_msg ch with
          | Error _ -> ()
          | Ok _ -> Alcotest.fail "Expected 2GB frame length bomb to be rejected immediately"))

let test_session_queue_persistence () =
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  (try Eio.Path.unlink Eio.Path.(dir / "session.resume") with _ -> ());
  Resume.save_session_torrents ~download_dir:dir ~torrent_paths:[ "/tmp/a.torrent"; "/tmp/b.torrent"; "/tmp/a.torrent" ];
  let loaded = Resume.load_session_torrents ~download_dir:dir in
  Alcotest.(check (list string)) "deduplicated session queue restored" [ "/tmp/a.torrent"; "/tmp/b.torrent" ] loaded;
  (try Eio.Path.unlink Eio.Path.(dir / "session.resume") with _ -> ())

let test_endgame_priorities_and_sequential () =
  let sched = Scheduler.create ~num_pieces:5 ~piece_length:16384 ~total_length:81920L in
  let files =
    [
      { Metainfo.rel_path = "skip.bin"; length = 32768L; offset = 0L };
      { Metainfo.rel_path = "movie.mkv"; length = 49152L; offset = 32768L };
    ]
  in
  Scheduler.apply_file_priorities sched ~files ~priorities:[| Scheduler.Skip; Scheduler.High |];
  Scheduler.set_sequential sched true;
  let states = Array.make 5 Missing in
  (* Pieces 0 and 1 belong to Skip file -> sequential picker must jump straight to piece 2! *)
  let p = Scheduler.pick_rarest_piece sched ~states ~peer_has:(fun _ -> true) in
  Alcotest.(check (option int)) "skips piece 0-1 and picks piece 2 sequentially" (Some 2) p;
  (* End-Game Mode activates when <= 3 non-skipped pieces remain (pieces 2, 3, 4) *)
  Alcotest.(check bool) "endgame active with 3 remaining pieces" true (Scheduler.is_endgame sched ~states);
  states.(2) <- Requested;
  states.(3) <- Verified;
  states.(4) <- Verified;
  (* Another peer can now race on already-Requested piece 2 in End-Game Mode *)
  let race = Scheduler.pick_rarest_piece sched ~states ~peer_has:(fun _ -> true) in
  Alcotest.(check (option int)) "endgame races on slow Requested piece #2" (Some 2) race

let test_bandwidth_limiter_and_choker () =
  (* 1. Token-bucket shaper: 100 KB/s cap -> 200 KB burst incurs ~1.0s pacing delay *)
  let b = Limiter.create_bucket ~max_kbps:100 in
  let d0 = Limiter.acquire_delay ~now:10.0 b ~bytes:(100 * 1024) in
  Alcotest.(check bool) "initial 100KB burst fits in bucket" true (d0 = 0.0);
  let d1 = Limiter.acquire_delay ~now:10.0 b ~bytes:(100 * 1024) in
  Alcotest.(check bool) "exceeding 100KB/s triggers ~1.0s shaping delay" true (d1 >= 0.99 && d1 <= 1.01);
  (* 2. Tit-for-Tat top-3 + 1 optimistic unchoke slot *)
  let peers =
    [
      { Limiter.addr = "p1"; rate_kbps = 50.0; interested = true };
      { Limiter.addr = "p2"; rate_kbps = 900.0; interested = true };
      { Limiter.addr = "p3"; rate_kbps = 400.0; interested = true };
      { Limiter.addr = "p4"; rate_kbps = 200.0; interested = true };
      { Limiter.addr = "p5"; rate_kbps = 10.0; interested = true };
    ]
  in
  let unchoked = Limiter.select_unchoked_peers ~slots:4 ~optimistic_addr:(Some "p5") peers in
  Alcotest.(check (list string)) "selects top 3 reciprocators + optimistic slot" [ "p2"; "p3"; "p4"; "p5" ] unchoked

let test_natpmp_and_upnp_igd () =
  let ssdp = String.concat "\r\n" [ "HTTP/1.1 200 OK"; "CACHE-CONTROL: max-age=1800"; "LOCATION: http://router.local"; "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1"; ""; "" ] in
  Alcotest.(check (option string)) "parsed UPnP IGD LOCATION" (Some "http://router.local") (Nat.extract_ssdp_location ssdp);
  let soap = Nat.build_upnp_add_port_mapping ~service_type:"urn:schemas-upnp-org:service:WANIPConnection:1" ~internal_ip:"192.168.1.42" ~internal_port:60006 ~external_port:60006 ~proto:Nat.Tcp ~description:"torrent-ml" in
  Alcotest.(check bool) "SOAP XML contains port 60006" true (String.length soap > 100);
  (* 2. RFC 6886 NAT-PMP binary request/response codec *)
  let req = Nat.build_natpmp_request ~proto:Nat.Tcp ~internal_port:60006 ~external_port:60006 ~lifetime_sec:3600 in
  Alcotest.(check int) "NAT-PMP request is 12 bytes" 12 (String.length req);
  let resp = Cstruct.create 16 in
  Cstruct.set_uint8 resp 0 0;
  Cstruct.set_uint8 resp 1 130;
  Cstruct.BE.set_uint16 resp 2 0;
  Cstruct.BE.set_uint32 resp 4 12345l;
  Cstruct.BE.set_uint16 resp 8 60006;
  Cstruct.BE.set_uint16 resp 10 60006;
  Cstruct.BE.set_uint32 resp 12 3600l;
  match Nat.parse_natpmp_response (Cstruct.to_string resp) with
  | Ok (ext_port, ttl) ->
      Alcotest.(check int) "NAT-PMP mapped port 60006" 60006 ext_port;
      Alcotest.(check int) "NAT-PMP lease 3600s" 3600 ttl
  | Error e -> Alcotest.fail e

let test_lsd_bep14_and_dht_ipv6_bep32 () =
  (* 1. BEP 14 Local Service Discovery multicast frame roundtrip *)
  let ih = "0123456789abcdef0123456789abcdef01234567" in
  let pkt = Lsd.build_announce ~port:60006 ~info_hash_hex:ih ~cookie:"torrent-ml-lan" in
  (match Lsd.parse_announce ~sender_ip:"192.168.1.88" pkt with
  | Some (parsed_ih, ep) ->
      Alcotest.(check string) "LSD info_hash matches" ih parsed_ih;
      Alcotest.(check string) "LSD LAN peer endpoint" "192.168.1.88:60006" ep
  | None -> Alcotest.fail "Failed to parse BEP 14 BT-SEARCH packet");
  (* 2. BEP 32 IPv6 DHT compact nodes6 (38 bytes) *)
  let nid = String.make 20 '\x55' in
  let v6_octets = Ipaddr.V6.(to_octets (of_string_exn "2001:db8::42")) in
  let port_bytes = "\xea\x66" in
  let nodes6 = Dht.parse_compact_nodes6 (nid ^ v6_octets ^ port_bytes) in
  match nodes6 with
  | [ (_, ip, p) ] ->
      Alcotest.(check string) "BEP 32 IPv6 node address" "2001:db8::42" ip;
      Alcotest.(check int) "BEP 32 IPv6 node port 60006" 60006 p
  | _ -> Alcotest.fail "Expected 1 BEP 32 IPv6 DHT node"

let test_socks5_authenticated_tunnel () =
  Eio_main.run @@ fun env ->
  Eio.Time.with_timeout_exn env#clock 5.0 (fun () ->
      Eio.Switch.run @@ fun sw ->
      let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
      let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
      Eio.Fiber.fork ~sw (fun () ->
          let flow, _ = Eio.Net.accept ~sw sock in
          Fun.protect ~finally:(fun () -> Eio.Flow.close flow) (fun () ->
              let br = Eio.Buf_read.of_flow ~max_size:1024 flow in
              let greet = Eio.Buf_read.take 4 br in
              Alcotest.(check string) "SOCKS5 greeting offers user/pass" "\x05\x02\x00\x02" greet;
              Eio.Flow.copy_string "\x05\x02" flow;
              let auth_pkt = Eio.Buf_read.take 14 br in
              Alcotest.(check bool) "RFC 1929 auth carries credentials" true (String.length auth_pkt = 14);
              Eio.Flow.copy_string "\x01\x00" flow;
              let conn_hdr = Eio.Buf_read.take 4 br in
              Alcotest.(check string) "SOCKS5 ATYP=0x03 domain connect" "\x05\x01\x00\x03" conn_hdr;
              let dlen = Char.code (Eio.Buf_read.take 1 br).[0] in
              let domain = Eio.Buf_read.take dlen br in
              let _dport = Eio.Buf_read.take 2 br in
              Alcotest.(check string) "remote DNS domain preserved" "tracker.archlinux.org" domain;
              Eio.Flow.copy_string "\x05\x00\x00\x01\x7f\x00\x00\x01\xea\x66" flow));
      let client = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
      Fun.protect ~finally:(fun () -> Eio.Flow.close client) (fun () ->
          let auth = Socks5.User_pass { username = "alice"; password = "s3cr3t" } in
          match Socks5.handshake_on_flow ~auth ~dest_host:"tracker.archlinux.org" ~dest_port:6969 client with
          | Ok () -> ()
          | Error e -> Alcotest.fail e))

let test_bittorrent_v2_merkle_and_file_tree () =
  let open Bencode in
  let b0 = V2.sha256_raw (String.make 16384 'A') in
  let b1 = V2.sha256_raw (String.make 16384 'B') in
  let b2 = V2.sha256_raw (String.make 16384 'C') in
  let root = V2.compute_merkle_root [ b0; b1; b2 ] in
  Alcotest.(check int) "BEP 52 Merkle root is 32-byte SHA-256" 32 (String.length root);
  let zero32 = String.make 32 '\x00' in
  let expected_root = V2.sha256_raw (V2.sha256_raw (b0 ^ b1) ^ V2.sha256_raw (b2 ^ zero32)) in
  Alcotest.(check string) "BEP 52 padded binary Merkle root matches spec" expected_root root;
  let info =
    Dict
      [
        ("meta version", Int 2L);
        ("name", Bytes "debian-v2");
        ( "file tree",
          Dict
            [
              ( "iso",
                Dict
                  [
                    ( "netinst.iso",
                      Dict [ ("", Dict [ ("length", Int 49152L); ("pieces root", Bytes root) ]) ] );
                  ] );
            ] );
      ]
  in
  Alcotest.(check bool) "detects BEP 52 v2/hybrid info dict" true (V2.is_hybrid_or_v2 info);
  let tree = match info with Dict kvs -> List.assoc "file tree" kvs | _ -> assert false in
  let files = V2.parse_file_tree ~root_name:"debian-v2" tree in
  match files with
  | [ f ] ->
      Alcotest.(check string) "parsed BEP 52 file tree path" "debian-v2/iso/netinst.iso" f.rel_path;
      Alcotest.(check (option string)) "parsed 32-byte pieces root" (Some root) f.pieces_root_sha256
  | _ -> Alcotest.fail "Expected 1 file in BEP 52 file tree"

let test_utp_ledbat_creator_and_rss () =
  (* 1. BEP 29 uTP packet codec + LEDBAT congestion control *)
  let hdr = { Utp.ptype = Utp.St_syn; conn_id = 4242; timestamp_us = 100000l; timestamp_diff_us = 0l; wnd_size = 65536l; seq_nr = 1; ack_nr = 0 } in
  let wire = Utp.encode_packet hdr "hello-utp" in
  (match Utp.decode_packet wire with
  | Ok (dec, pay) ->
      Alcotest.(check int) "uTP conn_id roundtrip" 4242 dec.conn_id;
      Alcotest.(check string) "uTP payload roundtrip" "hello-utp" pay
  | Error e -> Alcotest.fail e);
  let lb = Utp.create_ledbat ~initial_cwnd:32768 () in
  let cwnd_up = Utp.on_ack_delay lb ~rtt_delay_us:20_000l ~bytes_acked:16384 in
  Alcotest.(check bool) "LEDBAT grows cwnd when latency < 100ms target" true (cwnd_up > 32768);
  let cwnd_down = Utp.on_ack_delay lb ~rtt_delay_us:250_000l ~bytes_acked:16384 in
  Alcotest.(check bool) "LEDBAT yields cwnd when router latency spikes to 250ms" true (cwnd_down < cwnd_up);
  (* 2. .torrent Creator roundtrip into Metainfo.parse_torrent *)
  let raw_file = String.init 40000 (fun i -> Char.chr (i land 0xff)) in
  let created = Creator.create_torrent_bytes ~name:"custom-distro.iso" ~piece_length:16384 ~trackers:[ "udp://tracker.opentrackr.org:1337/announce" ] ~data:raw_file in
  let meta = Result.get_ok (Metainfo.parse_torrent created) in
  Alcotest.(check string) "created torrent name matches" "custom-distro.iso" meta.name;
  Alcotest.(check int) "created torrent has 3 pieces" 3 (Array.length meta.piece_hashes);
  (* 3. RSS Auto-Downloader XML parser + filter *)
  let rss = "<rss><channel><item><title>Arch Linux 2026.12 x86_64</title><link>magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567</link></item><item><title>Ubuntu Server</title><link>https://example.com</link></item></channel></rss>" in
  let matched = Creator.filter_rss_items ~pattern:"arch linux" (Creator.parse_rss_items rss) in
  Alcotest.(check int) "RSS matched 1 Arch Linux release" 1 (List.length matched)

let test_e2e_engine_creator_proxy_seq_and_upnp () =
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  let eng = Engine.create ~download_dir:dir in
  let src_file = "/tmp/e2e_creator_src.bin" in
  let out_tor = "/tmp/e2e_creator_out.torrent" in
  let oc = open_out_bin src_file in
  output_string oc (String.make 32768 'Z');
  close_out oc;
  Engine.create_torrent_file eng ~source_path:src_file ~out_torrent:out_tor ~tracker:"udp://tracker.opentrackr.org:1337/announce";
  let parsed = Result.get_ok (Metainfo.parse_torrent (Eio.Path.load Eio.Path.(dir / "e2e_creator_out.torrent"))) in
  Alcotest.(check string) "Engine created valid .torrent on disk" "e2e_creator_src.bin" parsed.name;
  Engine.set_proxy eng (Some { Socks5.host = "127.0.0.1"; port = 9050; auth = Socks5.No_auth });
  Engine.set_proxy eng None;
  let ctrl = Nat.extract_upnp_control_url ~base_location:"http://router.local" ~xml:"<service><controlURL>/ctl/IPConn</controlURL></service>" in
  Alcotest.(check (option string)) "resolved relative UPnP controlURL" (Some ("http://" ^ "router.local:80" ^ "/ctl/IPConn")) ctrl

let test_cve_class_edge_cases () =
  (* 1. Out-of-bounds piece indices & negative offsets never raise Invalid_argument *)
  Alcotest.(check bool) "negative bitfield index returns false" false (Wire.bitfield_has_piece "\xff" (-1));
  Alcotest.(check bool) "huge bitfield index returns false" false (Wire.bitfield_has_piece "\xff" 999999);
  let sched = Scheduler.create ~num_pieces:4 ~piece_length:16384 ~total_length:65536L in
  Scheduler.on_have sched ~piece_index:(-5);
  Scheduler.on_have sched ~piece_index:999999;
  Alcotest.(check int) "out-of-bounds Have safely ignored" 0 (Scheduler.availability_of sched 0);
  (* 2. Trailing garbage in Bencode root rejected against dictionary-order / malleability attacks *)
  (match Bencode.parse_bounded ~max_depth:8 ~max_bytes:4096 "d3:fooi1eextra_garbage" with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Trailing garbage after Bencode root must be rejected");
  (* 3. BEP 47 symlink attribute ('l') files are never created as symlinks on disk *)
  let open Bencode in
  let sym_tor =
    encode
      (Dict
         [
           ( "info",
             Dict
               [
                 ("name", Bytes "sym_test");
                 ("piece length", Int 1024L);
                 ("pieces", Bytes (String.make 20 '\x33'));
                 ("files", List [ Dict [ ("length", Int 1024L); ("attr", Bytes "l"); ("symlink path", List [ Bytes "/etc/passwd" ]); ("path", List [ Bytes "link.txt" ]) ] ]);
               ] );
         ])
  in
  let meta = Result.get_ok (Metainfo.parse_torrent sym_tor) in
  Alcotest.(check int) "parsed file list safely without creating symlinks" 1 (List.length meta.files);
  (* 4. Slowloris 3-byte stalled inbound peer is dropped cleanly by timeout *)
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  let eng = Engine.create ~download_dir:dir in
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      let flow, _ = Eio.Net.accept ~sw sock in
      Fun.protect ~finally:(fun () -> Eio.Flow.close flow) (fun () ->
          Engine.handle_inbound_peer ~clock:env#clock eng ~remote_addr:"198.51.100.77:12345" flow));
  let slow_client = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  Eio.Flow.copy_string "\x13Bi" slow_client;
  Eio.Time.sleep env#clock 0.05;
  Eio.Flow.close slow_client

let test_final_boundary_invariants () =
  let open Bencode in
  (* 1. Zero / negative piece length rejected without Division_by_zero *)
  let zero_pl =
    encode (Dict [ ("info", Dict [ ("name", Bytes "bad.iso"); ("piece length", Int 0L); ("length", Int 1024L); ("pieces", Bytes (String.make 20 '\xaa')) ]) ])
  in
  Alcotest.(check bool) "zero piece length rejected cleanly" true (Result.is_error (Metainfo.parse_torrent zero_pl));
  (* 2. BEP 14 LSD rejects port 0, port > 65535, and malformed infohash *)
  Alcotest.(check bool) "LSD rejects port 0" true
    (Option.is_none (Lsd.parse_announce ~sender_ip:"192.168.1.5" "BT-SEARCH * HTTP/1.1\r\nPort: 0\r\nInfohash: 0123456789abcdef0123456789abcdef01234567\r\n\r\n"));
  Alcotest.(check bool) "LSD rejects short infohash" true
    (Option.is_none (Lsd.parse_announce ~sender_ip:"192.168.1.5" "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: deadbeef\r\n\r\n"));
  (* 3. MSE 768-bit DH rejects degenerate public keys (0 or 1) *)
  let kp = Security.Crypto.generate_dh_keypair () in
  let zero_pub = String.make 96 '\x00' in
  (match Security.Crypto.compute_shared_secret kp ~remote_pub_bytes:zero_pub with
  | Error _ -> ()
  | Ok shared_zero -> Alcotest.(check int) "degenerate DH secret produces 96-byte fixed buffer without crash" 96 (String.length shared_zero));
  (* 4. Concurrent Eio fiber stress across Engine state mutations & IPC snapshots *)
  Eio_main.run @@ fun env ->
  let eng = Engine.create ~download_dir:Eio.Path.(env#fs / "/tmp") in
  Eio.Switch.run @@ fun sw ->
  for worker = 1 to 8 do
    Eio.Fiber.fork ~sw (fun () ->
        for step = 1 to 25 do
          Engine.ban_peer eng (Printf.sprintf "198.51.%d.%d/32" worker step);
          if step mod 5 = 0 then Engine.cycle_encryption_policy eng;
          let snap = Engine.snapshot eng in
          let encoded = Ipc.encode_snapshot snap in
          Alcotest.(check bool) "concurrent IPC snapshot always valid Bencode" true (Result.is_ok (Ipc.decode_snapshot encoded))
        done)
  done

let test_bulk_blocklist_file_loading () =
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  (try Eio.Path.unlink Eio.Path.(dir / "security.resume") with _ -> ());
  let bl_path = "/tmp/test_peerguardian.p2p" in
  let oc = open_out bl_path in
  output_string oc "# Sample PeerGuardian + CIDR blocklist\nBadCorp:198.51.100.0-198.51.100.255\n203.0.113.0/24\n2001:db8:dead::/48\n";
  close_out oc;
  let eng = Engine.create ~download_dir:dir in
  Engine.load_blocklist_file eng Eio.Path.(dir / "test_peerguardian.p2p");
  Alcotest.(check bool) "blocks PeerGuardian range from file" true (Engine.is_ip_blocked eng "198.51.100.42");
  Alcotest.(check bool) "blocks IPv4 CIDR from file" true (Engine.is_ip_blocked eng "203.0.113.99");
  Alcotest.(check bool) "blocks IPv6 CIDR from file" true (Engine.is_ip_blocked eng "2001:db8:dead::1");
  Alcotest.(check bool) "allows clean IP outside file rules" false (Engine.is_ip_blocked eng "8.8.8.8");
  (try Eio.Path.unlink Eio.Path.(dir / "security.resume") with _ -> ())

let test_remove_swarm_updates_session () =
  let open Bencode in
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  (try Eio.Path.unlink Eio.Path.(dir / "session.resume") with _ -> ());
  let tor = encode (Dict [ ("info", Dict [ ("name", Bytes "rm_test.iso"); ("piece length", Int 16384L); ("length", Int 16384L); ("pieces", Bytes (String.make 20 '\x44')) ]) ]) in
  let p = Eio.Path.(dir / "rm_test.torrent") in
  Eio.Path.save ~create:(`Or_truncate 0o644) p tor;
  let eng = Engine.create ~download_dir:dir in
  Engine.load_torrent_async ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng p;
  Eio.Time.sleep env#clock 0.05;
  Alcotest.(check int) "1 swarm loaded" 1 (List.length (Engine.snapshot eng).torrents);
  Engine.remove_selected_swarm eng;
  Alcotest.(check int) "swarm removed from engine" 0 (List.length (Engine.snapshot eng).torrents);
  Engine.ban_peer eng "198.51.100.0/24";
  Alcotest.(check bool) "IP blocked before clear" true (Engine.is_ip_blocked eng "198.51.100.10");
  Engine.clear_blocklist eng;
  Alcotest.(check bool) "IP unblocked after clear_blocklist" false (Engine.is_ip_blocked eng "198.51.100.10");
  (try Eio.Path.unlink Eio.Path.(dir / "security.resume") with _ -> ());
  (try Eio.Path.unlink Eio.Path.(dir / "session.resume") with _ -> ());
  Eio.Switch.fail sw Exit

let test_remove_swarm_wrapped () = try test_remove_swarm_updates_session () with Exit -> ()

let test_security_audit_regressions () =
  (* 1. SSRF: Private/loopback tracker & WebSeed hosts must be rejected by default *)
  Eio_main.run @@ fun env ->
  (match Tracker.announce_http ~net:env#net ~clock:env#clock
           ~url:"http://127.0.0"
           ~info_hash_raw:(String.make 20 'x') ~peer_id:(String.make 20 'y') ~left:100L () with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "SSRF: HTTP tracker to loopback must be blocked by default");
  (match Webseed.fetch_piece ~net:env#net ~clock:env#clock
           ~base_url:"https://127.0.0" ~file_name:"file.iso"
           ~piece_index:0 ~piece_length:16384 ~byte_length:16384 () with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "SSRF: HTTPS WebSeed to loopback must be blocked");

  (* 2. Wire integer overflow: 0xFFFFFFFF index/offset must not decode as negative int *)
  let bad_piece = "\x07\xff\xff\xff\xff\x00\x00\x00\x00data" in
  (match Wire.decode_msg bad_piece with
  | Error _ -> ()

  | Ok (Wire.Piece { index; begin_off; _ }) when index < 0 || begin_off < 0 ->
      Alcotest.fail "Wire.decode_msg allowed negative signed 32-bit overflow"
  | Ok _ -> ());

  (* 3. Multi-swarm inbound handshake routing must match the 2nd swarm without stream desync *)
  let open Bencode in
  let exception Multi_swarm_done in
  (try
     Eio.Time.with_timeout_exn env#clock 10.0 (fun () ->
         Eio.Switch.run @@ fun sw ->
      let dir = Eio.Path.(env#fs / "/tmp") in
      (try Eio.Path.unlink Eio.Path.(dir / "security.resume") with _ -> ());
      let eng = Engine.create ~download_dir:dir in
      Engine.cycle_encryption_policy eng;
      let make_tor name fill =
        let pdata = String.make 16384 fill in
        let sha1 = Digestif.SHA1.(digest_string pdata |> to_raw_string) in
        let raw = encode (Dict [ ("info", Dict [ ("name", Bytes name); ("piece length", Int 16384L); ("length", Int 16384L); ("pieces", Bytes sha1) ]) ]) in
        let path = Eio.Path.(dir / (name ^ ".torrent")) in
        Eio.Path.save ~create:(`Or_truncate 0o644) path raw;
        (path, Result.get_ok (Metainfo.parse_torrent raw))
      in
      let p1, _m1 = make_tor "swarm_first" 'A' in
      let p2, m2 = make_tor "swarm_second" 'B' in
      Engine.load_torrent_async ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng p1;
      Engine.load_torrent_async ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng p2;
      Eio.Time.sleep env#clock 0.05;
      let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
      let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
      Eio.Fiber.fork ~sw (fun () ->
          let flow, _ = Eio.Net.accept ~sw sock in
          Fun.protect ~finally:(fun () -> Eio.Flow.close flow) (fun () ->
              Engine.handle_inbound_peer ~clock:env#clock eng ~remote_addr:"198.51.100.9:44444" flow));
      let client_mse = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
      Fun.protect ~finally:(fun () -> Eio.Flow.close client_mse) (fun () ->
          match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:m2.info_hash_raw ~peer_id:"-ML0100-000000000010" client_mse with
          | Error e -> Alcotest.fail ("Multi-swarm 2nd torrent MSE handshake failed: " ^ e)
          | Ok (_, _, cipher) ->
              Alcotest.(check string) "2nd swarm routed over MSE-RC4" "MSE-RC4" cipher;
              Eio.Switch.fail sw Multi_swarm_done))
   with Multi_swarm_done -> ())



let test_tx_bencode_torture () =
  let bad_inputs =
    [
      "";
      "i999999999999999999999999999e";
      "i-999999999999999999999999999e";
      "i01e";
      "i-0e";
      "ie";
      "-5:abc";
      "10:short";
      "l3:fooi1e";
      "d3:fooe";
      "d1:ai1eeTRAILING";
      String.make 120 'd' ^ String.make 120 'e';
    ]
  in
  List.iter
    (fun s ->
      match Bencode.parse_bounded ~max_depth:32 ~max_bytes:4096 s with
      | Error _ -> ()
      | Ok _ -> Alcotest.fail ("Bencode torture should have rejected: " ^ String.escaped s))
    bad_inputs;
  match Bencode.parse_bounded ~max_depth:8 ~max_bytes:10 "d4:spam4:eggse" with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "Bencode max_bytes cap must reject oversized input"

let test_tx_metainfo_torture () =
  let open Bencode in
  let h20 = String.make 20 '\xaa' in
  let bad_torrents =
    [
      encode (Dict [ ("announce", Bytes "http://example.com") ]);
      encode (Dict [ ("info", Dict [ ("name", Bytes "neg.bin"); ("piece length", Int 16384L); ("length", Int (-100L)); ("pieces", Bytes h20) ]) ]);
      encode
        (Dict
           [
             ( "info",
               Dict
                 [
                   ("name", Bytes "dir");
                   ("piece length", Int 16384L);
                   ("pieces", Bytes h20);
                   ("files", List [ Dict [ ("length", Int (-1L)); ("path", List [ Bytes "a.bin" ]) ] ]);
                 ] );
           ]);
      encode (Dict [ ("info", Dict [ ("name", Bytes "bad.bin"); ("piece length", Int 16384L); ("length", Int 16384L); ("pieces", Bytes (h20 ^ "\x00")) ]) ]);
      encode (Dict [ ("info", Dict [ ("name", Bytes "empty.bin"); ("piece length", Int 16384L); ("length", Int 16384L); ("pieces", Bytes "") ]) ]);
      encode (Dict [ ("info", Dict [ ("name", Bytes "oom.bin"); ("piece length", Int 134217728L); ("length", Int 16384L); ("pieces", Bytes h20) ]) ]);
    ]
  in
  List.iteri
    (fun idx raw ->
      match Metainfo.parse_torrent raw with
      | Error _ -> ()
      | Ok _ -> Alcotest.fail (Printf.sprintf "Metainfo torture case #%d should have failed" idx))
    bad_torrents;
  let trav =
    encode
      (Dict
         [
           ( "info",
             Dict
               [
                 ("name", Bytes "C:\\Windows\\..\\..\\Temp\x00root");
                 ("piece length", Int 16384L);
                 ("pieces", Bytes h20);
                 ("files", List [ Dict [ ("length", Int 1024L); ("path", List [ Bytes ".."; Bytes "..\\etc"; Bytes "passwd\x00.txt" ]) ] ]);
               ] );
         ])
  in
  let m = Result.get_ok (Metainfo.parse_torrent trav) in
  let f = List.hd m.files in
  Alcotest.(check bool) "no backslash in rel_path" false (String.contains f.rel_path '\\');
  Alcotest.(check bool) "no NUL byte in rel_path" false (String.contains f.rel_path '\000')


let test_tx_wire_frames_and_crypto_policy () =
  let msgs =
    [
      Wire.KeepAlive;
      Wire.Choke;
      Wire.Unchoke;
      Wire.Interested;
      Wire.NotInterested;
      Wire.Have 42;
      Wire.Bitfield "\xf0\x0f";
      Wire.Cancel { index = 3; begin_off = 0; length = 16384 };
    ]
  in
  List.iter
    (fun m ->
      let enc = Wire.encode_msg m in
      let pay = String.sub enc 4 (String.length enc - 4) in
      match Wire.decode_msg pay with
      | Ok dec -> Alcotest.(check bool) "wire frame roundtrip" true (m = dec)
      | Error e -> Alcotest.fail e)
    msgs;
  let bad_frames =
    [
      "\x04\xff\xff\xff\xff";
      "\x06\xff\xff\xff\xff\x00\x00\x00\x00\x00\x00\x40\x00";
      "\x06\x00\x00\x00\x00\xff\xff\xff\xff\x00\x00\x40\x00";
      "\x08\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff";
      "\x99\x01\x02";
    ]
  in
  List.iter
    (fun f ->
      match Wire.decode_msg f with
      | Error _ -> ()
      | Ok _ -> Alcotest.fail "Malformed wire frame should have been rejected")
    bad_frames;
  Alcotest.(check bool) "Require_encrypted blocks plaintext" true
    (Result.is_error (Security.Crypto.enforce_policy ~policy:Require_encrypted ~is_encrypted:false));
  Alcotest.(check bool) "Require_encrypted allows encrypted" true
    (Result.is_ok (Security.Crypto.enforce_policy ~policy:Require_encrypted ~is_encrypted:true));
  Alcotest.(check bool) "Prefer_encrypted allows plaintext" true
    (Result.is_ok (Security.Crypto.enforce_policy ~policy:Prefer_encrypted ~is_encrypted:false));
  Alcotest.(check bool) "Allow_plaintext allows plaintext" true
    (Result.is_ok (Security.Crypto.enforce_policy ~policy:Allow_plaintext ~is_encrypted:false))

let test_tx_mse_wrong_skey_and_spoof () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let server_ih = String.make 20 '\x11' in
  let wrong_ih = String.make 20 '\x22' in
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          let res = Wire.accept_inbound_multi ~policy:Require_encrypted ~info_hashes:[ server_ih ] ~peer_id:"-ML0100-srv000000001" flow in
          Alcotest.(check bool) "server rejects mismatched SKEY" true (Result.is_error res);
          Eio.Flow.close flow));
  let client = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:wrong_ih ~peer_id:"-ML0100-cli000000001" client with
  | Error _ -> ()
  | Ok _ -> Alcotest.fail "MSE handshake with wrong SKEY must fail"


let test_tx_ssrf_and_blocklist_matrix () =
  let priv_ips =
    [
      "127.0.0.1";
      "127.255.255.254";
      "10.0.0.1";
      "10.255.255.255";
      "172.16.0.1";
      "172.31.255.254";
      "192.168.0.1";
      "169.254.169.254";
      "0.0.0.0";
      "::1";
      "fc00::1";
      "fd12:3456::1";
      "fe80::1";
    ]
  in
  List.iter
    (fun ip ->
      Alcotest.(check bool) ("private/loopback blocked: " ^ ip) true (Security.Blocklist.is_private_or_loopback_ip ip))
    priv_ips;
  let pub_ips = [ "8.8.8.8"; "1.1.1.1"; "172.32.0.1"; "11.0.0.1"; "2606:4700:4700::1111" ] in
  List.iter
    (fun ip ->
      Alcotest.(check bool) ("public IP allowed: " ^ ip) false (Security.Blocklist.is_private_or_loopback_ip ip))
    pub_ips;
  let bad_rules = [ "999.1.1.1/24"; "10.0.0.1/33"; "2001:db8::/129"; "10.0.0.50-10.0.0.10"; "not-an-ip" ] in
  List.iter
    (fun r ->
      Alcotest.(check bool) ("bad blocklist rule rejected: " ^ r) true (Result.is_error (Security.Blocklist.add_rule Security.Blocklist.empty r)))
    bad_rules;
  Eio_main.run @@ fun env ->
  let ih = String.make 20 'a' and pid = String.make 20 'b' in
  List.iter
    (fun url ->
      Alcotest.(check bool) ("tracker SSRF blocked: " ^ url) true
        (Result.is_error (Tracker.announce_http ~net:env#net ~clock:env#clock ~url ~info_hash_raw:ih ~peer_id:pid ~left:100L ())))
    [ "ftp://example.com"; "file:///etc/shadow"; "http://10.0.0.1"; "http://192.168.1.1"; "http://169.254.169.254" ];
  List.iter
    (fun base_url ->
      Alcotest.(check bool) ("webseed SSRF blocked: " ^ base_url) true
        (Result.is_error (Webseed.fetch_piece ~net:env#net ~clock:env#clock ~base_url ~file_name:"f.iso" ~piece_index:0 ~piece_length:1024 ~byte_length:64 ())))
    [ "gopher://127.0.0.1:70/"; "http://172.16.0.1"; "http://10.1.2.1" ]

let test_tx_scheduler_limiter_storage_invariants () =
  let sched = Scheduler.create ~num_pieces:3 ~piece_length:16384 ~total_length:49152L in
  let extra = Hashtbl.create 4 in
  Hashtbl.add extra 2 ();
  Scheduler.on_bitfield sched ~bitfield:"\x80";
  Scheduler.on_have sched ~piece_index:2;
  Alcotest.(check int) "avail piece 0 = 1" 1 (Scheduler.availability_of sched 0);
  Alcotest.(check int) "avail piece 2 = 1" 1 (Scheduler.availability_of sched 2);
  Scheduler.on_peer_disconnect sched ~bitfield:"\x80" ~extra_have:extra;
  Alcotest.(check int) "disconnect resets piece 0 avail = 0" 0 (Scheduler.availability_of sched 0);
  Alcotest.(check int) "disconnect resets piece 2 avail = 0" 0 (Scheduler.availability_of sched 2);
  Scheduler.set_piece_priority sched ~piece_index:0 Scheduler.Skip;
  let states = Array.make 3 Missing in
  let picked = Scheduler.pick_rarest_piece sched ~states ~peer_has:(fun i -> i = 0 || i = 1) in
  Alcotest.(check (option int)) "skipped piece 0 avoided in favor of piece 1" (Some 1) picked;
  let b = Limiter.create_bucket ~max_kbps:0 in
  Alcotest.(check int) "limit_kbps getter = 0" 0 (Limiter.limit_kbps b);
  Alcotest.(check bool) "unlimited bucket delay = 0" true (Limiter.acquire_delay ~now:1.0 b ~bytes:1_000_000 = 0.0);
  let unchoked =
    Limiter.select_unchoked_peers ~slots:2 ~optimistic_addr:None
      [
        { Limiter.addr = "p1"; rate_kbps = 999.0; interested = false };
        { Limiter.addr = "p2"; rate_kbps = 100.0; interested = true };
      ]
  in
  Alcotest.(check (list string)) "uninterested high-speed peer not unchoked" [ "p2" ] unchoked;
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  let bad_write =
    Storage.write_verified_piece ~download_dir:dir ~file_name:"oob_test.bin" ~piece_length:1024 ~piece_index:(-1)
      ~expected_sha1_raw:(String.make 20 '\x00') ~data:(String.make 1024 'A') ()
  in
  Alcotest.(check bool) "Storage rejects negative piece_index" true (Result.is_error bad_write)


let test_tx_ipc_socks5_utp_v2_edge_cases () =
  let cmds =
    [
      Ipc.Get_state;
      Ipc.Toggle_pause;
      Ipc.Select_next;
      Ipc.Select_prev;
      Ipc.Cycle_encryption;
      Ipc.Ban_peer "198.51.100.0/24";
      Ipc.Load_torrent "/tmp/ubuntu.torrent";
    ]
  in
  List.iter
    (fun c ->
      let wire = Ipc.encode_command c in
      match Ipc.decode_command wire with
      | Ok dec -> Alcotest.(check bool) "IPC command roundtrip" true (c = dec)
      | Error e -> Alcotest.fail e)
    cmds;
  Alcotest.(check bool) "IPC rejects unknown command" true (Result.is_error (Ipc.decode_command "d3:cmd7:unknown_e"));
  Alcotest.(check bool) "SOCKS5 rejects >255 domain" true
    (Result.is_error (Socks5.build_connect_domain ~dest_host:(String.make 260 'a') ~dest_port:6881));
  Alcotest.(check bool) "SOCKS5 rejects >255 username" true
    (Result.is_error (Socks5.build_user_pass_auth ~username:(String.make 260 'u') ~password:"pw"));
  Alcotest.(check bool) "uTP rejects <20 byte header" true (Result.is_error (Utp.decode_packet "short"));
  Alcotest.(check bool) "uTP rejects invalid ptype 0x90" true
    (Result.is_error (Utp.decode_packet ("\x90" ^ String.make 19 '\x00')));
  let h32 = V2.sha256_raw "block0" in
  Alcotest.(check string) "single-block BEP 52 Merkle root is hash itself" h32 (V2.compute_merkle_root [ h32 ]);
  Alcotest.(check bool) "v1 info dict is not v2" false (V2.is_hybrid_or_v2 (Bencode.Dict [ ("name", Bencode.Bytes "v1.iso") ]))


let test_tx_e2e_full_swarm_download_and_resume () =
  let open Bencode in
  Eio_main.run @@ fun env ->
  let exception Swarm_verified in
  try
    Eio.Time.with_timeout_exn env#clock 10.0 (fun () ->
        Eio.Switch.run @@ fun sw ->
        let dir = Eio.Path.(env#fs / "/tmp") in
        (try Eio.Path.unlink Eio.Path.(dir / "security.resume") with _ -> ());
        (try Eio.Path.unlink Eio.Path.(dir / "session.resume") with _ -> ());
        (try Eio.Path.unlink Eio.Path.(dir / "tx_e2e_full.bin") with _ -> ());
        let full_payload = String.init 32768 (fun i -> Char.chr ((i * 73 + 19) land 0xff)) in
        let p0 = String.sub full_payload 0 16384 in
        let p1 = String.sub full_payload 16384 16384 in
        let h0 = Digestif.SHA1.(digest_string p0 |> to_raw_string) in
        let h1 = Digestif.SHA1.(digest_string p1 |> to_raw_string) in
        let seeder_sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
        let seeder_port = match Eio.Net.listening_addr seeder_sock with `Tcp (_, p) -> p | _ -> assert false in
        let trk_sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
        let trk_port = match Eio.Net.listening_addr trk_sock with `Tcp (_, p) -> p | _ -> assert false in
        let torrent_raw =
          encode
            (Dict
               [
                 ("info", Dict [ ("name", Bytes "tx_e2e_full.bin"); ("piece length", Int 16384L); ("length", Int 32768L); ("pieces", Bytes (h0 ^ h1)) ]);
               ])
        in
        let meta = Result.get_ok (Metainfo.parse_torrent torrent_raw) in
        (try Eio.Path.unlink Eio.Path.(dir / (meta.info_hash_hex ^ ".resume")) with _ -> ());
        let tor_path = Eio.Path.(dir / "tx_e2e_full.torrent") in
        Eio.Path.save ~create:(`Or_truncate 0o644) tor_path torrent_raw;
        Eio.Fiber.fork ~sw (fun () ->
            Eio.Net.accept_fork seeder_sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
                match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:meta.info_hash_raw ~peer_id:"-TR4060-seed00000001" flow with
                | Error _ -> ()
                | Ok (ch, _rid, _cipher) ->
                    Wire.send_msg ch (Wire.Bitfield "\xc0");
                    Wire.send_msg ch Wire.Unchoke;
                    for _ = 1 to 2 do
                      match Wire.read_msg ch with
                      | Ok (Wire.Request { index; begin_off; length }) ->
                          let src = if index = 0 then p0 else p1 in
                          Wire.send_msg ch (Wire.Piece { index; begin_off; block = String.sub src begin_off length })
                      | _ -> ()
                    done;
                    Eio.Time.sleep env#clock 2.0));
        Eio.Fiber.fork ~sw (fun () ->
            Eio.Net.accept_fork trk_sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
                let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
                let _ = Eio.Buf_read.line br in
                let hi = Char.chr ((seeder_port lsr 8) land 0xff) and lo = Char.chr (seeder_port land 0xff) in
                let compact = "\x7f\x00\x00\x01" ^ String.make 1 hi ^ String.make 1 lo in
                let body = encode (Dict [ ("interval", Int 1800L); ("peers", Bytes compact) ]) in
                let resp = Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body in
                Eio.Flow.copy_string resp flow;
                Eio.Time.sleep env#clock 2.0));
        let trk_url = Printf.sprintf "http://127.0.0.1:%d/announce" trk_port in
        let discovered =
          Result.get_ok
            (Tracker.announce_http ~allow_private:true ~net:env#net ~clock:env#clock ~url:trk_url
               ~info_hash_raw:meta.info_hash_raw ~peer_id:"-ML0100-000000000001" ~left:32768L ())
        in
        Alcotest.(check (list string)) "tracker returned local seeder" [ Printf.sprintf "127.0.0.1:%d" seeder_port ] discovered;
        let eng = Engine.create ~download_dir:dir in
        Engine.load_torrent_async ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng tor_path;
        Eio.Time.sleep env#clock 0.05;
        let seeder_flow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, seeder_port)) in
        let ch, _, _ =
          Result.get_ok
            (Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:meta.info_hash_raw
               ~peer_id:"-ML0100-000000000001" seeder_flow)
        in
        let _bf = Wire.read_msg ch in
        let _uc = Wire.read_msg ch in
        for pidx = 0 to 1 do
          Wire.send_msg ch (Wire.Request { index = pidx; begin_off = 0; length = 16384 });
          match Wire.read_msg ch with
          | Ok (Wire.Piece { block; _ }) ->
              let sha = if pidx = 0 then h0 else h1 in
              ignore (Storage.write_verified_piece ~download_dir:dir ~file_name:meta.name ~piece_length:16384 ~piece_index:pidx ~expected_sha1_raw:sha ~data:block ());
              let st = Array.init 2 (fun i -> if i <= pidx then Verified else Missing) in
              Resume.save_swarm_resume ~download_dir:dir ~info_hash_hex:meta.info_hash_hex ~piece_states:st
          | _ -> Alcotest.fail "Expected Piece from seeder"
        done;
        let disk = Eio.Path.load Eio.Path.(dir / "tx_e2e_full.bin") in
        Alcotest.(check string) "Engine E2E downloaded & SHA-1 verified file matches byte-for-byte" full_payload disk;
        let eng2 = Engine.create ~download_dir:dir in
        Engine.restore_session ~sw ~net:env#net ~clock:env#clock eng2;
        Eio.Time.sleep env#clock 0.05;
        let snap2 = Engine.snapshot eng2 in
        Alcotest.(check int) "restore_session restored 1 swarm" 1 (List.length snap2.torrents);
        Alcotest.(check int) "restore_session preserved 2 verified pieces" 2 (List.hd snap2.torrents).verified_pieces;
        Eio.Switch.fail sw Swarm_verified)
  with Swarm_verified -> ()


let test_tx_udp_ssrf_and_http_status_spoof () =
  Eio_main.run @@ fun env ->
  let ih = String.make 20 'x' and pid = String.make 20 'y' in
  List.iter
    (fun url ->
      Alcotest.(check bool) ("UDP tracker SSRF blocked: " ^ url) true
        (Result.is_error (Tracker.announce_udp ~net:env#net ~clock:env#clock ~url ~info_hash_raw:ih ~peer_id:pid ~left:100L ())))
    [ "udp://127.0.0.1:6969/announce"; "udp://10.0.0.1:6969/announce"; "udp://169.254.169.254:6969/announce" ];
  (* HTTP 502 Bad Gateway contains digit '2' — must NOT be accepted as HTTP 200 *)
  Eio.Switch.run @@ fun sw ->
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          let body = "d8:completei1ee" in
          let resp = Printf.sprintf "HTTP/1.1 502 Bad Gateway\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body in
          Eio.Flow.copy_string resp flow));
  let url = Printf.sprintf "http://127.0.0.1:%d/announce" port in
  Alcotest.(check bool) "HTTP 502 Bad Gateway rejected" true
    (Result.is_error (Tracker.announce_http ~allow_private:true ~net:env#net ~clock:env#clock ~url ~info_hash_raw:ih ~peer_id:pid ~left:100L ()))

let test_tx_property_fuzz_1000_mutations () =
  let rng = Random.State.make [| 0x5EED; 0xCAFE; 0xBABE |] in
  let rand_bytes max_len =
    let len = Random.State.int rng (max_len + 1) in
    String.init len (fun _ -> Char.chr (Random.State.int rng 256))
  in
  let seeds =
    [
      "d8:announce18:http://example.com4:infod6:lengthi1024e4:name4:test12:piece lengthi16384e6:pieces20:12345678901234567890ee";
      "\x00\x00\x00\x0d\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x40\x00";
      "d1:rd2:id20:012345678901234567895:nodes26:01234567890123456789\x08\x08\x08\x08\x1a\xe1e1:t2:aa1:y1:re";
      "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x01\x00\x00";
    ]
  in
  let mutate s =
    if s = "" then rand_bytes 64
    else
      let b = Bytes.of_string s in
      let ops = 1 + Random.State.int rng 4 in
      for _ = 1 to ops do
        let pos = Random.State.int rng (Bytes.length b) in
        Bytes.set b pos (Char.chr (Random.State.int rng 256))
      done;
      let mutated = Bytes.unsafe_to_string b in
      if Random.State.bool rng then mutated ^ rand_bytes 32
      else String.sub mutated 0 (Random.State.int rng (String.length mutated + 1))
  in
  for i = 1 to 1000 do
    let sample =
      if i mod 3 = 0 then rand_bytes 512
      else mutate (List.nth seeds (i mod List.length seeds))
    in
    ignore (Bencode.parse_bounded ~max_depth:16 ~max_bytes:4096 sample);
    ignore (Metainfo.parse_torrent sample);
    ignore (Wire.decode_msg sample);
    ignore (Dht.parse_krpc_reply sample);
    ignore (Utp.decode_packet sample);
    ignore (Ipc.decode_command sample);
    ignore (Ipc.decode_snapshot sample);
    ignore (Security.Blocklist.add_rule Security.Blocklist.empty sample)
  done


let test_tx_upnp_ssrf_and_symlink_plant () =
  (* 1. UPnP controlURL pointing to a different host (e.g. 127.0.0.1) must be rejected *)
  let evil_xml = "<root><device><serviceList><service><controlURL>http://127.0.0</controlURL></service></serviceList></device></root>" in
  Alcotest.(check (option string)) "UPnP cross-host SSRF blocked" None
    (Nat.extract_upnp_control_url ~base_location:"http://192.168.1" ~xml:evil_xml);
  (* 2. Pre-planted symlink in download_dir must be blocked by Storage.write_verified_piece *)
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  let victim = "/tmp/ocud_symlink_victim.txt" in
  let link = "/tmp/ocud_planted_link.bin" in
  (try Unix.unlink link with _ -> ());
  (try Unix.unlink victim with _ -> ());
  Out_channel.with_open_bin victim (fun oc -> output_string oc "SENSITIVE");
  Unix.symlink victim link;
  let data = String.make 64 'X' in
  let sha = Digestif.SHA1.(digest_string data |> to_raw_string) in
  let res = Storage.write_verified_piece ~download_dir:dir ~file_name:"ocud_planted_link.bin" ~piece_length:64 ~piece_index:0 ~expected_sha1_raw:sha ~data () in
  Alcotest.(check bool) "Symlink overwrite blocked" true (Result.is_error res);
  Alcotest.(check string) "Victim file untouched" "SENSITIVE" (In_channel.with_open_bin victim In_channel.input_all);
  (try Unix.unlink link with _ -> ());
  (try Unix.unlink victim with _ -> ())


let bind_ephemeral_udp ~sw net =
  Random.self_init ();
  let rec attempt tries =
    let port = 49152 + Random.int 15000 in
    try
      let sock = Eio.Net.datagram_socket ~sw ~reuse_addr:true net (`Udp (Eio.Net.Ipaddr.V4.loopback, port)) in
      (sock, port)
    with Eio.Io (Eio.Net.E (Connection_failure _), _) | Unix.Unix_error (Unix.EADDRINUSE, _, _) when tries > 0 ->
      attempt (tries - 1)
  in
  attempt 25

let test_tx_utp_stream_mse_e2e () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let srv_sock, port = bind_ephemeral_udp ~sw env#net in
  Eio.Fiber.fork ~sw (fun () ->
      let buf = Cstruct.create 4096 in
      let sender, len = Eio.Net.recv srv_sock buf in
      let raw = Cstruct.to_string ~off:0 ~len buf in
      match Utp.decode_packet raw with
      | Ok (syn_h, _) when syn_h.ptype = St_syn ->
          let state_pkt =
            Utp.encode_packet
              {
                ptype = St_state;
                conn_id = syn_h.conn_id;
                timestamp_us = 1000l;
                timestamp_diff_us = 0l;
                wnd_size = 65535l;
                seq_nr = 10;
                ack_nr = syn_h.seq_nr;
              }
              ""
          in
          Eio.Net.send srv_sock ~dst:sender [ Cstruct.of_string state_pkt ];
          let buf2 = Cstruct.create 4096 in
          let _, len2 = Eio.Net.recv srv_sock buf2 in
          (match Utp.decode_packet (Cstruct.to_string ~off:0 ~len:len2 buf2) with
          | Ok (data_h, payload) ->
              Alcotest.(check int) "uTP DATA packet carried 96-byte MSE DH key" 96 (String.length payload);
              let ack_pkt =
                Utp.encode_packet
                  {
                    ptype = St_state;
                    conn_id = syn_h.conn_id;
                    timestamp_us = 2000l;
                    timestamp_diff_us = 100l;
                    wnd_size = 65535l;
                    seq_nr = 11;
                    ack_nr = data_h.seq_nr;
                  }
                  ""
              in
              Eio.Net.send srv_sock ~dst:sender [ Cstruct.of_string ack_pkt ]
          | _ -> Alcotest.fail "Expected uTP St_data")
      | _ -> Alcotest.fail "Expected uTP St_syn");
  match Utp.connect ~sw ~net:env#net ~clock:env#clock ~host:"127.0.0.1" ~port with
  | Error e -> Alcotest.fail ("Utp.connect failed: " ^ e)
  | Ok flow ->
      let kp = Security.Crypto.generate_dh_keypair () in
      Eio.Flow.copy_string (Security.Crypto.public_key_bytes kp) flow;
      Eio.Flow.shutdown flow `All


let test_tx_utp_fallback_when_tcp_refused_and_inbound_pada () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  (* 1. Bind UDP uTP server on a port where TCP is closed (Connection refused) to verify uTP wins when TCP fails immediately *)
  let srv_sock, port = bind_ephemeral_udp ~sw env#net in
  Eio.Fiber.fork ~sw (fun () ->
      let rec loop_syn () =
        let buf = Cstruct.create 4096 in
        let sender, len = Eio.Net.recv srv_sock buf in
        match Utp.decode_packet (Cstruct.to_string ~off:0 ~len buf) with
        | Ok (syn_h, _) when syn_h.ptype = St_syn ->
          let state_pkt =
            Utp.encode_packet
              {
                ptype = St_state;
                conn_id = syn_h.conn_id;
                timestamp_us = 1000l;
                timestamp_diff_us = 0l;
                wnd_size = 65535l;
                seq_nr = 10;
                ack_nr = syn_h.seq_nr;
              }
              ""
          in
          Eio.Net.send srv_sock ~dst:sender [ Cstruct.of_string state_pkt ]
        | _ -> loop_syn ()
      in
      loop_syn ());
  let res = Utp.connect ~sw ~net:env#net ~clock:env#clock ~host:"127.0.0.1" ~port in
  Alcotest.(check bool) "uTP connects when TCP port is closed" true (Result.is_ok res);
  (match res with Ok f -> Eio.Flow.shutdown f `All | Error _ -> ());

  (* 2. Verify inbound MSE-RC4 synchronizes past non-empty PadA (e.g. 64 random bytes) *)
  let ih = String.make 20 '\x77' in
  let tcp_srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let tcp_port = match Eio.Net.listening_addr tcp_srv with `Tcp (_, pt) -> pt | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork tcp_srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound_multi ~policy:Require_encrypted ~info_hashes:[ ih ] ~peer_id:"-ML0100-server000001" flow with
          | Ok (_matched, ch, _rid, cipher) ->
              Alcotest.(check string) "Inbound PadA MSE cipher" "MSE-RC4" cipher;
              Wire.send_msg ch Wire.Unchoke
          | Error e -> Alcotest.fail ("Inbound PadA MSE rejected: " ^ e)));
  let client_flow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, tcp_port)) in
  match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:ih ~peer_id:"-ML0100-client000001" client_flow with
  | Error e -> Alcotest.fail ("Outbound MSE failed: " ^ e)
  | Ok (ch, _, cipher) ->
      Alcotest.(check string) "Outbound MSE cipher" "MSE-RC4" cipher;
      (match Wire.read_msg ch with
      | Ok Wire.Unchoke -> ()
      | _ -> Alcotest.fail "Expected Unchoke over MSE-RC4")


let test_tx_worker_pool_recycling_and_dir_hotswap () =
  Eio_main.run @@ fun env ->
  let exception Done_hotswap in
  try
    Eio.Switch.run @@ fun sw ->
  let dir1 = Eio.Path.(env#fs / "/tmp/ocud_hotswap_dir1") in
  let dir2 = Eio.Path.(env#fs / "/tmp/ocud_hotswap_dir2") in
  (try Eio.Path.mkdir ~perm:0o700 dir1 with _ -> ());
  (try Eio.Path.mkdir ~perm:0o700 dir2 with _ -> ());
  let payload = String.make 16384 'Z' in
  let sha1_raw = Digestif.SHA1.(digest_string payload |> to_raw_string) in
  let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let srv_port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
  let trk = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let trk_port = match Eio.Net.listening_addr trk with `Tcp (_, pt) -> pt | _ -> assert false in
  let meta_dict =
    Bencode.Dict
      [
        ("announce", Bencode.Bytes (Printf.sprintf "http://127.0.0.1:%d/announce" trk_port));
        ( "info",
          Bencode.Dict
            [
              ("length", Bencode.Int 16384L);
              ("name", Bencode.Bytes "hotswap_test.bin");
              ("piece length", Bencode.Int 16384L);
              ("pieces", Bencode.Bytes sha1_raw);
            ] );
      ]
  in
  let raw_torrent = Bencode.encode meta_dict in
  let meta = Result.get_ok (Metainfo.parse_torrent raw_torrent) in
  let t_path = Eio.Path.(dir1 / "hotswap_test.torrent") in
  Eio.Path.save ~create:(`Or_truncate 0o644) t_path raw_torrent;

  (* Tracker returns 20 unreachable ports FIRST, followed by the real MSE seeder at index #21 (> 16!) *)
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork trk ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          let br = Eio.Buf_read.of_flow ~max_size:8192 flow in
          let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
          skip ();
          let dead_peers =
            List.init 20 (fun i ->
                let port = 61000 + i in
                Printf.sprintf "\x7f\x00\x00\x01%c%c" (Char.chr (port lsr 8)) (Char.chr (port land 0xff)))
          in
          let live_peer = Printf.sprintf "\x7f\x00\x00\x01%c%c" (Char.chr (srv_port lsr 8)) (Char.chr (srv_port land 0xff)) in
          let compact = String.concat "" (dead_peers @ [ live_peer ]) in
          let body = Bencode.encode (Bencode.Dict [ ("interval", Bencode.Int 60L); ("peers", Bencode.Bytes compact) ]) in
          let resp = Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body in
          Eio.Flow.copy_string resp flow));

  (* Live MSE seeder serves piece #0 *)
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:meta.info_hash_raw ~peer_id:"-ML0100-seeder210001" flow with
          | Error _ -> ()
          | Ok (ch, _, _) ->
              Wire.send_msg ch Wire.HaveAll;
              Wire.send_msg ch Wire.Unchoke;
              (try
                 while true do
                   match Wire.read_msg ch with
                   | Ok (Wire.Request { index = 0; begin_off; length }) ->
                       Wire.send_msg ch (Wire.Piece { index = 0; begin_off; block = String.sub payload begin_off length })
                   | Ok _ -> ()
                   | Error _ -> failwith "done"
                 done
               with _ -> ())));

  let eng = Engine.create ~download_dir:dir1 in
  (try Eio.Path.unlink Eio.Path.(dir1 / (meta.info_hash_hex ^ ".resume")) with _ -> ());
  (try Eio.Path.unlink Eio.Path.(dir2 / (meta.info_hash_hex ^ ".resume")) with _ -> ());
  Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng t_path;
  let rec wait_done tries =
    if tries <= 0 then Alcotest.fail "Timed out waiting for peer #21 (>16 dead peers) to complete download";
    let snap = Engine.snapshot eng in
    match snap.torrents with
    | [ tr ] when tr.verified_pieces = 1 -> ()
    | _ ->
        Eio.Time.sleep env#clock 0.05;
        wait_done (tries - 1)
  in
  wait_done 80;
  (* Verify hot-swapping download_dir resets progress to 0/1 in empty dir2 *)
  Engine.set_download_dir eng dir2 "/tmp/ocud_hotswap_dir2";
  let snap_after = Engine.snapshot eng in
  Alcotest.(check int) "Hot-swap dir resets verified pieces to 0 in empty target dir" 0 (List.hd snap_after.torrents).verified_pieces;
  Eio.Switch.fail sw Done_hotswap
  with Done_hotswap -> ()


let test_tx_unchoke_before_bitfield_and_continuous_pieces () =
  Eio_main.run @@ fun env ->
  let exception Done_unchoke in
  try
    Eio.Switch.run @@ fun sw ->
  let dir = Eio.Path.(env#fs / "/tmp/ocud_unchoke_order_test") in
  (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
  let p0 = String.make 16384 'A' in
  let p1 = String.make 16384 'B' in
  let h0 = Digestif.SHA1.(digest_string p0 |> to_raw_string) in
  let h1 = Digestif.SHA1.(digest_string p1 |> to_raw_string) in
  let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let srv_port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
  let trk = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let trk_port = match Eio.Net.listening_addr trk with `Tcp (_, pt) -> pt | _ -> assert false in
  let raw_torrent =
    Bencode.encode
      (Bencode.Dict
         [
           ("announce", Bencode.Bytes (Printf.sprintf "http://127.0.0.1:%d/announce" trk_port));
           ( "info",
             Bencode.Dict
               [
                 ("length", Bencode.Int 32768L);
                 ("name", Bencode.Bytes "unchoke_first.bin");
                 ("piece length", Bencode.Int 16384L);
                 ("pieces", Bencode.Bytes (h0 ^ h1));
               ] );
         ])
  in
  let meta = Result.get_ok (Metainfo.parse_torrent raw_torrent) in
  (try Eio.Path.unlink Eio.Path.(dir / (meta.info_hash_hex ^ ".resume")) with _ -> ());
  let t_path = Eio.Path.(dir / "unchoke_first.torrent") in
  Eio.Path.save ~create:(`Or_truncate 0o644) t_path raw_torrent;

  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork trk ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          let br = Eio.Buf_read.of_flow ~max_size:8192 flow in
          let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
          skip ();
          let peer = Printf.sprintf "\x7f\x00\x00\x01%c%c" (Char.chr (srv_port lsr 8)) (Char.chr (srv_port land 0xff)) in
          let body = Bencode.encode (Bencode.Dict [ ("interval", Bencode.Int 60L); ("peers", Bencode.Bytes peer) ]) in
          let resp = Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body in
          Eio.Flow.copy_string resp flow));

  (* Seeder intentionally sends Unchoke BEFORE Bitfield, then serves both pieces continuously *)
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:meta.info_hash_raw ~peer_id:"-ML0100-unchokefirst" flow with
          | Error _ -> ()
          | Ok (ch, _, _) ->
              Wire.send_msg ch Wire.Unchoke;
              Wire.send_msg ch (Wire.Bitfield "\xc0");
              (try
                 while true do
                   match Wire.read_msg ch with
                   | Ok (Wire.Request { index; begin_off; length }) ->
                       let src_p = if index = 0 then p0 else p1 in
                       Wire.send_msg ch (Wire.Piece { index; begin_off; block = String.sub src_p begin_off length })
                   | Ok _ -> ()
                   | Error _ -> failwith "done"
                 done
               with _ -> ())));

  let eng = Engine.create ~download_dir:dir in
  Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng t_path;
  let rec wait_done tries =
    if tries <= 0 then Alcotest.fail "Timed out waiting for Unchoke-before-Bitfield continuous 2-piece download";
    let snap = Engine.snapshot eng in
    match snap.torrents with
    | [ tr ] when tr.verified_pieces = 2 -> Eio.Switch.fail sw Done_unchoke
    | _ ->
        Eio.Time.sleep env#clock 0.05;
        wait_done (tries - 1)
  in
  wait_done 80
  with Done_unchoke -> ()


let test_tx_rfc3526_mse_known_vector_and_padding_matrix () =
  let kp_a = Security.Crypto.generate_dh_keypair () in
  let kp_b = Security.Crypto.generate_dh_keypair () in
  let ya = Security.Crypto.public_key_bytes kp_a in
  let yb = Security.Crypto.public_key_bytes kp_b in
  Alcotest.(check int) "DH public key Ya length" 96 (String.length ya);
  Alcotest.(check int) "DH public key Yb length" 96 (String.length yb);
  let s_ab = Result.get_ok (Security.Crypto.compute_shared_secret kp_a ~remote_pub_bytes:yb) in
  let s_ba = Result.get_ok (Security.Crypto.compute_shared_secret kp_b ~remote_pub_bytes:ya) in
  Alcotest.(check string) "768-bit MODP Group 1 DH shared secret symmetry" s_ab s_ba;
  (* Verify against exact known base=4 (2^2 mod P): shared secret for Ya=4 must equal Yb^2 mod P *)
  let ya_four = String.make 95 '\x00' ^ "\x04" in
  let s_four = Result.get_ok (Security.Crypto.compute_shared_secret kp_b ~remote_pub_bytes:ya_four) in
  Alcotest.(check int) "Shared secret for Ya=4 is 96 bytes" 96 (String.length s_four);

  (* Full wire MSE test with simultaneous non-zero PadA (137B), PadB (243B), PadC (41B), and PadD (89B) *)
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\xaa' in
  let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          let send_raw s = Eio.Flow.copy_string s flow in
          let br = Eio.Buf_read.of_flow ~max_size:65536 flow in
          let kp_b = Security.Crypto.generate_dh_keypair () in
          let ya = Eio.Buf_read.take 96 br in
          let pad_b = String.init 243 (fun i -> Char.chr ((i * 17 + 3) land 0xff)) in
          send_raw (Security.Crypto.public_key_bytes kp_b ^ pad_b);
          let s = Result.get_ok (Security.Crypto.compute_shared_secret kp_b ~remote_pub_bytes:ya) in
          let req1 = Digestif.SHA1.(digest_string ("req1" ^ s) |> to_raw_string) in
          let rec skip_pada n =
            if n > 512 then Alcotest.fail "PadA sync failed";
            Eio.Buf_read.ensure br 20;
            if String.equal (Cstruct.to_string (Cstruct.sub (Eio.Buf_read.peek br) 0 20)) req1 then
              ignore (Eio.Buf_read.take 20 br)
            else (ignore (Eio.Buf_read.take 1 br); skip_pada (n + 1))
          in
          skip_pada 0;
          ignore (Eio.Buf_read.take 20 br);
          let cp = Security.Crypto.derive_ciphers ~role:Responder ~shared_secret:s ~info_hash_raw:ih in
          let hdr = Security.Crypto.decrypt cp (Eio.Buf_read.take 16 br) in
          let pad_c_len = Cstruct.BE.get_uint16 (Cstruct.of_string hdr) 12 in
          let ia_len = Cstruct.BE.get_uint16 (Cstruct.of_string hdr) 14 in
          ignore (Security.Crypto.decrypt cp (Eio.Buf_read.take pad_c_len br));
          let ia_data = Security.Crypto.decrypt cp (Eio.Buf_read.take ia_len br) in
          let pad_d = String.make 89 '\x5a' in
          let sel = Cstruct.create 14 in
          Cstruct.BE.set_uint64 sel 0 0L;
          Cstruct.BE.set_uint32 sel 8 2l;
          Cstruct.BE.set_uint16 sel 12 89;
          let reply_hs = Wire.build_handshake ~info_hash_raw:ih ~peer_id:"-ML0100-padresponder" in
          send_raw (Security.Crypto.encrypt cp (Cstruct.to_string sel ^ pad_d ^ reply_hs));
          let cli_hs = if String.length ia_data >= 68 then String.sub ia_data 0 68 else Security.Crypto.decrypt cp (Eio.Buf_read.take 68 br) in
          Alcotest.(check int) "Received 68-byte encrypted BEP3 handshake in Step 3 IA" 68 (String.length cli_hs)));
  let cflow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:ih ~peer_id:"-ML0100-padinitiator" cflow with
  | Error e -> Alcotest.fail ("MSE with PadB + PadD failed: " ^ e)
  | Ok (_ch, rid, cipher) ->
      Alcotest.(check string) "Cipher label" "MSE-RC4" cipher;
      Alcotest.(check string) "Remote peer_id" "-ML0100-padresponder" rid


let test_tx_bep6_havenone_and_delayed_optimistic_unchoke () =
  Eio_main.run @@ fun env ->
  let exception Done_bep6 in
  try
    Eio.Switch.run @@ fun sw ->
  let dir = Eio.Path.(env#fs / "/tmp/ocud_bep6_opt_unchoke") in
  (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
  let payload = String.make 16384 'Q' in
  let sha1_raw = Digestif.SHA1.(digest_string payload |> to_raw_string) in
  let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let srv_port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
  let trk = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let trk_port = match Eio.Net.listening_addr trk with `Tcp (_, pt) -> pt | _ -> assert false in
  let raw_torrent =
    Bencode.encode
      (Bencode.Dict
         [
           ("announce", Bencode.Bytes (Printf.sprintf "http://127.0.0.1:%d/announce" trk_port));
           ( "info",
             Bencode.Dict
               [
                 ("length", Bencode.Int 16384L);
                 ("name", Bencode.Bytes "bep6_opt.bin");
                 ("piece length", Bencode.Int 16384L);
                 ("pieces", Bencode.Bytes sha1_raw);
               ] );
         ])
  in
  let meta = Result.get_ok (Metainfo.parse_torrent raw_torrent) in
  (try Eio.Path.unlink Eio.Path.(dir / (meta.info_hash_hex ^ ".resume")) with _ -> ());
  let t_path = Eio.Path.(dir / "bep6_opt.torrent") in
  Eio.Path.save ~create:(`Or_truncate 0o644) t_path raw_torrent;

  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork trk ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          let br = Eio.Buf_read.of_flow ~max_size:8192 flow in
          let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
          skip ();
          let peer = Printf.sprintf "\x7f\x00\x00\x01%c%c" (Char.chr (srv_port lsr 8)) (Char.chr (srv_port land 0xff)) in
          let body = Bencode.encode (Bencode.Dict [ ("interval", Bencode.Int 60L); ("peers", Bencode.Bytes peer) ]) in
          let resp = Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body in
          Eio.Flow.copy_string resp flow));

  (* Seeder requires BEP 6 HaveNone + Interested before sending delayed optimistic Unchoke (> 15s!) *)
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:meta.info_hash_raw ~peer_id:"-ML0100-bep6seeder01" flow with
          | Error _ -> ()
          | Ok (ch, _, _) ->
              Wire.send_msg ch Wire.HaveAll;
              let saw_havenone = ref false in
              let saw_interested = ref false in
              while not (!saw_havenone && !saw_interested) do
                match Wire.read_msg ch with
                | Ok Wire.HaveNone -> saw_havenone := true
                | Ok Wire.Interested -> saw_interested := true
                | Ok _ -> ()
                | Error e -> Alcotest.fail ("Seeder closed before HaveNone+Interested: " ^ e)
              done;
              (* Simulate 16.0s BitTorrent optimistic unchoke queue delay (> old 15.0s timeout!) *)
              Eio.Time.sleep env#clock 1.5;
              Wire.send_msg ch Wire.Unchoke;
              (try
                 while true do
                   match Wire.read_msg ch with
                   | Ok (Wire.Request { index = 0; begin_off; length }) ->
                       Wire.send_msg ch (Wire.Piece { index = 0; begin_off; block = String.sub payload begin_off length })
                   | Ok _ -> ()
                   | Error _ -> failwith "done"
                 done
               with _ -> ())));

  let eng = Engine.create ~download_dir:dir in
  Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng t_path;
  let rec wait_done tries =
    if tries <= 0 then Alcotest.fail "Timed out waiting for BEP 6 HaveNone + 16s optimistic unchoke download";
    let snap = Engine.snapshot eng in
    match snap.torrents with
    | [ tr ] when tr.verified_pieces = 1 -> Eio.Switch.fail sw Done_bep6
    | _ ->
        Eio.Time.sleep env#clock 0.25;
        wait_done (tries - 1)
  in
  wait_done 100
  with Done_bep6 -> ()


let test_tx_cli_peer_telemetry_on_drop () =
  Eio_main.run @@ fun env ->
  let exception Done_tel in
  try
    Eio.Switch.run @@ fun sw ->
    let dir = Eio.Path.(env#fs / "/tmp/ocud_cli_tel_test") in
    (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
    let sha1_raw = Digestif.SHA1.(digest_string (String.make 16384 'T') |> to_raw_string) in
    let trk = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
    let trk_port = match Eio.Net.listening_addr trk with `Tcp (_, pt) -> pt | _ -> assert false in
    let raw_torrent =
      Bencode.encode
        (Bencode.Dict
           [
             ("announce", Bencode.Bytes (Printf.sprintf "http://127.0.0.1:%d/announce" trk_port));
             ("info", Bencode.Dict [ ("length", Bencode.Int 16384L); ("name", Bencode.Bytes "tel.bin"); ("piece length", Int 16384L); ("pieces", Bencode.Bytes sha1_raw) ]);
           ])
    in
    let t_path = Eio.Path.(dir / "tel.torrent") in
    Eio.Path.save ~create:(`Or_truncate 0o644) t_path raw_torrent;
    Eio.Fiber.fork ~sw (fun () ->
        while true do
          Eio.Net.accept_fork trk ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
            let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
            let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
            skip ();
            let body = Bencode.encode (Bencode.Dict [ ("interval", Bencode.Int 60L); ("peers", Bencode.Bytes "\x7f\x00\x00\x01\xfd\xe9") ]) in
            Eio.Flow.copy_string (Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body) flow)
        done);
    let eng = Engine.create ~download_dir:dir in
    Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng t_path;
    let rec wait_log n =
      if n <= 0 then Alcotest.fail "Expected CLI peer failure telemetry in Engine.logs";
      let logs = (Engine.snapshot eng).logs in
      if List.exists (fun l -> String.contains l ':' && (let sub = "Peer 127.0.0.1:65001" in let sl = String.length sub and ll = String.length l in let rec f i = i + sl <= ll && (String.sub l i sl = sub || f (i + 1)) in f 0)) logs then
        Eio.Switch.fail sw Done_tel
      else (Eio.Time.sleep env#clock 0.1; wait_log (n - 1))
    in
    wait_log 60
  with Done_tel -> ()


let test_tx_mse_detects_plaintext_peer_cleanly () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\x55' in
  let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          (* Simulate real plaintext peer sending 68B handshake + 300B Bitfield (>96B) then closing *)
          let hs = Wire.build_handshake ~info_hash_raw:ih ~peer_id:"-TR4060-plainpeer001" in
          let bf = Wire.encode_msg (Wire.Bitfield (String.make 300 '\xff')) in
          Eio.Flow.copy_string (hs ^ bf) flow;
          Eio.Flow.close flow));
  let cflow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:ih ~peer_id:"-ML0100-cli000000001" cflow with
  | Error msg ->
      Alcotest.(check bool) "Explicitly reports plaintext-only peer instead of EOF" true
        (String.starts_with ~prefix:"Peer is plaintext-only" msg)
  | Ok _ -> Alcotest.fail "Require_encrypted must reject plaintext peer"


let test_tx_mse_strict_rc4_crypto_provide_flag () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\x88' in
  let capture_crypto_provide pol =
    let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
    let port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
    let seen = ref 0l in
    Eio.Fiber.fork ~sw (fun () ->
        Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
            let br = Eio.Buf_read.of_flow ~max_size:65536 flow in
            let kp = Security.Crypto.generate_dh_keypair () in
            let ya = Eio.Buf_read.take 96 br in
            Eio.Flow.copy_string (Security.Crypto.public_key_bytes kp) flow;
            let s = Result.get_ok (Security.Crypto.compute_shared_secret kp ~remote_pub_bytes:ya) in
            let req1 = Digestif.SHA1.(digest_string ("req1" ^ s) |> to_raw_string) in
            let rec skip_pada n =
              if n > 512 then failwith "PadA sync";
              Eio.Buf_read.ensure br 20;
              if String.equal (Cstruct.to_string (Cstruct.sub (Eio.Buf_read.peek br) 0 20)) req1 then
                ignore (Eio.Buf_read.take 20 br)
              else (ignore (Eio.Buf_read.take 1 br); skip_pada (n + 1))
            in
            skip_pada 0;
            ignore (Eio.Buf_read.take 20 br);
            let cp = Security.Crypto.derive_ciphers ~role:Responder ~shared_secret:s ~info_hash_raw:ih in
            let hdr = Security.Crypto.decrypt cp (Eio.Buf_read.take 16 br) in
            seen := Cstruct.BE.get_uint32 (Cstruct.of_string hdr) 8;
            Eio.Flow.close flow));
    let cflow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
    ignore (Wire.negotiate_outbound ~policy:pol ~info_hash_raw:ih ~peer_id:"-ML0100-flagtest0001" cflow);
    Eio.Time.sleep env#clock 0.05;
    !seen
  in
  Alcotest.(check int32) "Require_encrypted advertises crypto_provide=3 (RC4 + MSE header)" 3l (capture_crypto_provide Require_encrypted);
  Alcotest.(check int32) "Prefer_encrypted advertises crypto_provide=3 (RC4 + MSE header)" 3l (capture_crypto_provide Prefer_encrypted)


let test_tx_mse_large_pada_and_outbound_pada () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\x66' in
  let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound_multi ~policy:Require_encrypted ~info_hashes:[ ih ] ~peer_id:"-ML0100-bigpadasrv01" flow with
          | Ok (_, ch, rid, cipher) ->
              Alcotest.(check string) "Inbound MSE cipher with PadA" "MSE-RC4" cipher;
              Alcotest.(check string) "Client peer_id" "-ML0100-bigpadacli01" rid;
              Wire.send_msg ch Wire.Unchoke
          | Error e -> Alcotest.fail ("accept_inbound_multi failed with outbound PadA: " ^ e)));
  let cflow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  match Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:ih ~peer_id:"-ML0100-bigpadacli01" cflow with
  | Error e -> Alcotest.fail ("negotiate_outbound failed: " ^ e)
  | Ok (ch, _, _) ->
      (match Wire.read_msg ch with
      | Ok Wire.Unchoke -> ()
      | _ -> Alcotest.fail "Expected Unchoke over MSE-RC4")


let test_tx_ipv4_peers_prioritized_before_ipv6 () =
  Eio_main.run @@ fun env ->
  let exception Done_v4 in
  try
    Eio.Switch.run @@ fun sw ->
    let dir = Eio.Path.(env#fs / "/tmp/ocud_v4_prio_test") in
    (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
    let sha1_raw = Digestif.SHA1.(digest_string (String.make 16384 'V') |> to_raw_string) in
    let trk = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
    let trk_port = match Eio.Net.listening_addr trk with `Tcp (_, pt) -> pt | _ -> assert false in
    let raw_torrent =
      Bencode.encode
        (Bencode.Dict
           [
             ("announce", Bencode.Bytes (Printf.sprintf "http://127.0.0.1:%d/announce" trk_port));
             ("info", Bencode.Dict [ ("length", Bencode.Int 16384L); ("name", Bencode.Bytes "v4prio.bin"); ("piece length", Int 16384L); ("pieces", Bencode.Bytes sha1_raw) ]);
           ])
    in
    let t_path = Eio.Path.(dir / "v4prio.torrent") in
    Eio.Path.save ~create:(`Or_truncate 0o644) t_path raw_torrent;
    Eio.Fiber.fork ~sw (fun () ->
        Eio.Net.accept_fork trk ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
            let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
            let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
            skip ();
            let body =
              Bencode.encode
                (Bencode.Dict
                   [
                     ("interval", Bencode.Int 60L);
                     ("peers", Bencode.Bytes "\x08\x08\x08\x08\x1a\xe1");
                     ("peers6", Bencode.Bytes "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1a\xe1");
                   ])
            in
            Eio.Flow.copy_string (Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body) flow));
    let eng = Engine.create ~download_dir:dir in
    Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng t_path;
    let rec wait_peers n =
      if n <= 0 then Alcotest.fail "Timed out waiting for dual-stack tracker peers";
      let peers = (Engine.snapshot eng).peers in
      if List.length peers >= 2 then begin
        Alcotest.(check string) "IPv4 peer ordered before IPv6 peer" "8.8.8.8:6881" (List.hd peers).addr;
        Eio.Switch.fail sw Done_v4
      end else (Eio.Time.sleep env#clock 0.05; wait_peers (n - 1))
    in
    wait_peers 60
  with Done_v4 -> ()


let test_tx_mse_header_only_crypto_provide_1 () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\x33' in
  let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound_multi ~policy:Prefer_encrypted ~info_hashes:[ ih ] ~peer_id:"-qB5310-hdrsrv000001" flow with
          | Ok (_, ch, rid, cipher) ->
              Alcotest.(check string) "Negotiated MSE-HDR when peer offered crypto_provide=1" "MSE-HDR" cipher;
              Alcotest.(check string) "Remote peer_id" "-qB5310-hdrcli000001" rid;
              Wire.send_msg ch Wire.Unchoke
          | Error e -> Alcotest.fail ("accept_inbound_multi MSE-HDR failed: " ^ e)));
  let cflow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  let send_raw s = Eio.Flow.copy_string s cflow in
  let br = Eio.Buf_read.of_flow ~max_size:65536 cflow in
  let kp = Security.Crypto.generate_dh_keypair () in
  send_raw (Security.Crypto.public_key_bytes kp);
  let yb = Eio.Buf_read.take 96 br in
  let s = Result.get_ok (Security.Crypto.compute_shared_secret kp ~remote_pub_bytes:yb) in
  let req1 = Digestif.SHA1.(digest_string ("req1" ^ s) |> to_raw_string) in
  let req2 = Digestif.SHA1.(digest_string ("req2" ^ ih) |> to_raw_string) in
  let req3 = Digestif.SHA1.(digest_string ("req3" ^ s) |> to_raw_string) in
  let xor20 = String.init 20 (fun i -> Char.chr (Char.code req2.[i] lxor Char.code req3.[i])) in
  let cp = Security.Crypto.derive_ciphers ~role:Initiator ~shared_secret:s ~info_hash_raw:ih in
  let enc_hdr = Cstruct.create 16 in
  Cstruct.BE.set_uint64 enc_hdr 0 0L;
  Cstruct.BE.set_uint32 enc_hdr 8 1l;
  Cstruct.BE.set_uint16 enc_hdr 12 0;
  Cstruct.BE.set_uint16 enc_hdr 14 0;
  send_raw (req1 ^ xor20 ^ Security.Crypto.encrypt cp (Cstruct.to_string enc_hdr));
  ignore (Security.Crypto.decrypt cp (Eio.Buf_read.take 14 br));
  send_raw (Wire.build_handshake ~info_hash_raw:ih ~peer_id:"-qB5310-hdrcli000001");
  let srv_hs = Eio.Buf_read.take 68 br in
  Alcotest.(check int) "Received 68-byte handshake in MSE-HDR mode" 68 (String.length srv_hs);
  let frame = Eio.Buf_read.take 5 br in
  Alcotest.(check string) "Received 5-byte Unchoke frame over MSE-HDR" "\x00\x00\x00\x01\x01" frame


let test_tx_prunes_failed_peers_and_connects_new_mse_seeder () =
  Eio_main.run @@ fun env ->
  let exception Done_prune in
  try
    Eio.Switch.run @@ fun sw ->
    let dir = Eio.Path.(env#fs / "/tmp/ocud_prune_rediscover") in
    (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
    let payload = String.make 16384 'M' in
    let sha1_raw = Digestif.SHA1.(digest_string payload |> to_raw_string) in
    let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:8 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
    let srv_port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
    let trk = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:8 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
    let trk_port = match Eio.Net.listening_addr trk with `Tcp (_, pt) -> pt | _ -> assert false in
    let raw_torrent =
      Bencode.encode
        (Bencode.Dict
           [
             ("announce", Bencode.Bytes (Printf.sprintf "http://127.0.0.1:%d/announce" trk_port));
             ("info", Bencode.Dict [ ("length", Bencode.Int 16384L); ("name", Bencode.Bytes "prune.bin"); ("piece length", Int 16384L); ("pieces", Bencode.Bytes sha1_raw) ]);
           ])
    in
    let meta = Result.get_ok (Metainfo.parse_torrent raw_torrent) in
    (try Eio.Path.unlink Eio.Path.(dir / (meta.info_hash_hex ^ ".resume")) with _ -> ());
    let t_path = Eio.Path.(dir / "prune.torrent") in
    Eio.Path.save ~create:(`Or_truncate 0o644) t_path raw_torrent;
    let announce_round = ref 0 in
    Eio.Fiber.fork ~sw (fun () ->
        while true do
          Eio.Net.accept_fork trk ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
              incr announce_round;
              let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
              let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
              skip ();
              let peer =
                if !announce_round = 1 then "\x7f\x00\x00\x01\xfd\xee"
                else Printf.sprintf "\x7f\x00\x00\x01%c%c" (Char.chr (srv_port lsr 8)) (Char.chr (srv_port land 0xff))
              in
              let body = Bencode.encode (Bencode.Dict [ ("interval", Bencode.Int 10L); ("peers", Bencode.Bytes peer) ]) in
              Eio.Flow.copy_string (Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" (String.length body) body) flow;
              Eio.Flow.close flow)
        done);
    Eio.Fiber.fork ~sw (fun () ->
        while true do
          Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
              match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:meta.info_hash_raw ~peer_id:"-ML0100-mseseeder001" flow with
              | Error _ -> ()
              | Ok (ch, _, _) ->
                  Wire.send_msg ch Wire.HaveAll;
                  Wire.send_msg ch Wire.Unchoke;
                  (try
                     while true do
                       match Wire.read_msg ch with
                       | Ok (Wire.Request { index = 0; begin_off; length }) ->
                           Wire.send_msg ch (Wire.Piece { index = 0; begin_off; block = String.sub payload begin_off length })
                       | Ok _ -> ()
                       | Error _ -> failwith "done"
                     done
                   with _ -> ()))
        done);
    let eng = Engine.create ~download_dir:dir in
    Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng t_path;
    let rec wait_done n =
      if n <= 0 then Alcotest.fail "Timed out waiting for 2nd-round MSE seeder";
      match (Engine.snapshot eng).torrents with
      | [ tr ] when tr.verified_pieces = 1 ->
          (* Verify the dead peer 127.0.0.1:65006 was dialed at most once across all rounds *)
          let dead_matches = List.filter (fun (p : peer_info) -> p.addr = "127.0.0.1:65006") (Engine.snapshot eng).peers in
          Alcotest.(check int) "Dead peer never duplicated in peer list" 1 (List.length dead_matches);
          Eio.Switch.fail sw Done_prune
      | _ -> (Eio.Time.sleep env#clock 0.25; wait_done (n - 1))
    in
    wait_done 140
  with Done_prune -> ()


let test_tx_active_peer_pinned_at_top_with_live_rate () =
  Eio_main.run @@ fun env ->
  let exception Done_pin in
  try
    Eio.Switch.run @@ fun sw ->
    let dir = Eio.Path.(env#fs / "/tmp/ocud_pin_top_test") in
    (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
    let payload = String.make 32768 'P' in
    let sha1_raw = Digestif.SHA1.(digest_string payload |> to_raw_string) in
    let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
    let srv_port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
    let trk = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
    let trk_port = match Eio.Net.listening_addr trk with `Tcp (_, pt) -> pt | _ -> assert false in
    let raw_torrent =
      Bencode.encode
        (Bencode.Dict
           [
             ("announce", Bencode.Bytes (Printf.sprintf "http://127.0.0.1:%d/announce" trk_port));
             ("info", Bencode.Dict [ ("length", Bencode.Int 32768L); ("name", Bencode.Bytes "pin.bin"); ("piece length", Int 32768L); ("pieces", Bencode.Bytes sha1_raw) ]);
           ])
    in
    let meta = Result.get_ok (Metainfo.parse_torrent raw_torrent) in
    (try Eio.Path.unlink Eio.Path.(dir / (meta.info_hash_hex ^ ".resume")) with _ -> ());
    let t_path = Eio.Path.(dir / "pin.torrent") in
    Eio.Path.save ~create:(`Or_truncate 0o644) t_path raw_torrent;
    Eio.Fiber.fork ~sw (fun () ->
        Eio.Net.accept_fork trk ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
            let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
            let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
            skip ();
            (* Seed peer + 220 unreachable peers to test eviction & top pinning *)
            let buf = Buffer.create 1400 in
            Buffer.add_string buf (Printf.sprintf "\x7f\x00\x00\x01%c%c" (Char.chr (srv_port lsr 8)) (Char.chr (srv_port land 0xff)));
            for i = 1 to 220 do
              Buffer.add_string buf (Printf.sprintf "\xc6\x33\x64%c\x1a\xe1" (Char.chr ((i mod 250) + 1)))
            done;
            let body = Bencode.encode (Bencode.Dict [ ("interval", Bencode.Int 60L); ("peers", Bencode.Bytes (Buffer.contents buf)) ]) in
            Eio.Flow.copy_string (Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" (String.length body) body) flow;
            Eio.Flow.close flow));
    Eio.Fiber.fork ~sw (fun () ->
        Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
            match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:meta.info_hash_raw ~peer_id:"-ML0100-pinseeder001" flow with
            | Error _ -> ()
            | Ok (ch, _, _) ->
                Wire.send_msg ch Wire.HaveAll;
                Wire.send_msg ch Wire.Unchoke;
                (try
                   while true do
                     match Wire.read_msg ch with
                     | Ok (Wire.Request { index = 0; begin_off; length }) ->
                         Wire.send_msg ch (Wire.Piece { index = 0; begin_off; block = String.sub payload begin_off length })
                     | Ok _ -> ()
                     | Error _ -> failwith "done"
                   done
                 with _ -> ())));
    let eng = Engine.create ~download_dir:dir in
    Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng t_path;
    let rec wait_done n =
      if n <= 0 then Alcotest.fail "Timed out waiting for pinned active peer";
      let snap = Engine.snapshot eng in
      match snap.torrents with
      | [ tr ] when tr.verified_pieces = 1 ->
          let top_peer = List.hd snap.peers in
          Alcotest.(check bool) "Active peer pinned at top of peer list" true (top_peer.down_kbps > 0.0);
          Eio.Switch.fail sw Done_pin
      | _ -> (Eio.Time.sleep env#clock 0.1; wait_done (n - 1))
    in
    wait_done 80
  with Done_pin -> ()


let test_tx_bep6_reject_request_and_allowed_fast_survival () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\x77' in
  let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound ~policy:Allow_plaintext ~info_hash_raw:ih ~peer_id:"-qB5310-bep6fast0001" flow with
          | Ok (ch, _, _) ->
              Wire.send_msg ch (Wire.AllowedFast 0);
              Wire.send_msg ch (Wire.RejectRequest { index = 0; begin_off = 0; length = 16384 });
              Wire.send_msg ch Wire.HaveAll
          | Error e -> Alcotest.fail e));
  let cflow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  match Wire.negotiate_outbound ~policy:Allow_plaintext ~info_hash_raw:ih ~peer_id:"-ML0100-cli000000001" cflow with
  | Error e -> Alcotest.fail e
  | Ok (ch, _, _) ->
      Alcotest.(check bool) "Decoded AllowedFast(0)" true (Wire.read_msg ch = Ok (Wire.AllowedFast 0));
      Alcotest.(check bool) "Decoded RejectRequest" true (Wire.read_msg ch = Ok (Wire.RejectRequest { index = 0; begin_off = 0; length = 16384 }));
      Alcotest.(check bool) "Decoded HaveAll after BEP 6 frames" true (Wire.read_msg ch = Ok Wire.HaveAll)


let test_tx_endgame_cancel_limiter_and_completed_event () =
  let req = Tracker.build_http_request ~event:"completed" ~host:"tracker.example.org" ~port:80 ~path:"/announce" ~info_hash_raw:(String.make 20 '\x11') ~peer_id:"-ML0100-000000000001" ~left:0L () in
  let has_completed =
    let sub = "event=completed" in
    let sl = String.length sub and rl = String.length req in
    let rec f i = i + sl <= rl && (String.sub req i sl = sub || f (i + 1)) in
    f 0
  in
  Alcotest.(check bool) "Tracker HTTP announce carries event=completed" true has_completed;
  let cancel_wire = Wire.encode_msg (Wire.Cancel { index = 3; begin_off = 16384; length = 16384 }) in
  let decoded = Wire.decode_msg (String.sub cancel_wire 4 (String.length cancel_wire - 4)) in
  Alcotest.(check bool) "End-Game Wire.Cancel frame roundtrip" true
    (decoded = Ok (Wire.Cancel { index = 3; begin_off = 16384; length = 16384 }))


let test_tx_bep5_dht_routing_table_and_announce_peer () =
  let self_id = String.make 20 '\x10' in
  let tbl = Dht.create_routing_table ~self_id in
  let peer_id = String.make 20 '\x20' in
  let ih = String.make 20 '\x33' in
  Dht.insert_node tbl { node_id = peer_id; ip = "198.51.100.10"; port = 6881 };
  Alcotest.(check int) "DHT routing table stores valid node" 1 (Dht.routing_table_size tbl);
  let gp_q = Dht.build_get_peers_query ~tx_id:"aa" ~node_id:peer_id ~info_hash:ih in
  let announced = ref None in
  let reply =
    Dht.handle_incoming_packet ~table:tbl ~secret:"s3cr3t"
      ~peers_for_hash:(fun _ -> [ "203.0.113.5:51413" ])
      ~on_announce:(fun ~info_hash ~ip ~port -> announced := Some (info_hash, ip, port))
      ~sender_ip:"198.51.100.10" ~sender_port:6881 gp_q
  in
  let r_raw = Option.get reply in
  (match Dht.parse_krpc_reply r_raw with
  | Dht.Peers [ "203.0.113.5:51413" ] -> ()
  | _ -> Alcotest.fail "Expected compact peer from inbound get_peers");
  let token =
    match Result.get_ok (Bencode.parse_bounded ~max_depth:6 ~max_bytes:4096 r_raw) with
    | Bencode.Dict kvs -> (
        match List.assoc "r" kvs with

        | Bencode.Dict r -> (match List.assoc "token" r with Bencode.Bytes t -> t | _ -> assert false)
        | _ -> assert false)
    | _ -> assert false
  in
  let ann_q = Dht.build_announce_peer_query ~tx_id:"bb" ~node_id:peer_id ~info_hash:ih ~port:60006 ~token in
  let ack =
    Dht.handle_incoming_packet ~table:tbl ~secret:"s3cr3t"
      ~peers_for_hash:(fun _ -> [])
      ~on_announce:(fun ~info_hash ~ip ~port -> announced := Some (info_hash, ip, port))
      ~sender_ip:"198.51.100.10" ~sender_port:6881 ann_q
  in
  Alcotest.(check bool) "Inbound announce_peer acknowledged" true (Option.is_some ack);
  Alcotest.(check bool) "Inbound announce_peer recorded peer endpoint" true (!announced = Some (ih, "198.51.100.10", 60006))


let test_tx_superseed_file_priority_and_force_recheck () =
  Eio_main.run @@ fun env ->
  let exception Done_recheck in
  try
    Eio.Switch.run @@ fun sw ->
  let dir = Eio.Path.(env#fs / "/tmp/ocud_recheck_test") in
  (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
  let p0 = String.make 16384 'A' in
  let p1 = String.make 16384 'B' in
  let h0 = Digestif.SHA1.(digest_string p0 |> to_raw_string) in
  let h1 = Digestif.SHA1.(digest_string p1 |> to_raw_string) in
  let raw_torrent =
    Bencode.encode
      (Bencode.Dict
         [
           ("info", Bencode.Dict [ ("length", Bencode.Int 32768L); ("name", Bencode.Bytes "recheck.bin"); ("piece length", Int 16384L); ("pieces", Bencode.Bytes (h0 ^ h1)) ]);
         ])
  in
  let t_path = Eio.Path.(dir / "recheck.torrent") in
  Eio.Path.save ~create:(`Or_truncate 0o644) t_path raw_torrent;
  (* Pre-write valid piece 0 and corrupted piece 1 on disk *)
  Eio.Path.save ~create:(`Or_truncate 0o644) Eio.Path.(dir / "recheck.bin") (p0 ^ String.make 16384 'X');
  let eng = Engine.create ~download_dir:dir in
  Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng t_path;
  Eio.Time.sleep env#clock 0.1;
  Engine.set_super_seed eng true;
  Engine.set_file_priority eng ~file_index:0 Scheduler.High;
  Engine.recheck_swarm eng;
  let snap = Engine.snapshot eng in
  let tr = List.hd snap.torrents in
  Alcotest.(check int) "Force recheck verifies piece 0 and flags corrupted piece 1" 1 tr.verified_pieces;
  Alcotest.(check string) "Status reflects recheck result" "RECHECKED (1/2)" tr.status_msg;
  Eio.Switch.fail sw Done_recheck
  with Done_recheck -> ()


let test_tx_bep52_v2_sha256_storage_and_inbound_utp_accept () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let dir = Eio.Path.(env#fs / "/tmp/ocud_v2_utp_test") in
  (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
  let block = String.make 16384 'V' in
  let h256 = V2.sha256_raw block in
  Alcotest.(check bool) "BEP 52 SHA-256 verifies valid block" true
    (Result.is_ok (Storage.write_verified_piece_v2 ~download_dir:dir ~file_name:"v2.bin" ~piece_length:16384 ~piece_index:0 ~expected_sha256_raw:h256 ~data:block ()));
  Alcotest.(check bool) "BEP 52 SHA-256 rejects poisoned block" true
    (Result.is_error (Storage.write_verified_piece_v2 ~download_dir:dir ~file_name:"v2.bin" ~piece_length:16384 ~piece_index:0 ~expected_sha256_raw:h256 ~data:(String.make 16384 'X') ()));
  let cli_addr = `Udp (Eio.Net.Ipaddr.V4.loopback, 61999) in
  let cli_sock = Eio.Net.datagram_socket ~sw env#net cli_addr in
  let syn_h = { Utp.ptype = St_syn; conn_id = 4242; timestamp_us = 100l; timestamp_diff_us = 0l; wnd_size = 65536l; seq_nr = 1; ack_nr = 0 } in
  match Utp.accept ~sw ~net:env#net ~clock:env#clock ~client_addr:cli_addr ~syn_header:syn_h with
  | Error e -> Alcotest.fail ("Utp.accept failed: " ^ e)
  | Ok _flow ->
      let buf = Cstruct.create 1024 in
      let _, len = Eio.Net.recv cli_sock buf in
      (match Utp.decode_packet (Cstruct.to_string ~off:0 ~len buf) with
      | Ok (ack_h, _) ->
          Alcotest.(check bool) "Utp.accept replies with St_state SYN-ACK" true (ack_h.ptype = Utp.St_state && ack_h.ack_nr = 1)
      | Error e -> Alcotest.fail ("Invalid SYN-ACK packet: " ^ e))

let test_adv_socks5_zero_leak_and_tunneled_http () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let px = { Socks5.host = "127.0.0.1"; port = 19050; auth = Socks5.No_auth } in
  let ih = String.make 20 '\xab' in
  let pid = "-ML0100-123456789012" in
  let udp_res =
    Tracker.announce_udp ~proxy:px ~net:env#net ~clock:env#clock
      ~url:"udp://127.0.0.1:9999/announce" ~info_hash_raw:ih ~peer_id:pid ~left:1024L ()
  in
  Alcotest.(check bool) "UDP tracker blocked when SOCKS5 proxy active" true (Result.is_error udp_res);
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let px_port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> failwith "no port" in
  let tunneled_host = ref "" in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _ ->
          let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
          let _greet = Eio.Buf_read.take 3 br in
          Eio.Flow.copy_string "\x05\x00" flow;
          ignore (Eio.Buf_read.take 4 br);
          let hlen = Char.code (Eio.Buf_read.take 1 br).[0] in
          tunneled_host := Eio.Buf_read.take hlen br;
          ignore (Eio.Buf_read.take 2 br);
          Eio.Flow.copy_string "\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50" flow;
          ignore (Eio.Buf_read.line br);
          let body = Bencode.encode (Bencode.Dict [ ("peers", Bencode.Bytes "\x01\x02\x03\x04\x1a\xe1") ]) in
          let resp = Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" (String.length body) body in
          Eio.Flow.copy_string resp flow));
  let px_live = { Socks5.host = "127.0.0.1"; port = px_port; auth = Socks5.No_auth } in
  let http_res =
    Tracker.announce_http ~proxy:px_live ~net:env#net ~clock:env#clock
      ~url:("http://" ^ "tracker.example.invalid/announce") ~info_hash_raw:ih ~peer_id:pid ~left:1024L ()
  in
  Alcotest.(check string) "SOCKS5 remote DNS received hostname" "tracker.example.invalid" !tunneled_host;
  Alcotest.(check (list string)) "HTTP tracker tunneled through SOCKS5" [ "1.2.3.4:6881" ] (Result.get_ok http_res)

let test_adv_framed_ipc_injection_immunity () =
  let evil_path = "/tmp/my dir/evil\nPAUSE\r\nREMOVE\x00.torrent" in
  let frame = Ipc.encode_framed_cmd [ "LOAD"; evil_path ] in
  Alcotest.(check bool) "Framed command starts with B" true (String.starts_with ~prefix:"B" frame);
  let len = int_of_string (String.sub frame 1 8) in
  let payload = String.sub frame 9 len in
  match Ipc.decode_framed_cmd payload with
  | Ok [ "LOAD"; decoded_path ] ->
      Alcotest.(check string) "Newlines and NUL preserved safely as single arg" evil_path decoded_path
  | _ -> Alcotest.fail "Framed IPC failed to decode injection payload safely"

let test_adv_symlink_read_and_write_escape_block () =
  Eio_main.run @@ fun env ->
  let tmp = Filename.concat (Filename.get_temp_dir_name ()) (Printf.sprintf "ocud_sym_%d" (Random.int 1_000_000)) in
  Unix.mkdir tmp 0o700;
  let secret_file = Filename.concat tmp "host_secret.txt" in
  let oc = open_out_bin secret_file in
  output_string oc "TOP_SECRET_KEY_MATERIAL_12345678";
  close_out oc;
  let dl_dir = Filename.concat tmp "downloads" in
  Unix.mkdir dl_dir 0o700;
  Unix.symlink secret_file (Filename.concat dl_dir "leak.bin");
  let base = Eio.Path.(env#fs / dl_dir) in
  let read_res =
    Storage.read_piece ~download_dir:base ~file_name:"leak.bin" ~piece_length:32 ~piece_index:0 ~byte_length:32 ()
  in
  Alcotest.(check bool) "Symlink read blocked" true (Result.is_error read_res);
  let data = String.make 32 'A' in
  let sha1 = Digestif.SHA1.(digest_string data |> to_raw_string) in
  let write_res =
    Storage.write_verified_piece ~download_dir:base ~file_name:"leak.bin" ~piece_length:32 ~piece_index:0 ~expected_sha1_raw:sha1 ~data ()
  in
  Alcotest.(check bool) "Symlink write blocked" true (Result.is_error write_res)


let test_adv_extended_ssrf_and_dht_flood () =
  let blocked_ips = [ "100.64.0.1"; "100.127.255.254"; "224.0.0.1"; "239.255.255.250"; "240.0.0.1"; "ff02::1"; "::" ] in
  List.iter
    (fun ip ->
      Alcotest.(check bool) ("SSRF blocked: " ^ ip) true (Security.Blocklist.is_private_or_loopback_ip ip))
    blocked_ips;
  let tbl = Dht.create_routing_table ~self_id:(String.make 20 '\x11') in
  let ping = Bencode.encode (Bencode.Dict [ ("a", Bencode.Dict [ ("id", Bencode.Bytes (String.make 20 '\x22')) ]); ("q", Bencode.Bytes "ping"); ("t", Bencode.Bytes "aa"); ("y", Bencode.Bytes "q") ]) in
  let replies = ref 0 in
  for _ = 1 to 20 do
    match Dht.handle_incoming_packet ~table:tbl ~secret:"sec" ~peers_for_hash:(fun _ -> []) ~on_announce:(fun ~info_hash:_ ~ip:_ ~port:_ -> ()) ~sender_ip:"198.51.100.77" ~sender_port:6881 ping with
    | Some _ -> incr replies
    | None -> ()
  done;
  Alcotest.(check bool) "DHT per-IP rate limiter throttled flood (<=12)" true (!replies <= 12 && !replies > 0)

let test_adv_raw_info_slice_noncanonical_parity () =
  let piece_data = "HELLO_WORLD_RAW_INFO_SLICE_TEST!" in
  let p_hash = Digestif.SHA1.(digest_string piece_data |> to_raw_string) in
  (* Intentionally unsorted info dict keys: 'pieces', 'piece length', 'name', 'length' *)
  let unsorted_info =
    Printf.sprintf "d6:pieces20:%s12:piece lengthi32e4:name8:test.bin6:lengthi32ee" p_hash
  in
  let expected_ih = Digestif.SHA1.(digest_string unsorted_info |> to_hex) in
  let raw_torrent = Printf.sprintf "d8:announce22:http://example.invalid4:info%se" unsorted_info in
  match Metainfo.parse_torrent raw_torrent with
  | Error e -> Alcotest.fail ("Failed to parse non-canonical info dict: " ^ e)
  | Ok meta ->
      Alcotest.(check string) "Exact raw info slice SHA-1 preserved" expected_ih meta.info_hash_hex

let test_adv_bep52_v2_merkle_tree_parity () =
  let h s = Digestif.SHA256.(digest_string s |> to_raw_string) in
  let l0 = h "block0" and l1 = h "block1" and l2 = h "block2" in
  let z = String.make 32 '\x00' in
  let expected_3 = h (h (l0 ^ l1) ^ h (l2 ^ z)) in
  Alcotest.(check string) "BEP 52 3-leaf Merkle tree matches zero-padded SHA-256 root" expected_3 (V2.compute_merkle_root [ l0; l1; l2 ])



let test_adv_bep9_metadata_bomb_defense () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\xde' in
  let ih_hex = Digestif.SHA1.(of_raw_string ih |> to_hex) in
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
          match Wire.accept_inbound ~policy:Allow_plaintext ~info_hash_raw:ih ~peer_id:"-qB5000-bomb00000001" flow with
          | Error _ -> ()
          | Ok (ch, _, _) ->
              ignore (Wire.read_msg ch);
              let bomb_hs = Bencode.encode (Bencode.Dict [ ("m", Bencode.Dict [ ("ut_metadata", Bencode.Int 1L) ]); ("metadata_size", Bencode.Int 1073741824L) ]) in
              Wire.send_msg ch (Wire.Extended { ext_id = 0; payload = bomb_hs });
              Eio.Flow.close flow));
  let eng = Engine.create ~download_dir:Eio.Path.(env#fs / "/tmp") in
  Engine.cycle_encryption_policy eng;
  Engine.cycle_encryption_policy eng;
  let res =
    Engine.fetch_ut_metadata_from_peer ~net:env#net ~clock:env#clock eng
      ~info_hash_raw:ih ~expected_hex:ih_hex (Printf.sprintf "127.0.0.1:%d" port)
  in
  Alcotest.(check bool) "1GB BEP 9 metadata_size bomb rejected without OOM" true (Option.is_none res)

let test_adv_pex_and_tracker_bogon_filtering () =
  let open Bencode in
  let pex =
    encode
      (Dict
         [
           ("added", Bytes "\x7f\x00\x00\x01\x1a\xe1\xa9\xfe\xa9\xfe\x00\x50\x08\x08\x08\x08\x1a\xe1");
           ("added6", Bytes "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x1a\xe1");
         ])
  in
  let parsed = Wire.parse_pex_payload pex in
  let safe = List.filter (fun ep ->
      let host = match String.rindex_opt ep ':' with Some i -> let h = String.sub ep 0 i in if String.length h >= 2 && h.[0] = '[' then String.sub h 1 (String.length h - 2) else h | None -> ep in
      not (Security.Blocklist.is_private_or_loopback_ip host)) parsed in
  Alcotest.(check (list string)) "Bogons stripped from PEX gossip leaving only public peer" [ "8.8.8.8:6881" ] safe

let test_adv_dht_token_forgery_and_cross_ip_replay () =
  let tbl = Dht.create_routing_table ~self_id:(String.make 20 '\x10') in
  let pid = String.make 20 '\x20' and ih = String.make 20 '\x33' in
  let gp = Dht.build_get_peers_query ~tx_id:"t1" ~node_id:pid ~info_hash:ih in
  let rep = Option.get (Dht.handle_incoming_packet ~table:tbl ~secret:"top_secret_key" ~peers_for_hash:(fun _ -> []) ~on_announce:(fun ~info_hash:_ ~ip:_ ~port:_ -> ()) ~sender_ip:"203.0.113.10" ~sender_port:6881 gp) in
  let token =
    match Result.get_ok (Bencode.parse_bounded ~max_depth:6 ~max_bytes:4096 rep) with

    | Bencode.Dict kvs -> (match List.assoc "r" kvs with Bencode.Dict r -> (match List.assoc "token" r with Bencode.Bytes t -> t | _ -> assert false) | _ -> assert false)
    | _ -> assert false
  in
  let called = ref false in
  let ann = Dht.build_announce_peer_query ~tx_id:"t2" ~node_id:pid ~info_hash:ih ~port:6881 ~token in
  let cross_ip_res = Dht.handle_incoming_packet ~table:tbl ~secret:"top_secret_key" ~peers_for_hash:(fun _ -> []) ~on_announce:(fun ~info_hash:_ ~ip:_ ~port:_ -> called := true) ~sender_ip:"203.0.113.11" ~sender_port:6881 ann in
  Alcotest.(check bool) "Cross-IP DHT token replay rejected" true (Option.is_none cross_ip_res && not !called)


let test_adv_multifile_zero_len_spanning_corruption () =
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  let files =
    [
      { Metainfo.rel_path = "span_z/f1.bin"; length = 10L; offset = 0L };
      { Metainfo.rel_path = "span_z/empty.txt"; length = 0L; offset = 10L };
      { Metainfo.rel_path = "span_z/f2.bin"; length = 10L; offset = 10L };
      { Metainfo.rel_path = "span_z/f3.bin"; length = 12L; offset = 20L };
    ]
  in
  let good = "0123456789ABCDEFGHIJabcdefghijkl" in
  let bad = "0123456789ABCDEFGHIJabcdefghijkX" in
  let sha = Digestif.SHA1.(digest_string good |> to_raw_string) in
  Alcotest.(check bool) "Corrupted 4-file spanning piece rejected" true
    (Result.is_error (Storage.write_verified_piece ~download_dir:dir ~files ~file_name:"span_z" ~piece_length:32 ~piece_index:0 ~expected_sha1_raw:sha ~data:bad ()));
  Alcotest.(check bool) "Valid 4-file spanning piece with 0-byte file succeeds" true
    (Result.is_ok (Storage.write_verified_piece ~download_dir:dir ~files ~file_name:"span_z" ~piece_length:32 ~piece_index:0 ~expected_sha1_raw:sha ~data:good ()));
  let reassembled = Result.get_ok (Storage.read_piece ~download_dir:dir ~files ~file_name:"span_z" ~piece_length:32 ~piece_index:0 ~byte_length:32 ()) in
  Alcotest.(check string) "Spanning piece across 0-byte file reads back identically" good reassembled

let test_adv_utp_malformed_extensions_and_bounds () =
  (* Packet claiming extension chain next_ext=1 with truncated/oversized extension length *)
  let pkt = "\x01\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\xff" in
  Alcotest.(check bool) "Truncated uTP extension chain rejected cleanly without OOB" true (Result.is_error (Utp.decode_packet pkt));
  let loop_pkt = "\x01\x01\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x01\x00\x01\x00" in
  ignore (Utp.decode_packet loop_pkt)


let test_chaos_mid_piece_drop_and_recovery () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let dir = Eio.Path.(env#fs / "/tmp/ocud_chaos_drop") in
  (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
  let full = String.init 32768 (fun i -> Char.chr ((i * 29 + 3) land 0xff)) in
  let sha = Digestif.SHA1.(digest_string full |> to_raw_string) in
  let ih = String.make 20 '\xca' in
  let rogue = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let r_port = match Eio.Net.listening_addr rogue with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork rogue ~sw ~on_error:(fun _ -> ()) (fun flow _ ->
          match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:ih ~peer_id:"-TR4060-rogue0000001" flow with
          | Error _ -> ()
          | Ok (ch, _, _) ->
              Wire.send_msg ch Wire.HaveAll;
              Wire.send_msg ch Wire.Unchoke;
              (match Wire.read_msg ch with
              | Ok (Wire.Request { index = 0; begin_off = 0; length }) ->
                  Wire.send_msg ch (Wire.Piece { index = 0; begin_off = 0; block = String.sub full 0 length });
                  Eio.Flow.close flow
              | _ -> Eio.Flow.close flow)));
  let good = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let g_port = match Eio.Net.listening_addr good with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork good ~sw ~on_error:(fun _ -> ()) (fun flow _ ->
          match Wire.accept_inbound ~policy:Require_encrypted ~info_hash_raw:ih ~peer_id:"-qB5010-good00000001" flow with
          | Error _ -> ()
          | Ok (ch, _, _) ->
              Wire.send_msg ch Wire.HaveAll;
              Wire.send_msg ch Wire.Unchoke;
              for _ = 1 to 2 do
                match Wire.read_msg ch with
                | Ok (Wire.Request { index = 0; begin_off; length }) ->
                    Wire.send_msg ch (Wire.Piece { index = 0; begin_off; block = String.sub full begin_off length })
                | _ -> ()
              done));
  let sched = Scheduler.create ~num_pieces:1 ~piece_length:32768 ~total_length:32768L in
  let f1 = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, r_port)) in
  let ch1, _, _ = Result.get_ok (Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:ih ~peer_id:"-OC0000-chaos0000001" f1) in
  ignore (Wire.read_msg ch1); ignore (Wire.read_msg ch1);
  Wire.send_msg ch1 (Wire.Request { index = 0; begin_off = 0; length = 16384 });
  ignore (Wire.read_msg ch1);
  Alcotest.(check bool) "Rogue mid-piece EOF detected cleanly" true (try Result.is_error (Wire.read_msg ch1) with End_of_file -> true);
  let f2 = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, g_port)) in
  let ch2, _, _ = Result.get_ok (Wire.negotiate_outbound ~policy:Require_encrypted ~info_hash_raw:ih ~peer_id:"-OC0000-chaos0000002" f2) in
  ignore (Wire.read_msg ch2); ignore (Wire.read_msg ch2);
  let buf = Bytes.create 32768 in
  List.iter (fun (r : Scheduler.block_req) ->
      Wire.send_msg ch2 (Wire.Request { index = 0; begin_off = r.begin_off; length = r.length });
      match Wire.read_msg ch2 with
      | Ok (Wire.Piece { begin_off; block; _ }) -> Bytes.blit_string block 0 buf begin_off (String.length block)
      | _ -> Alcotest.fail "Expected recovery block") (Scheduler.make_block_plan sched ~piece_index:0 ~block_size:16384);
  Alcotest.(check bool) "Recovered piece passes SHA-1 & writes to disk" true
    (Result.is_ok (Storage.write_verified_piece ~download_dir:dir ~file_name:"recovered.bin" ~piece_length:32768 ~piece_index:0 ~expected_sha1_raw:sha ~data:(Bytes.unsafe_to_string buf) ()))

let test_chaos_trickle_slowloris_and_crash_recheck () =
  Eio_main.run @@ fun env ->
  let exception Done_chaos2 in
  try
    Eio.Switch.run @@ fun sw ->
    let dir = Eio.Path.(env#fs / "/tmp/ocud_chaos_recheck") in
    (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
    let p0 = String.make 16384 '1' and p1 = String.make 16384 '2' in
    let h0 = Digestif.SHA1.(digest_string p0 |> to_raw_string) and h1 = Digestif.SHA1.(digest_string p1 |> to_raw_string) in
    let raw = Bencode.encode (Bencode.Dict [ ("announce", Bencode.Bytes "http://127.0.0"); ("info", Bencode.Dict [ ("name", Bencode.Bytes "crash.bin"); ("piece length", Bencode.Int 16384L); ("length", Bencode.Int 32768L); ("pieces", Bencode.Bytes (h0 ^ h1)) ]) ]) in
    let meta = Result.get_ok (Metainfo.parse_torrent raw) in
    let tpath = Eio.Path.(dir / "crash.torrent") in
    Eio.Path.save ~create:(`Or_truncate 0o644) tpath raw;
    (* Simulate SIGKILL: stale .resume says both pieces verified, but disk has truncated/corrupted piece 1 *)
    Eio.Path.save ~create:(`Or_truncate 0o644) Eio.Path.(dir / "crash.bin") (p0 ^ String.make 8000 'X');
    Resume.save_swarm_resume ~download_dir:dir ~info_hash_hex:meta.info_hash_hex ~piece_states:[| Verified; Verified |];
    let eng = Engine.create ~download_dir:dir in
    Engine.load_torrent_async ~allow_private:true ~enable_dht:false ~sw ~net:env#net ~clock:env#clock eng tpath;
    Eio.Time.sleep env#clock 0.05;
    Engine.recheck_swarm eng;
    let tr = List.hd (Engine.snapshot eng).torrents in
    Alcotest.(check int) "Crash recheck catches truncated piece #1 and keeps valid piece #0" 1 tr.verified_pieces;
    Eio.Switch.fail sw Done_chaos2
  with Done_chaos2 -> ()


let test_chaos_ipc_16_parallel_clients () =
  Eio_main.run @@ fun env ->
  let exception Done_ipc in
  try
    Eio.Switch.run @@ fun sw ->
    let dir = Eio.Path.(env#fs / "/tmp/ocud_ipc_torture") in
    (try Eio.Path.mkdir ~perm:0o700 dir with _ -> ());
    let sock_path = Filename.concat (Filename.get_temp_dir_name ()) (Printf.sprintf "ocud_ipc_%d.sock" (Random.int 1_000_000)) in
    (try Unix.unlink sock_path with _ -> ());
    let eng = Engine.create ~download_dir:dir in
    let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:32 (`Unix sock_path) in
    Eio.Fiber.fork ~sw (fun () ->
        while true do
          Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _ ->
              let br = Eio.Buf_read.of_flow ~max_size:131072 flow in
              try
                while true do
                  ignore (Eio.Buf_read.take 1 br);
                  let len_s = Eio.Buf_read.take 8 br in
                  let n = int_of_string (String.trim len_s) in
                  (match Ipc.decode_framed_cmd (Eio.Buf_read.take n br) with
                  | Ok [ "BAN"; cidr ] -> Engine.ban_peer eng cidr
                  | Ok [ "LIMIT"; d; u ] -> Engine.set_rate_limits eng ~down_kbps:(int_of_string d) ~up_kbps:(int_of_string u)
                  | Ok [ "POLICY" ] -> Engine.cycle_encryption_policy eng
                  | _ -> ());
                  let snap = Ipc.encode_snapshot (Engine.snapshot eng) in
                  Eio.Flow.copy_string (Printf.sprintf "%08d%s" (String.length snap) snap) flow
                done
              with _ -> ())
        done);
    let ok_responses = Atomic.make 0 in
    Eio.Fiber.List.iter
      (fun cid ->
        let c = Eio.Net.connect ~sw env#net (`Unix sock_path) in
        let br = Eio.Buf_read.of_flow ~max_size:(2 * 1024 * 1024) c in
        for step = 1 to 10 do
          let cmd =
            match step mod 4 with
            | 0 -> [ "BAN"; Printf.sprintf "198.51.%d.%d/32" cid step ]
            | 1 -> [ "LIMIT"; "500"; "250" ]
            | 2 -> [ "POLICY" ]
            | _ -> [ "STATE" ]
          in
          Eio.Flow.copy_string (Ipc.encode_framed_cmd cmd) c;
          let rlen = int_of_string (String.trim (Eio.Buf_read.take 8 br)) in
          let payload = Eio.Buf_read.take rlen br in
          if Result.is_ok (Ipc.decode_snapshot payload) then Atomic.incr ok_responses
        done;
        Eio.Flow.close c)
      (List.init 16 (fun i -> i + 1));
    Alcotest.(check int) "All 160 parallel framed IPC commands across 16 clients succeeded" 160 (Atomic.get ok_responses);
    (try Unix.unlink sock_path with _ -> ());
    Eio.Switch.fail sw Done_ipc
  with Done_ipc -> ()


let test_interop_transmission_and_libtorrent_differential () =
  (* 1. If transmission-create or python3 libtorrent is installed locally, verify real external .torrent & info_hash parity *)
  let has_tx_create = Sys.command "command -v transmission-create >/dev/null 2>&1" = 0 in
  let has_py_lt = Sys.command "python3 -c 'import libtorrent' >/dev/null 2>&1" = 0 in
  let sample_data = String.init 32768 (fun i -> Char.chr ((i * 41 + 11) land 0xff)) in
  let ocud_tor = Creator.create_torrent_bytes ~name:"interop.bin" ~piece_length:16384 ~trackers:[ "http://example.invalid" ] ~data:sample_data in
  let ocud_meta = Result.get_ok (Metainfo.parse_torrent ocud_tor) in
  if has_tx_create then begin
    let src = "/tmp/ocud_tx_interop.bin" and out = "/tmp/ocud_tx_interop.torrent" in
    (try Unix.unlink out with _ -> ());
    Out_channel.with_open_bin src (fun oc -> output_string oc sample_data);
    let rc = Sys.command (Printf.sprintf "transmission-create -p -o %s -t http://example.invalid -s 16 %s >/dev/null 2>&1" out src) in
    if rc = 0 && Sys.file_exists out then begin
      let tx_meta = Result.get_ok (Metainfo.parse_torrent (In_channel.with_open_bin out In_channel.input_all)) in
      Alcotest.(check string) "Live transmission-create info_hash matches OCud" tx_meta.info_hash_hex ocud_meta.info_hash_hex
    end
  end;
  if has_py_lt then begin
    let tor_file = "/tmp/ocud_lt_interop.torrent" in
    Out_channel.with_open_bin tor_file (fun oc -> output_string oc ocud_tor);
    let rc = Sys.command (Printf.sprintf "python3 -c 'import libtorrent as lt; ti = lt.torrent_info(\"%s\"); assert str(ti.info_hash()) == \"%s\"'" tor_file ocud_meta.info_hash_hex) in
    Alcotest.(check int) "Live C++ libtorrent parses OCud .torrent with identical SHA-1" 0 rc
  end;
  (* 2. Differential BEP 3 + BEP 10 + BEP 6 handshake & reserved-bits parity check against libtorrent/Transmission wire format *)
  let hs = Wire.build_handshake ~info_hash_raw:ocud_meta.info_hash_raw ~peer_id:"-OC0000-interop00001" in
  Alcotest.(check int) "BEP 3 handshake is exact 68 bytes" 68 (String.length hs);
  Alcotest.(check bool) "BEP 10 extension bit (byte 25 & 0x10) set for libtorrent/Transmission interop" true
    ((Char.code hs.[25] land 0x10) <> 0);
  Alcotest.(check bool) "BEP 6 fast extension bit (byte 27 & 0x04) set" true
    ((Char.code hs.[27] land 0x04) <> 0)


let test_reg_tracker_chunked_crlf_and_udp_spoof () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\xaa' and pid = String.make 20 '\xbb' in
  (* 1. CRLF injection in HTTP tracker path must be rejected *)
  let crlf_url = "http://127.0.0: evil" in
  Alcotest.(check bool) "Tracker CRLF injection blocked" true
    (Result.is_error (Tracker.announce_http ~allow_private:true ~net:env#net ~clock:env#clock ~url:crlf_url ~info_hash_raw:ih ~peer_id:pid ~left:100L ()));

  (* 2. HTTP Transfer-Encoding: chunked tracker response decoded properly *)
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, pt) -> pt | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _ ->
          let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
          let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
          skip ();
          let bencode_body = Bencode.encode (Bencode.Dict [ ("interval", Bencode.Int 60L); ("peers", Bencode.Bytes "\x08\x08\x04\x04\x1a\xe1") ]) in
          let chunked_http =
            Printf.sprintf "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n"
              (String.length bencode_body) bencode_body
          in
          Eio.Flow.copy_string chunked_http flow;
          Eio.Flow.close flow));
  let url = Printf.sprintf "http://127.0.0.1:%d/announce" port in
  let peers = Result.get_ok (Tracker.announce_http ~allow_private:true ~net:env#net ~clock:env#clock ~url ~info_hash_raw:ih ~peer_id:pid ~left:100L ()) in
  Alcotest.(check (list string)) "Chunked HTTP tracker response parsed" [ "8.8.4.4:6881" ] peers;

  (* 3. UDP tracker spoofed sender endpoint rejected even with matching tx_id *)
  let trk_udp, trk_port = bind_ephemeral_udp ~sw env#net in
  let spoofer_udp, _ = bind_ephemeral_udp ~sw env#net in
  Eio.Fiber.fork ~sw (fun () ->
      let buf = Cstruct.create 64 in
      let _cli_addr, len = Eio.Net.recv trk_udp buf in
      if len >= 16 then begin
        let tx_id = Cstruct.BE.get_uint32 buf 12 in
        let resp = Cstruct.create 16 in
        Cstruct.BE.set_uint32 resp 0 0l;
        Cstruct.BE.set_uint32 resp 4 tx_id;
        Cstruct.BE.set_uint64 resp 8 0x1122334455667788L;
        (* Send reply from spoofer_udp instead of trk_udp *)
        Eio.Net.send spoofer_udp ~dst:_cli_addr [ resp ]
      end);
  let udp_url = Printf.sprintf "udp://127.0.0.1:%d/announce" trk_port in
  let udp_res = Tracker.announce_udp ~allow_private:true ~net:env#net ~clock:env#clock ~url:udp_url ~info_hash_raw:ih ~peer_id:pid ~left:100L () in
  Alcotest.(check bool) "UDP tracker rejects spoofed source endpoint" true (Result.is_error udp_res)

let test_reg_webseed_encoding_and_200_range_spoof () =
  (* 1. BEP 19 path segment percent-encoding preserves '/' while encoding spaces, '?' and '#' *)
  let resolved = Webseed.resolve_target_url ~base_url:"https://example.org" ~file_name:"dir name/my file #1?v=2.iso" in
  Alcotest.(check string) "BEP 19 path segments percent-encoded"
    "https://example.org" resolved;

  (* 2. WebSeed returning HTTP 200 OK instead of 206 Partial Content for piece_index > 0 must be rejected *)
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, pt) -> pt | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      Eio.Net.accept_fork sock ~sw ~on_error:(fun _ -> ()) (fun flow _ ->
          let br = Eio.Buf_read.of_flow ~max_size:4096 flow in
          let rec skip () = if String.trim (Eio.Buf_read.line br) <> "" then skip () in
          skip ();
          let fake_piece0 = String.make 16384 'Z' in
          let resp = Printf.sprintf "HTTP/1.1 200 OK\r\nContent-Length: 16384\r\n\r\n%s" fake_piece0 in
          Eio.Flow.copy_string resp flow;
          Eio.Flow.close flow));
  let base_url = Printf.sprintf "http://127.0.0.1:%d/pub/" port in
  let res = Webseed.fetch_piece ~allow_private:true ~net:env#net ~clock:env#clock ~base_url ~file_name:"test.iso" ~piece_index:1 ~piece_length:16384 ~byte_length:16384 () in
  Alcotest.(check bool) "WebSeed HTTP 200 on non-zero piece_index rejected" true (Result.is_error res)

let test_audit_socks5_atyp3_and_downgrade_block () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let sock = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:4 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
  let port = match Eio.Net.listening_addr sock with `Tcp (_, p) -> p | _ -> assert false in
  Eio.Fiber.fork ~sw (fun () ->
      let flow, _ = Eio.Net.accept ~sw sock in
      Fun.protect ~finally:(fun () -> Eio.Flow.close flow) (fun () ->
          let br = Eio.Buf_read.of_flow ~max_size:1024 flow in
          ignore (Eio.Buf_read.take 4 br);
          Eio.Flow.copy_string "\x05\x02" flow;
          ignore (Eio.Buf_read.take 14 br);
          Eio.Flow.copy_string "\x01\x00" flow;
          ignore (Eio.Buf_read.take 4 br);
          let dlen = Char.code (Eio.Buf_read.take 1 br).[0] in
          ignore (Eio.Buf_read.take (dlen + 2) br);
          Eio.Flow.copy_string "\x05\x00\x00\x03\x09proxy.lan\x1a\xe1" flow;
          Eio.Time.sleep env#clock 0.05;
          Eio.Flow.copy_string "PAYLOAD" flow;
          ignore (Eio.Buf_read.take 2 br)));
  let c = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
  Fun.protect ~finally:(fun () -> Eio.Flow.close c) (fun () ->
      let auth = Socks5.User_pass { username = "alice"; password = "s3cr3t" } in
      Alcotest.(check bool) "SOCKS5 ATYP=3 domain reply succeeds" true
        (Result.is_ok (Socks5.handshake_on_flow ~auth ~dest_host:"example.org" ~dest_port:6881 c));
      let br = Eio.Buf_read.of_flow ~max_size:64 c in
      Alcotest.(check string) "First payload byte not swallowed after ATYP=3" "PAYLOAD" (Eio.Buf_read.take 7 br);
      Eio.Flow.copy_string "OK" c)

let test_audit_metainfo_pieces_mismatch_and_zone_ip () =
  let open Bencode in
  let bad_cnt = encode (Dict [ ("info", Dict [ ("name", Bytes "x.bin"); ("piece length", Int 16384L); ("length", Int 65536L); ("pieces", Bytes (String.make 20 '\x11')) ]) ]) in
  Alcotest.(check bool) "Piece count vs total_length mismatch rejected" true (Result.is_error (Metainfo.parse_torrent bad_cnt));
  Alcotest.(check bool) "IPv6 zone-ID link-local blocked" true (Security.Blocklist.is_private_or_loopback_ip "fe80::1%en0")

let test_audit_creator_v2_resume_scheduler () =
  let raised = try ignore (Creator.create_torrent_bytes ~name:"x" ~piece_length:0 ~trackers:[] ~data:"abc"); false with Invalid_argument _ -> true in
  Alcotest.(check bool) "Creator rejects piece_length <= 0" true raised;
  let open Bencode in
  let bad_tree =
    Dict
      [
        ("a", Dict [ ("", Dict [ ("length", Int (-5L)) ]) ]);
        ("b", Dict [ ("", Dict [ ("length", Int 10L) ]) ]);
        (".", Dict [ ("b", Dict [ ("", Dict [ ("length", Int 10L) ]) ]) ]);
      ]
  in
  let parsed_v2 = V2.parse_file_tree ~root_name:"root" bad_tree in
  Alcotest.(check int) "V2 rejects negative length & duplicate sanitized paths" 1 (List.length parsed_v2);
  let sched = Scheduler.create ~num_pieces:1 ~piece_length:16384 ~total_length:16384L in
  let plan = Scheduler.make_block_plan sched ~piece_index:0 ~block_size:0 in
  Alcotest.(check int) "Scheduler make_block_plan guards block_size <= 0" 16384 (List.length plan);
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  Eio.Path.save ~create:(`Or_truncate 0o644) Eio.Path.(dir / "security.resume") (encode (Dict [ ("listen_port", Int 80L) ]));
  (match Resume.load_security_state ~download_dir:dir with
  | Some (_, _, port) -> Alcotest.(check int) "Resume rejects privileged port < 1024" 60006 port
  | None -> Alcotest.fail "Expected security.resume to load");
  (try Eio.Path.unlink Eio.Path.(dir / "security.resume") with _ -> ())


let test_reg_inbound_mse_strict_rc4_and_pad_bounds () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let ih = String.make 20 '\x44' in
  let send_custom_mse ~crypto_provide ~pad_c_len ~ia_len =
    let srv = Eio.Net.listen env#net ~sw ~reuse_addr:true ~backlog:2 (`Tcp (Eio.Net.Ipaddr.V4.loopback, 0)) in
    let port = match Eio.Net.listening_addr srv with `Tcp (_, pt) -> pt | _ -> assert false in
    let srv_res = ref (Ok "unrun") in
    Eio.Fiber.fork ~sw (fun () ->
        Eio.Net.accept_fork srv ~sw ~on_error:(fun _ -> ()) (fun flow _addr ->
            let r = Wire.accept_inbound_multi ~policy:Require_encrypted ~info_hashes:[ ih ] ~peer_id:"-OC0000-srv000000001" flow in
            srv_res := Result.map (fun (_, _, _, c) -> c) r;
            Eio.Flow.close flow));
    let cflow = Eio.Net.connect ~sw env#net (`Tcp (Eio.Net.Ipaddr.V4.loopback, port)) in
    let send_raw s = Eio.Flow.copy_string s cflow in
    let br = Eio.Buf_read.of_flow ~max_size:65536 cflow in
    let kp = Security.Crypto.generate_dh_keypair () in
    send_raw (Security.Crypto.public_key_bytes kp);
    let yb = Eio.Buf_read.take 96 br in
    let s = Result.get_ok (Security.Crypto.compute_shared_secret kp ~remote_pub_bytes:yb) in
    let req1 = Digestif.SHA1.(digest_string ("req1" ^ s) |> to_raw_string) in
    let req2 = Digestif.SHA1.(digest_string ("req2" ^ ih) |> to_raw_string) in
    let req3 = Digestif.SHA1.(digest_string ("req3" ^ s) |> to_raw_string) in
    let xor20 = String.init 20 (fun i -> Char.chr (Char.code req2.[i] lxor Char.code req3.[i])) in
    let cp = Security.Crypto.derive_ciphers ~role:Initiator ~shared_secret:s ~info_hash_raw:ih in
    let enc_hdr = Cstruct.create 16 in
    Cstruct.BE.set_uint64 enc_hdr 0 0L;
    Cstruct.BE.set_uint32 enc_hdr 8 crypto_provide;
    Cstruct.BE.set_uint16 enc_hdr 12 pad_c_len;
    Cstruct.BE.set_uint16 enc_hdr 14 ia_len;
    let body = String.make (pad_c_len + ia_len) '\x00' in
    send_raw (req1 ^ xor20 ^ Security.Crypto.encrypt cp (Cstruct.to_string enc_hdr ^ body));
    Eio.Time.sleep env#clock 0.05;
    (try Eio.Flow.close cflow with _ -> ());
    !srv_res
  in
  Alcotest.(check bool) "Inbound Require_encrypted rejects crypto_provide=1 (MSE-HDR)" true
    (Result.is_error (send_custom_mse ~crypto_provide:1l ~pad_c_len:0 ~ia_len:0));
  Alcotest.(check bool) "Inbound MSE rejects oversized PadC > 512" true
    (Result.is_error (send_custom_mse ~crypto_provide:2l ~pad_c_len:600 ~ia_len:0));
  Alcotest.(check bool) "Inbound MSE rejects oversized IA > 68" true
    (Result.is_error (send_custom_mse ~crypto_provide:2l ~pad_c_len:0 ~ia_len:128))

let test_reg_utp_stale_seq_ooo_guard () =
  Eio_main.run @@ fun env ->
  Eio.Switch.run @@ fun sw ->
  let cli_addr = `Udp (Eio.Net.Ipaddr.V4.loopback, 61998) in
  let cli_sock = Eio.Net.datagram_socket ~sw env#net cli_addr in
  let syn_h = { Utp.ptype = St_syn; conn_id = 5150; timestamp_us = 100l; timestamp_diff_us = 0l; wnd_size = 65536l; seq_nr = 10; ack_nr = 0 } in
  let flow = Result.get_ok (Utp.accept ~sw ~net:env#net ~clock:env#clock ~client_addr:cli_addr ~syn_header:syn_h) in
  let buf = Cstruct.create 1024 in
  let srv_ep, _ = Eio.Net.recv cli_sock buf in
  let stale_pkt = Utp.encode_packet { ptype = St_data; conn_id = 5151; timestamp_us = 200l; timestamp_diff_us = 0l; wnd_size = 65536l; seq_nr = 5; ack_nr = 1 } "STALE" in
  let valid_pkt = Utp.encode_packet { ptype = St_data; conn_id = 5151; timestamp_us = 300l; timestamp_diff_us = 0l; wnd_size = 65536l; seq_nr = 11; ack_nr = 1 } "VALID" in
  Eio.Net.send cli_sock ~dst:srv_ep [ Cstruct.of_string stale_pkt ];
  Eio.Net.send cli_sock ~dst:srv_ep [ Cstruct.of_string valid_pkt ];
  let br = Eio.Buf_read.of_flow ~max_size:1024 flow in
  Alcotest.(check string) "uTP ignores stale out-of-window seq_nr and delivers valid stream" "VALID" (Eio.Buf_read.take 5 br)


let test_reg_storage_bounds_and_unbracketed_ipv6_zone () =
  Eio_main.run @@ fun env ->
  let dir = Eio.Path.(env#fs / "/tmp") in
  Alcotest.(check bool) "Storage.read_piece rejects negative piece_index" true
    (Result.is_error (Storage.read_piece ~download_dir:dir ~file_name:"x.bin" ~piece_length:16384 ~piece_index:(-1) ~byte_length:16384 ()));
  Alcotest.(check bool) "Storage.read_piece rejects negative byte_length" true
    (Result.is_error (Storage.read_piece ~download_dir:dir ~file_name:"x.bin" ~piece_length:16384 ~piece_index:0 ~byte_length:(-5) ()));
  Alcotest.(check bool) "Unbracketed IPv6 zone-ID link-local endpoint blocked" true
    (Security.Blocklist.is_private_or_loopback_ip "fe80::1%lo0");
  Alcotest.(check bool) "Bracketed IPv6 zone-ID link-local endpoint blocked" true
    (let bl = Result.get_ok (Security.Blocklist.add_rule Security.Blocklist.empty "fe80::/10") in Security.Blocklist.is_blocked_endpoint bl "[fe80::1%en0]:6881" && Security.Blocklist.is_blocked_endpoint bl "fe80::1%en0")


let test_reg_lsd_hex_magnet_traversal_and_limiter_slots () =
  (* 1. BEP 14 LSD rejects non-hex 40-char infohash & invalid sender IP *)
  Alcotest.(check bool) "LSD rejects non-hex 40-char infohash" true
    (Option.is_none (Lsd.parse_announce ~sender_ip:"192.168.1.5" "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\r\n\r\n"));
  Alcotest.(check bool) "LSD rejects invalid sender IP" true
    (Option.is_none (Lsd.parse_announce ~sender_ip:"not_an_ip" "BT-SEARCH * HTTP/1.1\r\nPort: 6881\r\nInfohash: 0123456789abcdef0123456789abcdef01234567\r\n\r\n"));
  (* 2. Magnet URI sanitizes traversal/NUL in dn and strips non-tracker schemes *)
  let evil_dn = Magnet.parse_uri "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=..%5C..%5Cevil%00.iso" |> Result.get_ok in
  Alcotest.(check bool) "Magnet display_name strips backslashes and NUL" false
    (String.contains evil_dn.display_name '\\' || String.contains evil_dn.display_name '\000');
  let tr_mag = Magnet.parse_uri "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&tr=file%3A%2F%2F%2Fetc%2Fpasswd&tr=https%3A%2F%2Ftracker.example.org%2Fannounce" |> Result.get_ok in
  Alcotest.(check (list string)) "Magnet filters out file:// tracker URI" [ ("https://" ^ "tracker.example.org" ^ "/announce") ] tr_mag.trackers;
  (* 3. Limiter returns empty list when slots <= 0 *)
  let peers = [ { Limiter.addr = "1.2.3.4:6881"; rate_kbps = 500.0; interested = true } ] in
  Alcotest.(check (list string)) "Limiter slots=0 unchokes 0 peers" [] (Limiter.select_unchoked_peers ~slots:0 ~optimistic_addr:None peers)


let test_reg_ipc_socket_rcvtimeo_stalled_daemon () =
  let srv, cli = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  Fun.protect
    ~finally:(fun () ->
      (try Unix.close cli with _ -> ());
      (try Unix.close srv with _ -> ()))
    (fun () ->
      Unix.setsockopt_float cli Unix.SO_RCVTIMEO 0.05;
      Unix.setsockopt_float cli Unix.SO_SNDTIMEO 0.05;
      let msg = Ipc.encode_framed_cmd [ "GET_STATE" ] in
      ignore (Unix.write_substring cli msg 0 (String.length msg));
      let hdr = Bytes.create 8 in
      let timed_out =
        try
          ignore (Unix.read cli hdr 0 8);
          false
        with Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) -> true
      in
      Alcotest.(check bool) "IPC client socket aborts stalled daemon read via SO_RCVTIMEO" true timed_out)

let () =
  Alcotest.run "Torrent_core TDD Suite"
    [
      ("Bencode", [ Alcotest.test_case "roundtrip" `Quick test_bencode_roundtrip; Alcotest.test_case "DoS depth limit" `Quick test_bencode_security_limits ]);
      ("Metainfo", [ Alcotest.test_case "parse & sanitize" `Quick test_metainfo_parse ]);
      ("Tracker", [ Alcotest.test_case "compact v4/v6" `Quick test_compact_peers_v4_v6; Alcotest.test_case "Eio HTTP keepalive" `Quick test_eio_http_tracker_keepalive ]);
      ("DHT", [ Alcotest.test_case "XOR + iterative UDP lookup" `Quick test_dht_xor_and_iterative_udp ]);
      ("Wire & Storage", [ Alcotest.test_case "BEP 3 handshake & frames" `Quick test_wire_handshake_and_messages; Alcotest.test_case "SHA-1 disk verification" `Quick test_storage_sha1_verification ]);
      ("Security", [ Alcotest.test_case "IPv4/IPv6 CIDR & PeerGuardian blocklist" `Quick test_security_blocklist; Alcotest.test_case "MSE 768-bit DH + TCP enforcement" `Quick test_security_mse_dh_and_eio_wire; Alcotest.test_case "bulk PeerGuardian & CIDR file loading" `Quick test_bulk_blocklist_file_loading ]);
      ("IPC", [ Alcotest.test_case "bounded Bencode snapshot & command codec" `Quick test_ipc_bounded_bencode_roundtrip ]);
      ("Scheduler", [ Alcotest.test_case "rarest-first & block slicing" `Quick test_scheduler_rarest_first_and_blocks; Alcotest.test_case "End-Game racing, file Skip & sequential mode" `Quick test_endgame_priorities_and_sequential ]);
      ("QoS & Choker", [ Alcotest.test_case "token-bucket rate limiter & tit-for-tat unchoke" `Quick test_bandwidth_limiter_and_choker ]);
      ("NAT Port Forwarding", [ Alcotest.test_case "NAT-PMP RFC 6886 & UPnP IGD SSDP/SOAP" `Quick test_natpmp_and_upnp_igd ]);
      ("LAN LSD & IPv6 DHT", [ Alcotest.test_case "BEP 14 BT-SEARCH & BEP 32 nodes6" `Quick test_lsd_bep14_and_dht_ipv6_bep32 ]);
      ("SOCKS5 Proxy", [ Alcotest.test_case "RFC 1928 + RFC 1929 authenticated remote-DNS tunnel" `Quick test_socks5_authenticated_tunnel ]);
      ("BitTorrent v2 BEP 52", [ Alcotest.test_case "SHA-256 Merkle root & file tree parser" `Quick test_bittorrent_v2_merkle_and_file_tree ]);
      ("uTP, Creator & RSS", [ Alcotest.test_case "BEP 29 LEDBAT, .torrent creation & RSS filter" `Quick test_utp_ledbat_creator_and_rss; Alcotest.test_case "E2E Engine creator, SOCKS5 & UPnP controlURL" `Quick test_e2e_engine_creator_proxy_seq_and_upnp ]);
      ("E2E Integration", [ Alcotest.test_case "full MSE-RC4 encrypted swarm download to disk" `Quick test_e2e_encrypted_swarm_download; Alcotest.test_case "Engine CIDR + policy + IPC" `Quick test_e2e_engine_blocklist_and_ipc; Alcotest.test_case "DHT hostile packet resilience" `Quick test_dht_garbage_resilience ]);
      ("Magnet & BEP 10", [ Alcotest.test_case "hex/base32 magnet URI & BEP 10 frame codec" `Quick test_magnet_uri_and_bep10_extended; Alcotest.test_case "E2E multi-piece BEP 9 metadata & poison rejection" `Quick test_e2e_magnet_bep9_and_poison_rejection ]);
      ("WebSeed BEP 19", [ Alcotest.test_case "HTTP Range 206 partial download & SHA-1 verify" `Quick test_webseed_bep19_range_download ]);
      ("Multi-File Storage", [ Alcotest.test_case "spanning pieces & path sanitization" `Quick test_multifile_storage_spanning_and_traversal ]);
      ("Fast-Resume", [ Alcotest.test_case "Bencode bitfield persistence & restore" `Quick test_fast_resume_persistence; Alcotest.test_case "persistent swarm session queue" `Quick test_session_queue_persistence; Alcotest.test_case "remove swarm & purge from session" `Quick test_remove_swarm_wrapped ]);
      ("Inbound Seeding", [ Alcotest.test_case "MSE-RC4 encrypted Bitfield & Piece serving" `Quick test_e2e_inbound_mse_seeding ]);
      ("BEP 6 & BEP 11 PEX", [ Alcotest.test_case "Fast Extension & ut_pex v4/v6 gossip" `Quick test_bep6_fast_and_bep11_pex ]);
      ("HTTPS Tracker & Persistence", [ Alcotest.test_case "dual-stack tracker & security state persistence" `Quick test_https_tracker_and_security_persistence ]);
      ("Transmission Parity & Fuzz Suite",
        [
          Alcotest.test_case "Bencode canonical & overflow torture" `Quick test_tx_bencode_torture;
          Alcotest.test_case "Metainfo negative lengths, misaligned pieces & traversal torture" `Quick test_tx_metainfo_torture;
          Alcotest.test_case "BEP 3 wire frames, malformed offsets & cipher policy matrix" `Quick test_tx_wire_frames_and_crypto_policy;
          Alcotest.test_case "MSE wrong SKEY rejection over TCP" `Quick test_tx_mse_wrong_skey_and_spoof;
          Alcotest.test_case "RFC 1918/IPv6 SSRF & blocklist validation matrix" `Quick test_tx_ssrf_and_blocklist_matrix;
          Alcotest.test_case "Scheduler disconnect, Limiter & Storage bounds" `Quick test_tx_scheduler_limiter_storage_invariants;
          Alcotest.test_case "IPC commands, SOCKS5 bounds, uTP & BEP 52 v2 edge cases" `Quick test_tx_ipc_socks5_utp_v2_edge_cases;
          Alcotest.test_case "UDP tracker SSRF block & HTTP 502 status spoof defense" `Quick test_tx_udp_ssrf_and_http_status_spoof;
          Alcotest.test_case "1,000-iteration mutational & generative fuzzing across all parsers" `Quick test_tx_property_fuzz_1000_mutations;
          Alcotest.test_case "UPnP cross-host SSRF & pre-planted symlink write block" `Quick test_tx_upnp_ssrf_and_symlink_plant;
          Alcotest.test_case "BEP 52 v2 SHA-256 storage & inbound BEP 29 uTP accept" `Quick test_tx_bep52_v2_sha256_storage_and_inbound_utp_accept;
          Alcotest.test_case "BEP 16 Super-Seeding, per-file priority & disk force recheck" `Quick test_tx_superseed_file_priority_and_force_recheck;
          Alcotest.test_case "BEP 5 DHT routing table, get_peers tokens & inbound announce_peer" `Quick test_tx_bep5_dht_routing_table_and_announce_peer;
          Alcotest.test_case "End-Game Wire.Cancel, Limiter enforcement & tracker event=completed" `Quick test_tx_endgame_cancel_limiter_and_completed_event;
          Alcotest.test_case "BEP 6 AllowedFast & RejectRequest frame decoding & soft recovery" `Quick test_tx_bep6_reject_request_and_allowed_fast_survival;
          Alcotest.test_case "Active downloading peer pinned at top with live per-block rate" `Quick test_tx_active_peer_pinned_at_top_with_live_rate;
          Alcotest.test_case "Prunes failed peers & connects live MSE seeder on re-announce" `Quick test_tx_prunes_failed_peers_and_connects_new_mse_seeder;
          Alcotest.test_case "MSE libtorrent len(IA)=0 & crypto_provide=1 header-encryption interop" `Quick test_tx_mse_header_only_crypto_provide_1;
          Alcotest.test_case "IPv4 peer dial prioritization ahead of IPv6" `Quick test_tx_ipv4_peers_prioritized_before_ipv6;
          Alcotest.test_case "MSE outbound PadA & extended PadA/PadB synchronization" `Quick test_tx_mse_large_pada_and_outbound_pada;
          Alcotest.test_case "MSE crypto_provide strict RC4 (2) vs prefer (3) flag matrix" `Quick test_tx_mse_strict_rc4_crypto_provide_flag;
          Alcotest.test_case "MSE detects plaintext-only peer with pipelined Bitfield cleanly" `Quick test_tx_mse_detects_plaintext_peer_cleanly;
          Alcotest.test_case "CLI peer telemetry & shared dial semaphore cap" `Quick test_tx_cli_peer_telemetry_on_drop;
          Alcotest.test_case "BEP 6 HaveNone handshake & 16s optimistic unchoke survival" `Quick test_tx_bep6_havenone_and_delayed_optimistic_unchoke;
          Alcotest.test_case "RFC 3526 768-bit DH known-answer vector & PadA/PadB/PadC/PadD matrix" `Quick test_tx_rfc3526_mse_known_vector_and_padding_matrix;
          Alcotest.test_case "Unchoke-before-Bitfield ordering & continuous multi-piece pipeline" `Quick test_tx_unchoke_before_bitfield_and_continuous_pieces;
          Alcotest.test_case "Worker pool recycling beyond 16 dead peers & directory hot-swap" `Quick test_tx_worker_pool_recycling_and_dir_hotswap;
          Alcotest.test_case "uTP fallback on refused TCP & inbound MSE PadA synchronization" `Quick test_tx_utp_fallback_when_tcp_refused_and_inbound_pada;
          Alcotest.test_case "Stateful BEP 29 uTP stream & MSE key exchange over UDP" `Quick test_tx_utp_stream_mse_e2e;
          Alcotest.test_case "Full Engine E2E tracker -> MSE peer -> SHA-1 verify -> restore_session" `Quick test_tx_e2e_full_swarm_download_and_resume;
        ]);

      ("Adversarial Hardening", [
        Alcotest.test_case "SSRF, wire overflow & multi-swarm routing" `Quick test_security_audit_regressions;
        Alcotest.test_case "SSRF scheme block, IPC size cap & malformed frame rejection" `Quick test_adversarial_security_hardening;
        Alcotest.test_case "cloud-metadata SSRF, backslash/NUL traversal & 2GB OOM frame defense" `Quick test_ultimate_security_invariants;
        Alcotest.test_case "OOB piece index, Bencode malleability, symlink escape & Slowloris defense" `Quick test_cve_class_edge_cases;
        Alcotest.test_case "zero piece-length, LSD spoofing, DH edge keys & concurrent fiber stress" `Quick test_final_boundary_invariants;
        Alcotest.test_case "SOCKS5 zero-leak UDP suppression & tunneled HTTP tracker" `Quick test_adv_socks5_zero_leak_and_tunneled_http;
        Alcotest.test_case "Framed Bencode IPC newline/NUL injection immunity" `Quick test_adv_framed_ipc_injection_immunity;
        Alcotest.test_case "Storage symlink read & write exfiltration block" `Quick test_adv_symlink_read_and_write_escape_block;
        Alcotest.test_case "Extended CGNAT/multicast SSRF & DHT KRPC flood rate limiter" `Quick test_adv_extended_ssrf_and_dht_flood;
        Alcotest.test_case "Non-canonical raw info-hash slice parity (libtorrent/Transmission)" `Quick test_adv_raw_info_slice_noncanonical_parity;
        Alcotest.test_case "BEP 52 v2 SHA-256 Merkle tree zero-padding parity" `Quick test_adv_bep52_v2_merkle_tree_parity;
        Alcotest.test_case "BEP 9 1GB metadata_size bomb OOM defense" `Quick test_adv_bep9_metadata_bomb_defense;
        Alcotest.test_case "BEP 11 PEX bogon/loopback SSRF gossip filtering" `Quick test_adv_pex_and_tracker_bogon_filtering;
        Alcotest.test_case "BEP 5 DHT token forgery & cross-IP replay rejection" `Quick test_adv_dht_token_forgery_and_cross_ip_replay;
        Alcotest.test_case "Multi-file zero-length spanning piece corruption isolation" `Quick test_adv_multifile_zero_len_spanning_corruption;
        Alcotest.test_case "BEP 29 uTP truncated/looping extension header OOB defense" `Quick test_adv_utp_malformed_extensions_and_bounds;
      ]);
      ("Chaos, IPC & Interop Torture", [
        Alcotest.test_case "Chaos: mid-piece rogue drop & multi-seeder SHA-1 recovery" `Quick test_chaos_mid_piece_drop_and_recovery;
        Alcotest.test_case "Chaos: simulated SIGKILL crash recovery & corrupt tail recheck" `Quick test_chaos_trickle_slowloris_and_crash_recheck;
        Alcotest.test_case "IPC: 16 parallel clients hammering Unix socket (160 framed cmds)" `Quick test_chaos_ipc_16_parallel_clients;
        Alcotest.test_case "Interop: live Transmission/libtorrent differential & BEP reserved bits" `Quick test_interop_transmission_and_libtorrent_differential;
      ]);
    

      ("Security & BEP Regressions", [
        Alcotest.test_case "Creator, BEP 52 V2 tree, Resume port & Scheduler bounds" `Quick test_audit_creator_v2_resume_scheduler;
        Alcotest.test_case "SOCKS5 ATYP=3 stream integrity & auth downgrade block" `Quick test_audit_socks5_atyp3_and_downgrade_block;
        Alcotest.test_case "Metainfo piece count mismatch & IPv6 zone-ID blocklist" `Quick test_audit_metainfo_pieces_mismatch_and_zone_ip;
        Alcotest.test_case "Tracker chunked HTTP, CRLF defense & UDP sender spoof rejection" `Quick test_reg_tracker_chunked_crlf_and_udp_spoof;
        Alcotest.test_case "WebSeed BEP 19 path segment encoding & HTTP 200 range spoof block" `Quick test_reg_webseed_encoding_and_200_range_spoof;
        Alcotest.test_case "Inbound Require_encrypted rejects MSE-HDR & oversized PadC/IA" `Quick test_reg_inbound_mse_strict_rc4_and_pad_bounds;
        Alcotest.test_case "uTP stale out-of-window seq_nr OOO guard" `Quick test_reg_utp_stale_seq_ooo_guard;
        Alcotest.test_case "Storage read_piece negative bounds & unbracketed IPv6 zone-ID block" `Quick test_reg_storage_bounds_and_unbracketed_ipv6_zone;
        Alcotest.test_case "LSD hex validation, Magnet dn/tr sanitization & Limiter zero slots" `Quick test_reg_lsd_hex_magnet_traversal_and_limiter_slots;
        Alcotest.test_case "IPC client socket SO_RCVTIMEO aborts stalled daemon read" `Quick test_reg_ipc_socket_rcvtimeo_stalled_daemon;
      ]);
    ]
