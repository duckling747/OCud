type packet_type =
  | St_data
  | St_fin
  | St_state
  | St_reset
  | St_syn

type header = {
  ptype : packet_type;
  conn_id : int;
  timestamp_us : int32;
  timestamp_diff_us : int32;
  wnd_size : int32;
  seq_nr : int;
  ack_nr : int;
}

let int_of_ptype = function
  | St_data -> 0
  | St_fin -> 1
  | St_state -> 2
  | St_reset -> 3
  | St_syn -> 4

let ptype_of_int = function
  | 0 -> Ok St_data
  | 1 -> Ok St_fin
  | 2 -> Ok St_state
  | 3 -> Ok St_reset
  | 4 -> Ok St_syn
  | n -> Error (Printf.sprintf "Unknown uTP packet type: %d" n)

let encode_packet h payload =
  let cs = Cstruct.create (20 + String.length payload) in
  let tv = ((int_of_ptype h.ptype land 0x0f) lsl 4) lor 1 in
  Cstruct.set_uint8 cs 0 tv;
  Cstruct.set_uint8 cs 1 0;
  Cstruct.BE.set_uint16 cs 2 h.conn_id;
  Cstruct.BE.set_uint32 cs 4 h.timestamp_us;
  Cstruct.BE.set_uint32 cs 8 h.timestamp_diff_us;
  Cstruct.BE.set_uint32 cs 12 h.wnd_size;
  Cstruct.BE.set_uint16 cs 16 h.seq_nr;
  Cstruct.BE.set_uint16 cs 18 h.ack_nr;
  Cstruct.blit_from_string payload 0 cs 20 (String.length payload);
  Cstruct.to_string cs

let decode_packet raw =
  let total_len = String.length raw in
  if total_len < 20 then Error "uTP packet shorter than 20 bytes"
  else
    let cs = Cstruct.of_string raw in
    let tv = Cstruct.get_uint8 cs 0 in
    let ver = tv land 0x0f in
    let tcode = (tv lsr 4) land 0x0f in
    if ver <> 1 then Error (Printf.sprintf "Unsupported uTP version: %d" ver)
    else
      match ptype_of_int tcode with
      | Error e -> Error e
      | Ok ptype ->
          let rec skip_exts next_ext off =
            if next_ext = 0 then Ok off
            else if off + 2 > total_len then Error "Truncated uTP extension header"
            else
              let following_ext = Char.code raw.[off] in
              let ext_len = Char.code raw.[off + 1] in
              let next_off = off + 2 + ext_len in
              if next_off > total_len then Error "uTP extension length exceeds packet"
              else skip_exts following_ext next_off
          in
          let first_ext = Cstruct.get_uint8 cs 1 in
          (match skip_exts first_ext 20 with
          | Error e -> Error e
          | Ok payload_off ->
              let h =
                {
                  ptype;
                  conn_id = Cstruct.BE.get_uint16 cs 2;
                  timestamp_us = Cstruct.BE.get_uint32 cs 4;
                  timestamp_diff_us = Cstruct.BE.get_uint32 cs 8;
                  wnd_size = Cstruct.BE.get_uint32 cs 12;
                  seq_nr = Cstruct.BE.get_uint16 cs 16;
                  ack_nr = Cstruct.BE.get_uint16 cs 18;
                }
              in
              Ok (h, String.sub raw payload_off (total_len - payload_off)))

type ledbat_state = {
  mutable cwnd_bytes : int;
  mutable base_delay_us : int32;
  max_cwnd_bytes : int;
}

let create_ledbat ?(initial_cwnd = 32768) ?(max_cwnd = 4 * 1024 * 1024) () =
  { cwnd_bytes = initial_cwnd; base_delay_us = Int32.max_int; max_cwnd_bytes = max_cwnd }

let on_ack_delay st ~rtt_delay_us ~bytes_acked =
  if rtt_delay_us < st.base_delay_us then st.base_delay_us <- rtt_delay_us;
  let queueing_delay = Int32.to_float (Int32.sub rtt_delay_us st.base_delay_us) in
  let target_us = 100_000.0 in
  let off_target = (target_us -. queueing_delay) /. target_us in
  let max_gain = 3000.0 *. float_of_int bytes_acked /. float_of_int (max 1500 st.cwnd_bytes) in
  let delta = int_of_float (off_target *. max_gain) in
  st.cwnd_bytes <- max 3000 (min st.max_cwnd_bytes (st.cwnd_bytes + delta));
  st.cwnd_bytes

let now_us () =
  Int64.to_int32 (Int64.of_float (mod_float (Unix.gettimeofday () *. 1_000_000.0) 4_294_967_296.0))

let seq_inc s = (s + 1) land 0xffff

type conn_state = {
  sock : [ `Generic ] Eio.Net.datagram_socket_ty Eio.Resource.t;
  dst : Eio.Net.Sockaddr.datagram;
  clock : float Eio.Time.clock_ty Eio.Resource.t;
  conn_id_recv : int;
  conn_id_send : int;
  mutable seq_nr : int;
  mutable ack_nr : int;
  mutable last_ts_diff : int32;
  mutable closed : bool;
  rx_buf : Buffer.t;
  ooo : (int, string) Hashtbl.t;
  ledbat : ledbat_state;
}

let send_utp st ptype ~conn_id ~seq_nr ~ack_nr payload =
  let h =
    {
      ptype;
      conn_id;
      timestamp_us = now_us ();
      timestamp_diff_us = st.last_ts_diff;
      wnd_size = Int32.of_int st.ledbat.cwnd_bytes;
      seq_nr;
      ack_nr;
    }
  in
  let raw = encode_packet h payload in
  Eio.Net.send st.sock ~dst:st.dst [ Cstruct.of_string raw ]

let drain_ooo st =
  let rec loop () =
    let next_seq = seq_inc st.ack_nr in
    match Hashtbl.find_opt st.ooo next_seq with
    | None -> ()
    | Some data ->
        Hashtbl.remove st.ooo next_seq;
        st.ack_nr <- next_seq;
        Buffer.add_string st.rx_buf data;
        loop ()
  in
  loop ()

let same_udp_endpoint a b =
  match (a, b) with
  | `Udp (ip1, p1), `Udp (ip2, p2) ->
      p1 = p2 && String.equal (Fmt.str "%a" Eio.Net.Ipaddr.pp ip1) (Fmt.str "%a" Eio.Net.Ipaddr.pp ip2)
  | _ -> false

let pump_once st ~timeout =
  let buf = Cstruct.create 4096 in
  let sender, len = Eio.Time.with_timeout_exn st.clock timeout (fun () -> Eio.Net.recv st.sock buf) in
  if not (same_udp_endpoint sender st.dst) then None
  else
  let raw = Cstruct.to_string ~off:0 ~len buf in
  match decode_packet raw with
  | Error _ -> None
  | Ok (h, payload) ->
      if h.conn_id <> st.conn_id_recv then None
      else begin
        let diff = Int32.abs (Int32.sub (now_us ()) h.timestamp_us) in
        st.last_ts_diff <- diff;
        (match h.ptype with
        | St_reset -> st.closed <- true
        | St_fin ->
            st.ack_nr <- h.seq_nr;
            send_utp st St_state ~conn_id:st.conn_id_send ~seq_nr:st.seq_nr ~ack_nr:st.ack_nr "";
            st.closed <- true
        | St_data ->
            if String.length payload > 0 && Buffer.length st.rx_buf + String.length payload <= 2 * 1024 * 1024 then begin
              let expected = seq_inc st.ack_nr in
              let dist = (h.seq_nr - st.ack_nr) land 0xffff in
              if h.seq_nr = expected then begin
                st.ack_nr <- h.seq_nr;
                Buffer.add_string st.rx_buf payload;
                drain_ooo st
              end else if dist > 1 && dist <= 128 && Hashtbl.length st.ooo < 128 then
                Hashtbl.replace st.ooo h.seq_nr payload
            end;
            send_utp st St_state ~conn_id:st.conn_id_send ~seq_nr:st.seq_nr ~ack_nr:st.ack_nr ""

        | St_state | St_syn -> ());
        Some h
      end

module Flow_impl = struct
  type t = conn_state

  let single_read st dst =
    let rec wait_data () =
      if Buffer.length st.rx_buf > 0 then begin
        let avail = Buffer.length st.rx_buf in
        let n = min avail (Cstruct.length dst) in
        let chunk = Buffer.sub st.rx_buf 0 n in
        let rest = Buffer.sub st.rx_buf n (avail - n) in
        Buffer.clear st.rx_buf;
        Buffer.add_string st.rx_buf rest;
        Cstruct.blit_from_string chunk 0 dst 0 n;
        n
      end else if st.closed then
        raise End_of_file
      else begin
        (try ignore (pump_once st ~timeout:5.0)
         with
         | Eio.Cancel.Cancelled _ as exn -> raise exn
         | _ ->
             st.closed <- true;
             raise End_of_file);
        wait_data ()
      end
    in
    wait_data ()

  let read_methods = []

  let single_write st bufs =
    if st.closed then raise End_of_file;
    let total_src = Cstruct.copyv bufs in
    let total_len = String.length total_src in
    let mtu = 1380 in
    let rec send_chunks off =
      if off < total_len then begin
        let clen = min mtu (total_len - off) in
        let chunk = String.sub total_src off clen in
        let pkt_seq = st.seq_nr in
        st.seq_nr <- seq_inc st.seq_nr;
        let rec transmit tries =
          if tries > 4 then (
            st.closed <- true;
            raise End_of_file);
          send_utp st St_data ~conn_id:st.conn_id_send ~seq_nr:pkt_seq ~ack_nr:st.ack_nr chunk;
          let rec wait_ack () =
            match pump_once st ~timeout:0.6 with
            | Some h when h.ack_nr = pkt_seq ->
                ignore (on_ack_delay st.ledbat ~rtt_delay_us:st.last_ts_diff ~bytes_acked:clen)
            | Some _ when st.closed -> raise End_of_file
            | Some _ -> wait_ack ()
            | None -> wait_ack ()
          in
          try wait_ack ()
          with
          | Eio.Cancel.Cancelled _ as exn -> raise exn
          | Eio.Time.Timeout -> transmit (tries + 1)
        in
        transmit 1;
        send_chunks (off + clen)
      end
    in
    send_chunks 0;
    total_len

  let copy st ~src =
    let buf = Cstruct.create 4096 in
    try
      while true do
        let n = Eio.Flow.single_read src buf in
        ignore (single_write st [ Cstruct.sub buf 0 n ])
      done
    with End_of_file -> ()

  let shutdown st _cmd =
    if not st.closed then begin
      (try send_utp st St_fin ~conn_id:st.conn_id_send ~seq_nr:st.seq_nr ~ack_nr:st.ack_nr "" with _ -> ());
      st.closed <- true
    end
end

let flow_ops = Eio.Flow.Pi.two_way (module Flow_impl)

let connect ~sw ~net ~clock ~host ~port =
  try
    let addrs =
      match Ipaddr.of_string host with
      | Ok (Ipaddr.V4 v4) -> [ `Udp (Eio.Net.Ipaddr.of_raw (Ipaddr.V4.to_octets v4), port) ]
      | Ok (Ipaddr.V6 v6) -> [ `Udp (Eio.Net.Ipaddr.of_raw (Ipaddr.V6.to_octets v6), port) ]
      | Error _ -> Eio.Time.with_timeout_exn clock 2.0 (fun () -> Eio.Net.getaddrinfo_datagram ~service:(string_of_int port) net host)
    in
    match List.find_opt (function `Udp _ -> true | _ -> false) addrs with
    | Some (`Udp (ip, _) as dst) ->
        let bind_addr =
          Eio.Net.Ipaddr.fold
            ~v4:(fun _ -> `Udp (Eio.Net.Ipaddr.V4.any, 0))
            ~v6:(fun _ -> `Udp (Eio.Net.Ipaddr.V6.any, 0))
            ip
        in
        let sock = (Eio.Net.datagram_socket ~sw net bind_addr :> [ `Generic ] Eio.Net.datagram_socket_ty Eio.Resource.t) in
        let clock_gen = (clock :> float Eio.Time.clock_ty Eio.Resource.t) in
        let r2 = Mirage_crypto_rng.generate 2 in
        let conn_id_recv = ((Char.code r2.[0] lsl 8) lor Char.code r2.[1]) mod 65534 in
        let conn_id_send = seq_inc conn_id_recv in
        let st =
          {
            sock;
            dst;
            clock = clock_gen;
            conn_id_recv;
            conn_id_send;
            seq_nr = 2;
            ack_nr = 0;
            last_ts_diff = 0l;
            closed = false;
            rx_buf = Buffer.create 16384;
            ooo = Hashtbl.create 32;
            ledbat = create_ledbat ();
          }
        in
        let rec syn_handshake tries =
          if tries > 2 then Error "uTP SYN timeout"
          else begin
            send_utp st St_syn ~conn_id:conn_id_recv ~seq_nr:1 ~ack_nr:0 "";
            try
              match pump_once st ~timeout:0.45 with
              | Some h when h.ptype = St_state && h.ack_nr = 1 ->
                  st.ack_nr <- h.seq_nr;
                  Ok (Eio.Resource.T (st, flow_ops))
              | _ when st.closed -> Error "uTP connection reset"
              | _ -> syn_handshake (tries + 1)
            with
            | Eio.Cancel.Cancelled _ as exn -> raise exn
            | Eio.Time.Timeout -> syn_handshake (tries + 1)
          end
        in
        syn_handshake 1
    | _ -> Error ("No UDP address for " ^ host)
  with
  | Eio.Cancel.Cancelled _ as exn -> raise exn
  | exn -> Error ("uTP connect err: " ^ Printexc.to_string exn)

let accept ~sw ~net ~clock ~client_addr ~syn_header =
  try
    let family =
      match client_addr with
      | `Udp (ip, _) -> Eio.Net.Ipaddr.fold ~v4:(fun _ -> `UdpV4) ~v6:(fun _ -> `UdpV6) ip
      | `Unix _ -> `UdpV4
    in
    let sock = (Eio.Net.datagram_socket ~sw net family :> [ `Generic ] Eio.Net.datagram_socket_ty Eio.Resource.t) in
    let conn_id_send = syn_header.conn_id in
    let conn_id_recv = (syn_header.conn_id + 1) land 0xffff in
    let st =
      {
        sock;
        dst = client_addr;
        clock = (clock :> float Eio.Time.clock_ty Eio.Resource.t);
        conn_id_recv;
        conn_id_send;
        seq_nr = 1;
        ack_nr = syn_header.seq_nr;
        last_ts_diff = 0l;
        closed = false;
        rx_buf = Buffer.create 65536;
        ooo = Hashtbl.create 16;
        ledbat = create_ledbat ();
      }
    in
    let ack_hdr =
      {
        ptype = St_state;
        conn_id = st.conn_id_send;
        timestamp_us = now_us ();
        timestamp_diff_us = 0l;
        wnd_size = 65536l;
        seq_nr = st.seq_nr;
        ack_nr = st.ack_nr;
      }
    in
    Eio.Net.send sock ~dst:client_addr [ Cstruct.of_string (encode_packet ack_hdr "") ];
    Ok (Eio.Resource.T (st, flow_ops))
  with exn -> Error ("uTP inbound accept error: " ^ Printexc.to_string exn)
