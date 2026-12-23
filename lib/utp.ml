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
  Cstruct.set_uint8 cs 1 0; (* extension = 0 *)
  Cstruct.BE.set_uint16 cs 2 h.conn_id;
  Cstruct.BE.set_uint32 cs 4 h.timestamp_us;
  Cstruct.BE.set_uint32 cs 8 h.timestamp_diff_us;
  Cstruct.BE.set_uint32 cs 12 h.wnd_size;
  Cstruct.BE.set_uint16 cs 16 h.seq_nr;
  Cstruct.BE.set_uint16 cs 18 h.ack_nr;
  Cstruct.blit_from_string payload 0 cs 20 (String.length payload);
  Cstruct.to_string cs

let decode_packet raw =
  if String.length raw < 20 then Error "uTP packet shorter than 20 bytes"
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
          Ok (h, String.sub raw 20 (String.length raw - 20))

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
  let target_us = 100_000.0 in (* BEP 29 LEDBAT 100ms target *)
  let off_target = (target_us -. queueing_delay) /. target_us in
  let max_gain = 3000.0 *. float_of_int bytes_acked /. float_of_int (max 1500 st.cwnd_bytes) in
  let delta = int_of_float (off_target *. max_gain) in
  st.cwnd_bytes <- max 3000 (min st.max_cwnd_bytes (st.cwnd_bytes + delta));
  st.cwnd_bytes
