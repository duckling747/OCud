open Raylib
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
    if p <> "" && p <> "/" && p <> "." then begin
      match (try Some (Unix.lstat p) with Unix.Unix_error _ -> None) with
      | Some { Unix.st_kind = Unix.S_LNK; _ } -> failwith ("Refusing symlinked socket dir: " ^ p)
      | Some { Unix.st_kind = Unix.S_DIR; _ } -> ()
      | Some _ -> failwith ("Socket path component is not a directory: " ^ p)
      | None ->
          mkdir_p (Filename.dirname p);
          (try Unix.mkdir p 0o700 with Unix.Unix_error (Unix.EEXIST, _, _) -> ());
          (try Unix.chmod p 0o700 with _ -> ())
    end
  in
  mkdir_p base;
  (try Unix.chmod base 0o700 with _ -> ());
  Filename.concat base "torrentd.sock"

let socket_path = default_socket_path ()

(* Official OCaml Brand Palette: Deep Espresso Slate, OCaml Orange (#EC6813), Warm Camel & Sand *)
let bg_dark = Color.create 18 15 13 255
let panel_bg = Color.create 27 22 19 255
let sel_bg = Color.create 58 34 17 255
let border_col = Color.create 78 50 32 255
let ocaml_orange = Color.create 236 104 19 255
let camel_gold = Color.create 245 158 66 255
let sand_amber = Color.create 255 204 128 255
let dim_slate = Color.create 48 40 35 255
let text_bright = Color.create 246 240 232 255
let text_muted = Color.create 168 148 130 255

let connect_daemon () =
  let fd = Unix.socket Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  Unix.setsockopt_float fd Unix.SO_RCVTIMEO 2.0;
  Unix.setsockopt_float fd Unix.SO_SNDTIMEO 2.0;
  Unix.connect fd (Unix.ADDR_UNIX socket_path);
  fd

let send_and_recv fd cmd : hud_snapshot =
  let msg =
    match String.split_on_char ' ' (String.trim cmd) with

    | ("LOAD" | "MAGNET" | "DIR") as op :: rest -> Ipc.encode_framed_cmd [ op; String.concat " " rest ]
    | parts -> Ipc.encode_framed_cmd parts
  in
  ignore (Unix.write_substring fd msg 0 (String.length msg));
  let hdr = Bytes.create 8 in
  let rec read_exact buf off len =
    if len > 0 then begin
      let n = Unix.read fd buf off len in
      if n = 0 then raise End_of_file;
      read_exact buf (off + n) (len - n)
    end
  in
  read_exact hdr 0 8;
  let payload_len =
    match int_of_string_opt (String.trim (Bytes.to_string hdr)) with
    | Some n when n > 0 && n <= 1_048_576 -> n
    | _ -> failwith "IPC invalid or oversized frame header"
  in
  let payload = Bytes.create payload_len in
  read_exact payload 0 payload_len;
  match Ipc.decode_snapshot (Bytes.to_string payload) with
  | Ok snap -> snap
  | Error e -> failwith ("IPC decode failure: " ^ e)

let draw_panel x y w h title =
  draw_rectangle x y w h panel_bg;
  draw_rectangle_lines x y w h border_col;
  draw_rectangle x y w 20 border_col;
  draw_text title (x + 8) (y + 4) 12 camel_gold

let draw_scrollbar x y h ~total ~visible ~offset =
  if total > visible && visible > 0 then begin
    let track_h = max 12 (h - 24) in
    let track_y = y + 22 in
    draw_rectangle (x - 6) track_y 4 track_h dim_slate;
    let thumb_h = max 14 (track_h * visible / total) in
    let max_off = max 1 (total - visible) in
    let thumb_y = track_y + ((track_h - thumb_h) * min offset max_off / max_off) in
    draw_rectangle (x - 6) thumb_y 4 thumb_h ocaml_orange
  end

let point_in_rect mx my x y w h =
  mx >= x && mx <= x + w && my >= y && my <= y + h

let drop n xs =
  let rec loop i = function
    | [] -> []
    | _ :: tl when i > 0 -> loop (i - 1) tl
    | l -> l
  in
  loop (max 0 n) xs

let truncate n s =
  if n <= 3 then ""
  else if String.length s <= n then s
  else String.sub s 0 (n - 3) ^ "..."

let wrap_lines max_chars lines =
  let max_c = max 20 max_chars in
  List.concat_map
    (fun s ->
      let len = String.length s in
      if len <= max_c then [ s ]
      else
        let rec split off acc =
          if off >= len then List.rev acc
          else
            let take = min max_c (len - off) in
            let chunk = String.sub s off take in
            let prefix = if off = 0 then chunk else "  " ^ chunk in
            split (off + take) (prefix :: acc)
        in
        split 0 [])
    lines

let copy_to_clipboard text =
  try
    set_clipboard_text text
  with _ -> (
    try
      let oc = Unix.open_process_args_out "/usr/bin/pbcopy" [| "/usr/bin/pbcopy" |] in
      output_string oc text;
      ignore (Unix.close_process_out oc)
    with _ -> ())

let paste_from_clipboard () =
  let raw =
    match (try get_clipboard_text () with _ -> None) with
    | Some s when s <> "" -> s
    | _ -> (
      try
        let ic = Unix.open_process_args_in "/usr/bin/pbpaste" [| "/usr/bin/pbpaste" |] in
        Fun.protect ~finally:(fun () -> ignore (Unix.close_process_in ic)) (fun () -> In_channel.input_all ic)
      with _ -> "")
  in
  let clean =
    String.to_seq raw
    |> Seq.filter (fun c -> let code = Char.code c in code >= 32 && code <= 126)
    |> String.of_seq
    |> String.trim
  in
  if String.length clean > 4096 then String.sub clean 0 4096 else clean

let () =
  let fd =
    try connect_daemon ()
    with Unix.Unix_error _ ->
      Printf.eprintf "Error: Could not connect to %s. Start `dune exec torrentd` first!\n%!" socket_path;
      exit 1
  in
  set_config_flags ConfigFlags.window_resizable;
  init_window 1280 780 "OCUD // OCAML SWARM HUD";
  set_window_min_size 900 580;
  set_target_fps 60;
  set_exit_key Key.Null;

  let console_open = ref false in
  let console_buf = ref "" in
  let copied_flash = ref 0 in
  let ipc_mu = Mutex.create () in
  let cmd_queue : string Queue.t = Queue.create () in
  let running = ref true in
  let empty_snap : hud_snapshot =
    {
      encryption_policy = Security.Require_encrypted;
      listen_port = 60006;
      torrents = [];
      selected_id = None;
      selected_pieces = [||];
      down_rate_kbps = 0.0;
      up_rate_kbps = 0.0;
      peers = [];
      logs = [ "[ui] Connecting to torrentd..." ];
    }
  in
  let last_snap = ref empty_snap in
  let enqueue_cmd c =
    Mutex.lock ipc_mu;
    Queue.add c cmd_queue;
    Mutex.unlock ipc_mu
  in
  let _ipc_thread =
    Thread.create
      (fun () ->
        while !running do
          Mutex.lock ipc_mu;
          let cmds =
            let acc = ref [] in
            while not (Queue.is_empty cmd_queue) do
              acc := Queue.take cmd_queue :: !acc
            done;
            List.rev !acc
          in
          Mutex.unlock ipc_mu;
          let to_send = if cmds = [] then [ "GET_STATE" ] else cmds in
          List.iter
            (fun cmd ->
              try
                let fresh = send_and_recv fd cmd in
                Mutex.lock ipc_mu;
                last_snap := fresh;
                Mutex.unlock ipc_mu
              with _ -> ())
            to_send;
          if cmds = [] && !running then Unix.sleepf 0.1
        done)
      ()
  in
  let swarm_scroll = ref 0 in
  let matrix_scroll = ref 0 in
  let peer_scroll = ref 0 in
  let log_scroll = ref 0 in

  while not (window_should_close ()) do
    if !copied_flash > 0 then decr copied_flash;

    if not !console_open then begin
      if is_key_pressed Key.C then begin
        console_open := true;
        ignore (get_char_pressed ())
      end else if is_key_pressed Key.Space then
        enqueue_cmd "PAUSE"
      else if is_key_pressed Key.X || is_key_pressed Key.Delete || is_key_pressed Key.Backspace then
        enqueue_cmd "REMOVE"
      else if is_key_pressed Key.Down then
        enqueue_cmd "NEXT"
      else if is_key_pressed Key.Up then
        enqueue_cmd "PREV"
      else if is_key_pressed Key.E then
        enqueue_cmd "ENC_CYCLE"
    end else begin
      if is_key_pressed Key.Escape then console_open := false;
      let mod_down =
        is_key_down Key.Left_super || is_key_down Key.Right_super
        || is_key_down Key.Left_control || is_key_down Key.Right_control
      in
      if mod_down && is_key_pressed Key.V then begin
        let clip = paste_from_clipboard () in
        let next = !console_buf ^ clip in
        console_buf := (if String.length next > 4096 then String.sub next 0 4096 else next)
      end;
      let ch = get_char_pressed () |> Uchar.to_int in
      if (not mod_down) && ch >= 32 && ch <= 126 && String.length !console_buf < 4096 then
        console_buf := !console_buf ^ String.make 1 (Char.chr ch);
      if (is_key_pressed Key.Backspace || is_key_pressed_repeat Key.Backspace) && String.length !console_buf > 0 then
        console_buf := String.sub !console_buf 0 (String.length !console_buf - 1);
      if is_key_pressed Key.Enter && String.length !console_buf > 0 then begin
        let raw = String.trim !console_buf in
        (match String.split_on_char ' ' raw with
        | [ "pause" ] -> enqueue_cmd "PAUSE"

        | [ "remove" ] | [ "rm" ] -> enqueue_cmd "REMOVE"
        | [ "port"; p ] -> enqueue_cmd ("PORT " ^ p)
        | [ "ban"; ip ] -> enqueue_cmd ("BAN " ^ ip)
        | [ "blocklist"; "clear" ] -> enqueue_cmd "BLOCKLIST CLEAR"
        | [ "blocklist"; "replace"; path ] -> enqueue_cmd ("BLOCKLIST REPLACE " ^ path)
        | [ "blocklist"; path ] -> enqueue_cmd ("BLOCKLIST " ^ path)
        | [ "seq"; "on" ] -> enqueue_cmd "SEQ ON"
        | [ "seq"; "off" ] -> enqueue_cmd "SEQ OFF"
        | [ "superseed"; "on" ] -> enqueue_cmd "SUPERSEED ON"
        | [ "superseed"; "off" ] -> enqueue_cmd "SUPERSEED OFF"
        | [ "recheck" ] -> enqueue_cmd "RECHECK"
        | [ "file"; idx; pr ] -> enqueue_cmd (Printf.sprintf "FILE_PRIO %s %s" idx pr)
        | [ "proxy"; "off" ] -> enqueue_cmd "PROXY OFF"
        | [ "proxy"; h; p ] -> enqueue_cmd (Printf.sprintf "PROXY %s %s" h p)
        | [ "proxy"; h; p; u; pw ] -> enqueue_cmd (Printf.sprintf "PROXY %s %s %s %s" h p u pw)
        | [ "create"; src; out; trk ] -> enqueue_cmd (Printf.sprintf "CREATE %s %s %s" src out trk)
        | [ "rss"; url; pat ] -> enqueue_cmd (Printf.sprintf "RSS %s %s" url pat)
        | [ "limit"; d; u ] -> enqueue_cmd (Printf.sprintf "LIMIT %s %s" d u)

        | ("dir" | "cd") :: rest -> enqueue_cmd ("DIR " ^ String.concat " " rest)
        | "load" :: rest -> enqueue_cmd ("LOAD " ^ String.concat " " rest)
        | "magnet" :: rest -> enqueue_cmd ("MAGNET " ^ String.concat " " rest)
        | _ when String.starts_with ~prefix:"magnet:?" raw -> enqueue_cmd ("MAGNET " ^ raw)
        | _ -> ());
        console_buf := "";
        console_open := false
      end
    end;

    let snap =
      Mutex.lock ipc_mu;
      let s = !last_snap in
      Mutex.unlock ipc_mu;
      s
    in

    if not !console_open && is_key_pressed Key.Y then begin
      copy_to_clipboard (String.concat "\n" snap.logs);
      copied_flash := 90
    end;

    let sw = get_screen_width () in
    let sh = get_screen_height () in
    let pad = 10 in
    let top_h = 32 in
    let body_y = top_h + pad in
    let body_h = max 200 (sh - body_y - pad) in
    let left_w = max 240 (sw * 26 / 100) in
    let right_x = pad + left_w + pad in
    let right_w = max 300 (sw - right_x - pad) in

    let mat_h = max 105 (body_h * 20 / 100) in
    let peer_y = body_y + mat_h + pad in
    let peer_h = max 140 (body_h * 45 / 100) in
    let log_y = peer_y + peer_h + pad in
    let log_h = max 110 (sh - log_y - pad) in

    let wheel = get_mouse_wheel_move () in
    if wheel <> 0.0 then begin
      let mx = get_mouse_x () and my = get_mouse_y () in
      let delta = if wheel > 0.0 then -3 else 3 in
      if point_in_rect mx my pad body_y left_w body_h then
        swarm_scroll := max 0 (!swarm_scroll + delta)
      else if point_in_rect mx my right_x body_y right_w mat_h then
        matrix_scroll := max 0 (!matrix_scroll + (delta * 30))
      else if point_in_rect mx my right_x peer_y right_w peer_h then
        peer_scroll := max 0 (!peer_scroll + delta)
      else if point_in_rect mx my right_x log_y right_w log_h then
        log_scroll := max 0 (!log_scroll + delta)
    end;

    let selected_torrent =
      match snap.selected_id with None -> None | Some sid -> List.find_opt (fun t -> t.id = sid) snap.torrents
    in

    begin_drawing ();
    clear_background bg_dark;

    draw_rectangle 0 0 sw top_h panel_bg;
    draw_line 0 top_h sw top_h ocaml_orange;
    draw_text "OCUD" 12 8 15 ocaml_orange;
    let active_label =
      match selected_torrent with
      | None -> "NO SWARM SELECTED  (Press [C] to load .torrent or magnet)"

      | Some t -> Printf.sprintf "[#%d] %s  |  %s" t.id (truncate ((sw - 700) / 7) t.name) t.status_msg
    in
    draw_text active_label 135 10 12 text_bright;
    let enc_txt =
      let port_label = Printf.sprintf "[P] PORT: %d" snap.listen_port in
      let port_w = 122 in
      let port_x = sw - 548 in
      let port_rect = Rectangle.create (float_of_int port_x) 5.0 (float_of_int port_w) 22.0 in
      let mx = float_of_int (get_mouse_x ()) and my = float_of_int (get_mouse_y ()) in
      let port_hover = check_collision_point_rec (Vector2.create mx my) port_rect in
      draw_rectangle_rec port_rect (if port_hover then ocaml_orange else Color.create 28 24 22 255);
      draw_rectangle_lines_ex port_rect 1.0 ocaml_orange;
      draw_text port_label (port_x + 8) 10 12 camel_gold;
      if (port_hover && is_mouse_button_pressed MouseButton.Left) || ((not !console_open) && is_key_pressed Key.P) then begin
        console_open := true;
        console_buf := "port "
      end;
      match snap.encryption_policy with
      | Security.Require_encrypted -> "ENC: STRICT (MSE)"
      | Security.Prefer_encrypted -> "ENC: PREFER"
      | Security.Allow_plaintext -> "ENC: PLAIN"
    in
    draw_text enc_txt (sw - 415) 10 12 ocaml_orange;
    draw_text "[E] ENC  [SPACE] PAUSE  [Y] COPY  [C] CMD" (sw - 275) 10 11 sand_amber;

    let total_swarms = List.length snap.torrents in
    let row_h = 44 in
    let max_swarm_rows = max 1 ((body_h - 28) / (row_h + 4)) in
    swarm_scroll := min !swarm_scroll (max 0 (total_swarms - max_swarm_rows));
    draw_panel pad body_y left_w body_h (Printf.sprintf "SWARMS (%d)" total_swarms);
    draw_scrollbar (pad + left_w) body_y body_h ~total:total_swarms ~visible:max_swarm_rows ~offset:!swarm_scroll;
    if total_swarms = 0 then
      draw_text "No swarms active.\n\nPress [C] ->\n  load /tmp/arch.torrent\n  magnet <uri>" (pad + 10) (body_y + 32) 12 text_muted
    else begin
      let char_cap = max 14 ((left_w - 28) / 7) in
      List.iteri
        (fun idx t ->
          if idx < max_swarm_rows then begin
            let y = body_y + 26 + (idx * (row_h + 4)) in
            let is_sel = snap.selected_id = Some t.id in
            if is_sel then begin
              draw_rectangle (pad + 5) y (left_w - 16) row_h sel_bg;
              draw_rectangle (pad + 5) y 3 row_h ocaml_orange;
              draw_rectangle_lines (pad + 5) y (left_w - 16) row_h ocaml_orange
            end else
              draw_rectangle_lines (pad + 5) y (left_w - 16) row_h border_col;
            let prefix = if is_sel then "> " else "  " in
            draw_text (Printf.sprintf "%s#%d %s" prefix t.id (truncate char_cap t.name)) (pad + 12) (y + 5) 12 (if is_sel then ocaml_orange else text_bright);
            draw_text (Printf.sprintf "%.0fMB | %dp | %s" t.total_mb t.peer_count (truncate (char_cap - 10) t.status_msg)) (pad + 16) (y + 23) 11 (if is_sel then camel_gold else text_muted)
          end)
        (drop !swarm_scroll snap.torrents)
    end;

    let total_mat = Array.length snap.selected_pieces in
    let avail_w = right_w - 24 in
    let avail_h = mat_h - 40 in
    let cell_w, cell_h, gap = (12, 11, 2) in
    let cols = max 10 (avail_w / (cell_w + gap)) in
    let max_vis_rows = max 1 (avail_h / (cell_h + gap)) in
    let max_cells = cols * max_vis_rows in
    matrix_scroll := min !matrix_scroll (max 0 (total_mat - max_cells));
    let matrix_title =
      match selected_torrent with
      | None -> "PIECE BITFIELD MATRIX"

      | Some t ->
          let short_ih = if String.length t.info_hash_hex >= 12 then String.sub t.info_hash_hex 0 12 else t.info_hash_hex in
          Printf.sprintf "PIECE MATRIX [#%d]  (%d..%d of %d | %s...)" t.id !matrix_scroll (min total_mat (!matrix_scroll + max_cells)) t.total_pieces short_ih
    in
    draw_panel right_x body_y right_w mat_h matrix_title;
    draw_scrollbar (right_x + right_w) body_y mat_h ~total:total_mat ~visible:max_cells ~offset:!matrix_scroll;
    for i = 0 to min (max_cells - 1) (total_mat - !matrix_scroll - 1) do
      let state = snap.selected_pieces.(!matrix_scroll + i) in
      let px = right_x + 10 + ((i mod cols) * (cell_w + gap)) in
      let py = body_y + 25 + ((i / cols) * (cell_h + gap)) in
      let col = match state with Verified -> ocaml_orange | Requested -> camel_gold | Missing -> dim_slate in
      draw_rectangle px py cell_w cell_h col
    done;
    draw_text "[ORANGE] Verified SHA-1   [GOLD] In-Flight   [SLATE] Missing   (Mouse Wheel to Scroll)" (right_x + 10) (body_y + mat_h - 15) 10 text_muted;

    let total_peers = List.length snap.peers in
    let peer_rows = max 1 ((peer_h - 46) / 18) in
    peer_scroll := min !peer_scroll (max 0 (total_peers - peer_rows));
    let peer_title =
      if total_peers <= peer_rows then Printf.sprintf "ACTIVE PEER SWARM (%d)" total_peers
      else Printf.sprintf "ACTIVE PEER SWARM (%d..%d of %d — Scroll Wheel)" (!peer_scroll + 1) (min total_peers (!peer_scroll + peer_rows)) total_peers
    in
    draw_panel right_x peer_y right_w peer_h peer_title;
    draw_scrollbar (right_x + right_w) peer_y peer_h ~total:total_peers ~visible:peer_rows ~offset:!peer_scroll;
    draw_text "ENDPOINT                           CLIENT                  TRANSPORT     RTT     DOWN (KB/s)" (right_x + 10) (peer_y + 25) 11 text_muted;
    if total_peers = 0 then
      draw_text "Waiting for DHT / tracker / WebSeed peers..." (right_x + 10) (peer_y + 46) 12 text_muted
    else
      List.iteri
        (fun idx p ->
          if idx < peer_rows then
            let row_str =
              Printf.sprintf "%-34s %-23s %-11s %4dms %12.1f"
                (truncate 34 p.addr) (truncate 23 p.client) p.cipher p.rtt_ms p.down_kbps
            in
            draw_text row_str (right_x + 10) (peer_y + 43 + (idx * 18)) 12 text_bright)
        (drop !peer_scroll snap.peers);

    let log_chars = max 40 ((right_w - 24) / 6) in
    let log_rows = max 1 ((log_h - 28) / 16) in
    let wrapped = wrap_lines log_chars snap.logs in
    let total_log_lines = List.length wrapped in
    log_scroll := min !log_scroll (max 0 (total_log_lines - log_rows));
    let log_title =
      if !copied_flash > 0 then "CORE ENGINE LOG  [COPIED TO CLIPBOARD!]"
      else Printf.sprintf "CORE ENGINE LOG  (%d..%d of %d lines | [Y] Copy | Wheel Scroll)" (!log_scroll + 1) (min total_log_lines (!log_scroll + log_rows)) total_log_lines
    in
    draw_panel right_x log_y right_w log_h log_title;
    draw_scrollbar (right_x + right_w) log_y log_h ~total:total_log_lines ~visible:log_rows ~offset:!log_scroll;
    List.iteri
      (fun idx line ->
        if idx < log_rows then
          draw_text line (right_x + 10) (log_y + 25 + (idx * 16)) 11 ocaml_orange)
      (drop !log_scroll wrapped);

    if !console_open then begin
      draw_rectangle 0 0 sw 86 (Color.create 14 11 9 245);
      draw_line 0 86 sw 86 ocaml_orange;
      draw_text "COMMAND CONSOLE  ([Cmd+V] Paste | dir <path>, magnet <uri>, load <file>, pause, ban <cidr>, [ESC] close)" 14 10 12 sand_amber;
      let paste_rect = Rectangle.create (float_of_int (sw - 115)) 6.0 100.0 22.0 in
      let mx = float_of_int (get_mouse_x ()) and my = float_of_int (get_mouse_y ()) in
      let phover = check_collision_point_rec (Vector2.create mx my) paste_rect in
      draw_rectangle_rec paste_rect (if phover then ocaml_orange else Color.create 35 28 24 255);
      draw_rectangle_lines_ex paste_rect 1.0 ocaml_orange;
      draw_text "[PASTE CLIP]" (sw - 107) 11 11 camel_gold;
      if phover && is_mouse_button_pressed MouseButton.Left then begin
        let clip = paste_from_clipboard () in
        let next = !console_buf ^ clip in
        console_buf := (if String.length next > 4096 then String.sub next 0 4096 else next)
      end;
      let max_vis_chars = max 30 ((sw - 40) / 9) in
      let shown =
        let blen = String.length !console_buf in
        if blen <= max_vis_chars then !console_buf
        else "..." ^ String.sub !console_buf (blen - max_vis_chars + 3) (max_vis_chars - 3)
      in
      draw_text ("> " ^ shown ^ "_") 14 38 16 ocaml_orange
    end;

    end_drawing ()
  done;

  running := false;
  (try Unix.close fd with _ -> ());
  close_window ()
