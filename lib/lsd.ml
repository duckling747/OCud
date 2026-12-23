let multicast_ip = "239.192.152.143"
let multicast_port = 6771

let build_announce ~port ~info_hash_hex ~cookie =
  String.concat "\r\n"
    [
      "BT-SEARCH * HTTP/1.1";
      Printf.sprintf "Host: %s:%d" multicast_ip multicast_port;
      Printf.sprintf "Port: %d" port;
      Printf.sprintf "Infohash: %s" (String.lowercase_ascii info_hash_hex);
      Printf.sprintf "cookie: %s" cookie;
      "";
      "";
    ]

let parse_announce ~sender_ip raw =
  let lines = String.split_on_char '\n' raw in
  match lines with
  | first :: rest when String.starts_with ~prefix:"BT-SEARCH *" (String.trim first) ->
      let port = ref None in
      let infohash = ref None in
      List.iter
        (fun line ->
          let t = String.trim line in
          let lower = String.lowercase_ascii t in
          if String.starts_with ~prefix:"port:" lower then
            port := int_of_string_opt (String.trim (String.sub t 5 (String.length t - 5)))
          else if String.starts_with ~prefix:"infohash:" lower then
            let h = String.lowercase_ascii (String.trim (String.sub t 9 (String.length t - 9))) in
            if String.length h = 40 then infohash := Some h)
        rest;
      (match (!port, !infohash) with
      | Some p, Some ih when p > 0 && p <= 65535 ->
          let ep =
            if String.contains sender_ip ':' then Printf.sprintf "[%s]:%d" sender_ip p
            else Printf.sprintf "%s:%d" sender_ip p
          in
          Some (ih, ep)
      | _ -> None)
  | _ -> None
