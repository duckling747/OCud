type proto =
  | Tcp
  | Udp

let build_natpmp_request ~proto ~internal_port ~external_port ~lifetime_sec =
  let cs = Cstruct.create 12 in
  Cstruct.set_uint8 cs 0 0; (* RFC 6886 version 0 *)
  Cstruct.set_uint8 cs 1 (match proto with Udp -> 1 | Tcp -> 2);
  Cstruct.BE.set_uint16 cs 2 0;
  Cstruct.BE.set_uint16 cs 4 internal_port;
  Cstruct.BE.set_uint16 cs 6 external_port;
  Cstruct.BE.set_uint32 cs 8 (Int32.of_int lifetime_sec);
  Cstruct.to_string cs

let parse_natpmp_response raw =
  if String.length raw < 16 then Error "NAT-PMP response too short (< 16 bytes)"
  else
    let cs = Cstruct.of_string raw in
    let ver = Cstruct.get_uint8 cs 0 in
    let op = Cstruct.get_uint8 cs 1 in
    let result_code = Cstruct.BE.get_uint16 cs 2 in
    let ext_port = Cstruct.BE.get_uint16 cs 10 in
    let lifetime = Int32.to_int (Cstruct.BE.get_uint32 cs 12) in
    if ver <> 0 || (op <> 129 && op <> 130) then Error "Invalid NAT-PMP header"
    else if result_code <> 0 then Error (Printf.sprintf "NAT-PMP gateway error code %d" result_code)
    else Ok (ext_port, lifetime)

let build_ssdp_discover () =
  String.concat "\r\n"
    [
      "M-SEARCH * HTTP/1.1";
      "HOST: 239.255.255.250:1900";
      "MAN: \"ssdp:discover\"";
      "MX: 2";
      "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1";
      "";
      "";
    ]

let extract_ssdp_location resp =
  let lines = String.split_on_char '\n' resp in
  List.find_map
    (fun line ->
      let trimmed = String.trim line in
      let lower = String.lowercase_ascii trimmed in
      if String.starts_with ~prefix:"location:" lower then
        Some (String.trim (String.sub trimmed 9 (String.length trimmed - 9)))
      else None)
    lines

let build_upnp_add_port_mapping ~service_type ~internal_ip ~internal_port ~external_port ~proto ~description =
  let proto_str = match proto with Tcp -> "TCP" | Udp -> "UDP" in
  Printf.sprintf
    "<?xml version=\"1.0\"?>\r\n\
     <s:Envelope xmlns:s=\"http://xmlsoap.org\" s:encodingStyle=\"http://xmlsoap.org\">\r\n\
     <s:Body>\r\n\
     <u:AddPortMapping xmlns:u=\"%s\">\r\n\
     <NewRemoteHost></NewRemoteHost>\r\n\
     <NewExternalPort>%d</NewExternalPort>\r\n\
     <NewProtocol>%s</NewProtocol>\r\n\
     <NewInternalPort>%d</NewInternalPort>\r\n\
     <NewInternalClient>%s</NewInternalClient>\r\n\
     <NewEnabled>1</NewEnabled>\r\n\
     <NewPortMappingDescription>%s</NewPortMappingDescription>\r\n\
     <NewLeaseDuration>3600</NewLeaseDuration>\r\n\
     </u:AddPortMapping>\r\n\
     </s:Body>\r\n\
     </s:Envelope>"
    service_type external_port proto_str internal_port internal_ip description

let try_natpmp_map ~net ~clock ~gateway_ip ~port =
  try
    Eio.Time.with_timeout_exn clock 1.5 (fun () ->
        Eio.Switch.run @@ fun sw ->
        let sock = Eio.Net.datagram_socket ~sw net `UdpV4 in
        let dst = `Udp (Eio.Net.Ipaddr.of_raw (Ipaddr.V4.to_octets (Ipaddr.V4.of_string_exn gateway_ip)), 5351) in
        let pkt = build_natpmp_request ~proto:Tcp ~internal_port:port ~external_port:port ~lifetime_sec:3600 in
        Eio.Net.send sock ~dst [ Cstruct.of_string pkt ];
        let buf = Cstruct.create 64 in
        let sender, len = Eio.Net.recv sock buf in
        if sender <> dst then Error "NAT-PMP reply source mismatch"
        else match parse_natpmp_response (Cstruct.to_string (Cstruct.sub buf 0 len)) with
        | Ok (ext_port, _ttl) -> Ok ext_port
        | Error e -> Error e)
  with
  | Eio.Time.Timeout -> Error "NAT-PMP timeout"
  | exn -> Error (Printexc.to_string exn)

let extract_upnp_control_url ~base_location ~xml =
  if String.length xml > 65536 then None
  else
    let open_tag = "<controlURL>" and close_tag = "</controlURL>" in
    let rec find i =
      if i >= String.length xml then None
      else if String.starts_with ~prefix:open_tag (String.sub xml i (String.length xml - i)) then
        let s = i + String.length open_tag in
        let rec find_end j =
          if j >= String.length xml then None
          else if String.starts_with ~prefix:close_tag (String.sub xml j (String.length xml - j)) then
            Some (String.trim (String.sub xml s (j - s)))
          else find_end (j + 1)
        in
        find_end s
      else find (i + 1)
    in
    let base_uri = Uri.of_string base_location in
    let base_host = Uri.host_with_default ~default:"192.168.1.1" base_uri in
    match find 0 with
    | None -> None
    | Some ctrl when String.starts_with ~prefix:"http://" ctrl ->
        let ctrl_uri = Uri.of_string ctrl in
        (match Uri.host ctrl_uri with
        | Some h when String.equal h base_host -> Some ctrl
        | _ -> None)
    | Some ctrl ->
        let port = match Uri.port base_uri with Some p -> p | None -> 80 in
        let slash = if String.starts_with ~prefix:"/" ctrl then ctrl else "/" ^ ctrl in
        Some (Printf.sprintf "http://%s:%d%s" base_host port slash)

let try_upnp_map ~net ~clock ~internal_ip ~port =
  try
    Eio.Time.with_timeout_exn clock 2.5 (fun () ->
        Eio.Switch.run @@ fun sw ->
        let sock = Eio.Net.datagram_socket ~sw net `UdpV4 in
        let mcast = `Udp (Eio.Net.Ipaddr.of_raw (Ipaddr.V4.to_octets (Ipaddr.V4.of_string_exn "239.255.255.250")), 1900) in
        Eio.Net.send sock ~dst:mcast [ Cstruct.of_string (build_ssdp_discover ()) ];
        let buf = Cstruct.create 2048 in
        let _, len = Eio.Net.recv sock buf in
        match extract_ssdp_location (Cstruct.to_string (Cstruct.sub buf 0 len)) with
        | None -> Error "UPnP SSDP reply missing LOCATION"
        | Some loc ->
            let desc_xml =
              Eio_unix.run_in_systhread (fun () ->
                  let ic = Unix.open_process_in (Printf.sprintf "/usr/bin/curl -fsS --proto =http --max-redirs 0 --max-time 2 -- %s" (Filename.quote loc)) in
                  Fun.protect ~finally:(fun () -> ignore (Unix.close_process_in ic)) (fun () -> In_channel.input_all ic))
            in
            let stype = "urn:schemas-upnp-org:service:WANIPConnection:1" in
            let ctrl_url = Option.value ~default:loc (extract_upnp_control_url ~base_location:loc ~xml:desc_xml) in
            let soap = build_upnp_add_port_mapping ~service_type:stype ~internal_ip ~internal_port:port ~external_port:port ~proto:Tcp ~description:"torrent-ml" in
            let resp =
              Eio_unix.run_in_systhread (fun () ->
                  let cmd =
                    Printf.sprintf "/usr/bin/curl -fsS --max-time 2 -X POST -H 'Content-Type: text/xml; charset=\"utf-8\"' -H 'SOAPAction: \"%s#AddPortMapping\"' --data %s %s"
                      stype (Filename.quote soap) (Filename.quote ctrl_url)
                  in
                  let ic = Unix.open_process_in cmd in
                  Fun.protect ~finally:(fun () -> ignore (Unix.close_process_in ic)) (fun () -> In_channel.input_all ic))
            in
            Ok (Printf.sprintf "UPnP mapped %d via %s (%dB)" port ctrl_url (String.length resp)))
  with
  | Eio.Time.Timeout -> Error "UPnP SSDP timeout"
  | exn -> Error (Printexc.to_string exn)
