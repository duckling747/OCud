type t = {
  info_hash_raw : string;
  info_hash_hex : string;
  display_name : string;
  trackers : string list;
}

let hex_char_val c =
  match c with
  | '0' .. '9' -> Some (Char.code c - Char.code '0')
  | 'a' .. 'f' -> Some (10 + Char.code c - Char.code 'a')
  | 'A' .. 'F' -> Some (10 + Char.code c - Char.code 'A')
  | _ -> None

let decode_hex s =
  if String.length s <> 40 then Error "Expected 40-char hex info_hash"
  else
    let out = Bytes.create 20 in
    let rec loop i =
      if i = 20 then Ok (Bytes.unsafe_to_string out)
      else
        match (hex_char_val s.[i * 2], hex_char_val s.[(i * 2) + 1]) with
        | Some hi, Some lo ->
            Bytes.set out i (Char.chr ((hi lsl 4) lor lo));
            loop (i + 1)
        | _ -> Error "Invalid hex character in info_hash"
    in
    loop 0

let base32_val c =
  match Char.uppercase_ascii c with
  | 'A' .. 'Z' -> Some (Char.code (Char.uppercase_ascii c) - Char.code 'A')
  | '2' .. '7' -> Some (26 + Char.code c - Char.code '2')
  | _ -> None

let decode_base32 s =
  if String.length s <> 32 then Error "Expected 32-char base32 info_hash"
  else
    let out = Bytes.make 20 '\x00' in
    let acc = ref 0 and bits = ref 0 and out_idx = ref 0 in
    let ok = ref true in
    for i = 0 to 31 do
      match base32_val s.[i] with
      | None -> ok := false
      | Some v ->
          acc := (!acc lsl 5) lor v;
          bits := !bits + 5;
          if !bits >= 8 then begin
            bits := !bits - 8;
            if !out_idx < 20 then begin
              Bytes.set out !out_idx (Char.chr ((!acc lsr !bits) land 0xff));
              incr out_idx
            end
          end
    done;
    if !ok && !out_idx = 20 then Ok (Bytes.unsafe_to_string out)
    else Error "Invalid base32 character in info_hash"

let decode_btih hash_str =
  match String.length hash_str with
  | 40 -> decode_hex hash_str
  | 32 -> decode_base32 hash_str
  | _ -> Error "btih must be 40-char hex or 32-char base32"

let parse_uri raw_uri =
  let uri = Uri.of_string (String.trim raw_uri) in
  match Uri.scheme uri with
  | Some "magnet" -> (
      let params = Uri.query uri in
      let xts = Option.value ~default:[] (List.assoc_opt "xt" params) in
      let btih_opt =
        List.find_map
          (fun xt ->
            let lower = String.lowercase_ascii xt in
            if String.starts_with ~prefix:"urn:btih:" lower then
              Some (String.sub xt 9 (String.length xt - 9))
            else None)
          xts
      in
      match btih_opt with
      | None -> Error "Magnet URI missing xt=urn:btih:..."
      | Some raw_btih -> (
          match decode_btih raw_btih with
          | Error e -> Error e
          | Ok info_hash_raw ->
              let info_hash_hex = Digestif.SHA1.(of_raw_string info_hash_raw |> to_hex) in
              let fallback_name = "magnet-" ^ String.sub info_hash_hex 0 12 in
              let display_name =
                match List.assoc_opt "dn" params with
                | Some (n :: _) ->
                    let decoded = Uri.pct_decode n in
                    let cleaned =
                      String.map (function '/' | '\\' | '\000' -> '_' | c -> c) decoded |> String.trim
                    in
                    if cleaned = "" || cleaned = "." || cleaned = ".." then fallback_name else cleaned
                | _ -> fallback_name
              in
              let trackers =
                let all_trs =
                  List.filter_map (fun (k, vs) -> if k = "tr" then Some vs else None) params
                  |> List.flatten
                in
                List.filter_map
                  (fun raw_tr ->
                    let u = Uri.pct_decode raw_tr |> String.trim in
                    if String.starts_with ~prefix:"http://" u
                       || String.starts_with ~prefix:"https://" u
                       || String.starts_with ~prefix:"udp://" u
                    then Some u
                    else None)
                  all_trs
              in
              Ok { info_hash_raw; info_hash_hex; display_name; trackers }))
  | _ -> Error "URI must start with magnet:"
