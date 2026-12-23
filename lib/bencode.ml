type t =
  | Int of int64
  | Bytes of string
  | List of t list
  | Dict of (string * t) list

let encode v =
  let buf = Buffer.create 256 in
  let rec write = function
    | Int i ->
        Buffer.add_char buf 'i';
        Buffer.add_string buf (Int64.to_string i);
        Buffer.add_char buf 'e'
    | Bytes s ->
        Buffer.add_string buf (string_of_int (String.length s));
        Buffer.add_char buf ':';
        Buffer.add_string buf s
    | List xs ->
        Buffer.add_char buf 'l';
        List.iter write xs;
        Buffer.add_char buf 'e'
    | Dict kvs ->
        Buffer.add_char buf 'd';
        let sorted = List.sort (fun (a, _) (b, _) -> String.compare a b) kvs in
        List.iter (fun (k, v) -> write (Bytes k); write v) sorted;
        Buffer.add_char buf 'e'
  in
  write v;
  Buffer.contents buf

open Angstrom

let is_digit = function '0' .. '9' -> true | _ -> false

let has_leading_zero s = String.length s > 1 && s.[0] = '0'

let int64_p =
  take_while1 is_digit >>= fun digits ->
  if has_leading_zero digits then fail "non-canonical leading zero in integer"
  else match Int64.of_string_opt digits with Some v -> return v | None -> fail "integer overflow"

let bytes_p max_len =
  take_while1 is_digit <* char ':' >>= fun len_s ->
  if has_leading_zero len_s then fail "non-canonical leading zero in byte length"
  else
    match int_of_string_opt len_s with

    | Some len when len >= 0 && len <= max_len -> take len >>| fun s -> Bytes s
    | _ -> fail "invalid or oversized byte string"

let rec value_p depth max_depth max_len =
  if depth > max_depth then fail "bencode max recursion depth exceeded"
  else
    peek_char_fail >>= function
    | 'i' ->
        char 'i'
        *> (option false (char '-' *> return true) >>= fun neg ->
            int64_p <* char 'e' >>= fun v ->
            if neg && v = 0L then fail "non-canonical negative zero"
            else return (Int (if neg then Int64.neg v else v)))

    | 'l' -> char 'l' *> many (value_p (depth + 1) max_depth max_len) <* char 'e' >>| fun xs -> List xs
    | 'd' ->
        char 'd'
        *> many (bytes_p max_len >>= function Bytes k -> value_p (depth + 1) max_depth max_len >>| fun v -> (k, v) | _ -> fail "dict key")
        <* char 'e'
        >>| fun kvs -> Dict kvs
    | '0' .. '9' -> bytes_p max_len
    | _ -> fail "unexpected bencode token"

let parse_bounded ~max_depth ~max_bytes input =
  if String.length input > max_bytes then Error "payload exceeds max_bytes"
  else parse_string ~consume:All (value_p 0 max_depth max_bytes) input
