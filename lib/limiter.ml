type bucket = {
  mutable rate_bytes_per_sec : float;
  mutable tokens : float;
  mutable last_refill : float;
}

let clamp_rate max_kbps =
  if max_kbps <= 0 then 0.0
  else float_of_int (min max_kbps 10_000_000) *. 1024.0

let create_bucket ~max_kbps =
  let rate = clamp_rate max_kbps in
  { rate_bytes_per_sec = rate; tokens = rate; last_refill = 0.0 }

let set_limit_kbps b max_kbps =
  let rate = clamp_rate max_kbps in
  b.rate_bytes_per_sec <- rate;
  b.tokens <- min b.tokens rate

let limit_kbps b =
  if b.rate_bytes_per_sec <= 0.0 then 0 else int_of_float (b.rate_bytes_per_sec /. 1024.0)

let acquire_delay ~now b ~bytes =
  if b.rate_bytes_per_sec <= 0.0 then 0.0
  else begin
    let elapsed = if b.last_refill <= 0.0 then 0.0 else max 0.0 (now -. b.last_refill) in
    b.last_refill <- now;
    b.tokens <- min b.rate_bytes_per_sec (b.tokens +. (elapsed *. b.rate_bytes_per_sec));
    let needed = float_of_int bytes in
    if b.tokens >= needed then begin
      b.tokens <- b.tokens -. needed;
      0.0
    end else begin
      let deficit = needed -. b.tokens in
      b.tokens <- 0.0;
      deficit /. b.rate_bytes_per_sec
    end
  end

type peer_stat = {
  addr : string;
  rate_kbps : float;
  interested : bool;
}

let select_unchoked_peers ~slots ~optimistic_addr peers =
  if slots <= 0 then []
  else
  let interested_peers = List.filter (fun p -> p.interested) peers in
  let sorted = List.sort (fun a b -> Float.compare b.rate_kbps a.rate_kbps) interested_peers in
  let regular_slots = max 1 (slots - 1) in
  let rec take n acc = function
    | [] -> List.rev acc
    | _ when n <= 0 -> List.rev acc
    | p :: rest -> take (n - 1) (p.addr :: acc) rest
  in
  let top = take regular_slots [] sorted in
  match optimistic_addr with
  | Some opt when (not (List.mem opt top)) && List.exists (fun p -> p.addr = opt) interested_peers ->
      top @ [ opt ]
  | _ -> (
      match List.find_opt (fun p -> not (List.mem p.addr top)) sorted with
      | Some extra -> top @ [ extra.addr ]
      | None -> top)
