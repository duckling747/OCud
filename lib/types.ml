type piece_state =
  | Missing
  | Requested
  | Verified

type peer_info = {
  addr : string;
  client : string;
  cipher : string;
  down_kbps : float;
  up_kbps : float;
  rtt_ms : int;
}

type torrent_summary = {
  id : int;
  name : string;
  info_hash_hex : string;
  total_mb : float;
  verified_pieces : int;
  total_pieces : int;
  peer_count : int;
  paused : bool;
  status_msg : string;
}

type hud_snapshot = {
  encryption_policy : Security.encryption_policy;
  listen_port : int;
  torrents : torrent_summary list;
  selected_id : int option;
  selected_pieces : piece_state array;
  down_rate_kbps : float;
  up_rate_kbps : float;
  peers : peer_info list;
  logs : string list;
}
