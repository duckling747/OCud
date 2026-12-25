module Utp = Utp
module Creator = Creator
module V2 = V2
module Socks5 = Socks5
module Lsd = Lsd
module Nat = Nat
module Limiter = Limiter
module Resume = Resume
module Webseed = Webseed
module Magnet = Magnet
module Scheduler = Scheduler
module Security = Security
module Bencode = Bencode
module Metainfo = Metainfo
module Tracker = Tracker
module Dht = Dht
module Wire = Wire
module Storage = Storage

include module type of Types
module Ipc = Ipc

module Engine : sig
  type t

  val create : download_dir:Eio.Fs.dir_ty Eio.Path.t -> t
  val load_torrent_async : ?allow_private:bool -> ?enable_dht:bool -> sw:Eio.Switch.t -> net:_ Eio.Net.t -> clock:_ Eio.Time.clock -> t -> Eio.Fs.dir_ty Eio.Path.t -> unit
  val restore_session : sw:Eio.Switch.t -> net:_ Eio.Net.t -> clock:_ Eio.Time.clock -> t -> unit
  val fetch_ut_metadata_from_peer : net:_ Eio.Net.t -> clock:_ Eio.Time.clock -> t -> info_hash_raw:string -> expected_hex:string -> string -> string option
  val add_magnet_async : sw:Eio.Switch.t -> net:_ Eio.Net.t -> clock:_ Eio.Time.clock -> t -> string -> unit
  val select_next : t -> int -> unit
  val ban_peer : t -> string -> unit
  val set_rate_limits : t -> down_kbps:int -> up_kbps:int -> unit
  val set_listen_port : t -> int -> unit
  val set_download_dir : t -> Eio.Fs.dir_ty Eio.Path.t -> string -> unit
  val listen_port : t -> int
  val load_blocklist_file : t -> Eio.Fs.dir_ty Eio.Path.t -> unit
  val clear_blocklist : t -> unit
  val remove_selected_swarm : t -> unit
  val is_ip_blocked : t -> string -> bool
  val toggle_pause : t -> unit
  val cycle_encryption_policy : t -> unit
  val handle_inbound_peer : clock:_ Eio.Time.clock -> t -> remote_addr:string -> _ Eio.Flow.two_way -> unit
  val handle_dht_packet : sw:Eio.Switch.t -> net:_ Eio.Net.t -> clock:_ Eio.Time.clock -> t -> sender_ip:string -> sender_port:int -> string -> string option
  val set_sequential : t -> bool -> unit
  val set_super_seed : t -> bool -> unit
  val set_file_priority : t -> file_index:int -> Scheduler.file_priority -> unit
  val recheck_swarm : t -> unit
  val set_proxy : t -> Socks5.proxy_config option -> unit
  val create_torrent_file : t -> source_path:string -> out_torrent:string -> tracker:string -> unit
  val poll_rss_url : sw:Eio.Switch.t -> net:_ Eio.Net.t -> clock:_ Eio.Time.clock -> t -> rss_url:string -> pattern:string -> unit
  val tick : t -> unit
  val snapshot : t -> hud_snapshot
end
