(lang dune 3.20)
(name ocud)
(generate_opam_files true)

(package
 (name ocud)
 (depends
  (ocaml (>= 5.5.0))
  dune
  eio
  eio_main
  angstrom
  faraday
  mirage-crypto
  mirage-crypto-rng
  digestif
  cstruct
  raylib))
